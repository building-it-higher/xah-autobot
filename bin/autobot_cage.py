#!/usr/bin/env python3
"""autobot_cage: the caged-autonomy gate for the XAH Autobot Trader (T1).

Implements Cage Spec v0.1 (approved by Mike 2026-12-14, Grok = A:
proposes, deterministic rules dispose), as revised by the SOL audit
REVISE on ad6f783 (findings F1-F7, fix round). Given a proposal
envelope, a policy, a cage config, and a context carrying BOUND
evidence objects, this module runs EVERY cage check in spec section 3
order BEFORE a signer is ever called. Any failed, missing, corrupt,
or ambiguous input denies — fail closed, always.

Fix-round design points (F1-F7):
- F1: the cage is configured with a bot_account; the envelope/tx
  account must match it. Quote and balance inputs are recorded
  evidence objects bound to network, account, canonical asset IDs,
  a validated-ledger reference, and a fresh timestamp.
- F2: the tx digest is claimed and its budget reserved atomically
  under one cage-owned cross-process lock BEFORE the signer call.
  The claim is durable before signing; an unresolved claim stays
  blocked across restarts until an operator reconciles it.
- F3: state requires explicit initialization (schema-versioned init
  marker). Missing/malformed state after init denies, never resets.
  All persisted records are schema-validated strictly.
- F4: the balance floor applies to every fee-bearing tx; concurrent
  pending commitments count against the balance view; OfferCreate
  adds the 0.2 XAH object reserve for the new resting offer.
- F5: one decision clock; finite timestamps only; Expiration is a
  strict unsigned-32-bit int measured from decision time; asset
  identity is the canonical ledger currency representation, never a
  display label; prices are compared with exact Decimal arithmetic.
- F6: APPROVED_CEILINGS are hard-coded; config/policy are validated
  once at construction — anything above a ceiling, wrongly typed, or
  missing makes the cage invalid and every evaluation denies. Rule
  slots activate only on boolean True.
- F7: evaluate() never raises for malformed inputs; authorization,
  completion, and final evaluation are separate explicit audit
  records, and the result reports whether the final record landed.

This module contains NO real signing code, NO key material handling,
NO network access, and NO submission path. The only signer shipped
here is StubSigner, a test double that counts calls and returns a
clearly fake stub string. A real signer is a later, separately gated
phase (T3) and does not belong in this file.

Reuse: envelope verification, invariants, tx shape schemas, amount
validation, spend accounting, and the rolling-24h SpentTracker are
all reused from xahau_common, unmodified. Where the inherited
tracker trusts its stored entries, the cage validates the spend
ledger strictly cage-side before the tracker is used (F3/F4).
"""
import fcntl
import json
import math
import os
import sys
import time
import uuid
from decimal import Decimal, InvalidOperation
from pathlib import Path

try:
    import xahau_common as C
except ImportError:  # loaded out-of-tree (tests): load the sibling file
    import importlib.util
    from importlib.machinery import SourceFileLoader
    _sibling = Path(__file__).resolve().parent / "xahau_common.py"
    _loader = SourceFileLoader("xahau_common", str(_sibling))
    _spec = importlib.util.spec_from_loader("xahau_common", _loader)
    C = importlib.util.module_from_spec(_spec)
    sys.modules.setdefault("xahau_common", C)
    _loader.exec_module(C)

TESTNET = "xahau-testnet"
TESTNET_ID = 21338
BASE_RESERVE_XAH = Decimal("1")          # Xahau base reserve
OFFER_OBJECT_RESERVE_XAH = Decimal("0.2")  # reserve per owned object
BALANCE_MAX_AGE_SECONDS = 300           # balance evidence freshness
SCHEMA_VERSION = 1

# Approved ceilings (Cage Spec v0.1, Mike's leans, 2026-12-14). Cage
# config and policy may only TIGHTEN these, never raise them (F6).
APPROVED_CEILINGS = {
    "max_fee_drops": 100000,
    "per_tx": Decimal("25"),
    "per_day": Decimal("100"),
    "quote_max_age_seconds": 300,
    "offer_max_expiry_seconds": 86400,
    "auto_trip_failure_streak": 3,
}
QUOTE_MAX_AGE_SECONDS = APPROVED_CEILINGS["quote_max_age_seconds"]
OFFER_MAX_EXPIRY_SECONDS = APPROVED_CEILINGS["offer_max_expiry_seconds"]
AUTO_TRIP_FAILURE_STREAK = APPROVED_CEILINGS["auto_trip_failure_streak"]

NARROWED_TX_TYPES = ["Payment", "OfferCreate", "OfferCancel",
                     "ClaimReward", "TrustSet"]

# Rule slot -> tx types it may invoke (Cage Spec section 4).
RULE_SLOTS = {
    "R1": {"OfferCreate", "OfferCancel"},   # scheduled buy
    "R2": {"OfferCreate", "OfferCancel"},   # dip buy
    "R3": {"ClaimReward"},                  # claim & stack
    "R4": {"Payment"},                      # sweep out (sweep address only)
}

MANDATORY_POLICY_FIELDS = ("policy_version", "network_lock",
                           "max_fee_drops", "spend_limits",
                           "destination_allowlist",
                           "proposal_ttl_seconds", "allowed_tx_types")


def default_cage_config():
    """Cage config mirroring the approved leans. Fail closed by
    default: every rule slot is OFF, no bot account, no sweep
    address, no accumulate asset — such a cage denies everything
    until an operator configures it."""
    return {
        "network": TESTNET,
        "bot_account": None,
        "max_fee_drops": APPROVED_CEILINGS["max_fee_drops"],
        "spend_limits": {"XAH": {"per_tx": "25", "per_day": "100"}},
        "kill_switch": False,
        "auto_trip_failure_streak": AUTO_TRIP_FAILURE_STREAK,
        "quote_max_age_seconds": QUOTE_MAX_AGE_SECONDS,
        "offer_max_expiry_seconds": OFFER_MAX_EXPIRY_SECONDS,
        "balance_floor_xah": "0",          # extra floor beyond reserves
        # Explicit offer direction: spend_asset -> accumulate_asset,
        # each a canonical asset ID ("XAH" or "CUR.issuer", CUR the
        # exact ledger currency string). accumulate_asset None = unset,
        # which denies every OfferCreate (fail closed).
        "direction": {"spend_asset": "XAH", "accumulate_asset": None},
        "sweep_address": None,             # the ONE R4 destination
        "rules": {slot: {"on": False} for slot in RULE_SLOTS},
    }


class StubSigner:
    """Test double signer. Counts calls, records tx digests, and
    returns a clearly fake stub string. It holds no key material and
    produces nothing a ledger would accept."""

    def __init__(self):
        self.calls = 0
        self.signed = []

    def sign(self, tx):
        digest = C.tx_sha256(tx)
        self.calls += 1
        self.signed.append(digest)
        return "STUBSIG:" + digest


# ---------- small strict-type helpers ----------

def _is_bool(v):
    return isinstance(v, bool)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _is_time(v):
    """A finite, non-bool number usable as a timestamp."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return False
    return math.isfinite(float(v))


def _dec(value):
    """Strict Decimal: accepts int/float/str/Decimal, rejects bool,
    NaN, infinities, and junk. Returns None on any problem."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    try:
        d = Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return None
    return d if d.is_finite() else None


def _valid_currency_str(cur):
    """Exact ledger currency representation: a 3-char code or a full
    40-hex nonstandard code. Anything else is not a canonical ID."""
    if not isinstance(cur, str):
        return False
    if len(cur) == 3:
        return cur.isascii() and cur.isalnum()
    if len(cur) == 40:
        return all(c in "0123456789abcdefABCDEF" for c in cur)
    return False


def canonical_asset(amount):
    """Canonical asset ID for a tx amount: 'XAH' for native drops, or
    'CUR.issuer' with CUR the EXACT ledger currency string (full
    40-hex for nonstandard codes). Display labels are never used, so
    two distinct currency codes that render to the same text stay
    distinct (F5). Returns None for a malformed amount."""
    if isinstance(amount, str):  # native, in drops
        return "XAH" if amount.isdigit() else None
    if isinstance(amount, dict):
        cur = amount.get("currency")
        issuer = amount.get("issuer")
        if not _valid_currency_str(cur):
            return None
        if not (isinstance(issuer, str)
                and C.is_valid_classic_address(issuer)):
            return None
        if _dec(amount.get("value")) is None:
            return None
        cur_id = cur.upper() if len(cur) == 40 else cur
        return f"{cur_id}.{issuer}"
    return None


def _valid_asset_id(asset):
    """Validate a configured canonical asset ID string."""
    if not isinstance(asset, str):
        return False
    if asset == "XAH":
        return True
    if "." not in asset:
        return False
    cur, issuer = asset.rsplit(".", 1)
    return _valid_currency_str(cur) and C.is_valid_classic_address(issuer)


class Cage:
    """The cage. One instance per data dir / policy / config."""

    def __init__(self, data_dir, policy, config=None, signer=None):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.policy = policy
        cfg = default_cage_config()
        if isinstance(config, dict):
            for k, v in config.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    merged = dict(cfg[k])
                    merged.update(v)
                    cfg[k] = merged
                else:
                    cfg[k] = v
        elif config is not None:
            cfg = default_cage_config()
        self.config = cfg
        self.signer = signer if signer is not None else StubSigner()
        self.kill_path = self.data_dir / "KILL"
        self.state_path = self.data_dir / "cage_state.json"
        self.claims_path = self.data_dir / "claims.json"
        self.init_path = self.data_dir / "cage_init.json"
        self.lock_path = self.data_dir / "cage.lock"
        self.audit_path = self.data_dir / "cage_audit.log"
        self.tracker = C.SpentTracker(
            state_path=self.data_dir / "state.json",
            lock_path=self.data_dir / "state.lock")
        # F6: config + policy are validated ONCE, here. Any problem
        # makes the cage invalid and every evaluation denies.
        self.config_errors = self._validate_config_and_policy()
        # Rule slots whose activation value is not boolean True are
        # denied per-slot (a string "false" must never enable a slot).
        self.slot_errors = {}
        rules = self.config.get("rules")
        if isinstance(rules, dict):
            for slot, entry in rules.items():
                on = entry.get("on") if isinstance(entry, dict) else None
                if not _is_bool(on):
                    self.slot_errors[slot] = (
                        f"rule slot {slot} activation value {on!r} is "
                        f"not a boolean — slot denied")

    # ---------- F6: one-time config / policy validation ----------

    def _validate_config_and_policy(self):
        errors = []
        cfg, pol = self.config, self.policy
        if not isinstance(pol, dict):
            return ["policy is not a dict — cage invalid"]
        for field in MANDATORY_POLICY_FIELDS:
            if field not in pol:
                errors.append(
                    f"policy is missing mandatory field {field!r} "
                    f"— cage invalid")
        if errors:
            return errors
        if pol.get("policy_version") != C.POLICY_VERSION:
            errors.append("policy_version does not match the inherited "
                          "policy version — cage invalid")
        if pol.get("network_lock") != TESTNET:
            errors.append("policy network_lock is not xahau-testnet "
                          "— cage invalid")
        if not _is_int(pol.get("max_fee_drops")) or \
                pol["max_fee_drops"] <= 0:
            errors.append("policy max_fee_drops is not a positive "
                          "integer — cage invalid")
        elif pol["max_fee_drops"] > APPROVED_CEILINGS["max_fee_drops"]:
            errors.append("policy max_fee_drops exceeds the approved "
                          "ceiling — cage invalid")
        if not _is_int(pol.get("proposal_ttl_seconds")) or \
                pol["proposal_ttl_seconds"] <= 0:
            errors.append("policy proposal_ttl_seconds is missing or "
                          "not a positive integer — cage invalid")
        if not isinstance(pol.get("allowed_tx_types"), list) or \
                not all(isinstance(t, str)
                        for t in pol["allowed_tx_types"]):
            errors.append("policy allowed_tx_types is not a list of "
                          "strings — cage invalid")
        allow = pol.get("destination_allowlist")
        if not isinstance(allow, list) or not all(
                isinstance(e, dict) and isinstance(e.get("address"), str)
                and (e.get("destination_tag") is None
                     or _is_int(e.get("destination_tag")))
                for e in allow):
            errors.append("policy destination_allowlist has a malformed "
                          "entry — cage invalid")
        errors += self._validate_limits(pol.get("spend_limits"),
                                        "policy")
        # cage config
        if cfg.get("network") != TESTNET:
            errors.append("cage network is not xahau-testnet "
                          "— cage invalid")
        bot = cfg.get("bot_account")
        if not (isinstance(bot, str) and C.is_valid_classic_address(bot)):
            errors.append("cage bot_account is missing or not a valid "
                          "address — cage invalid (F1)")
        if not _is_bool(cfg.get("kill_switch")):
            errors.append("cage kill_switch is not a boolean "
                          "— cage invalid")
        fee = cfg.get("max_fee_drops")
        if not _is_int(fee) or fee <= 0:
            errors.append("cage max_fee_drops is not a positive "
                          "integer — cage invalid")
        elif fee > APPROVED_CEILINGS["max_fee_drops"]:
            errors.append("cage max_fee_drops exceeds the approved "
                          "ceiling — cage invalid")
        for key in ("quote_max_age_seconds", "offer_max_expiry_seconds",
                    "auto_trip_failure_streak"):
            v = cfg.get(key)
            if not _is_int(v) or v <= 0:
                errors.append(f"cage {key} is not a positive integer "
                              f"— cage invalid")
            elif v > APPROVED_CEILINGS[key]:
                errors.append(f"cage {key} exceeds the approved "
                              f"ceiling — cage invalid")
        if cfg.get("spend_limits") is not None:
            errors += self._validate_limits(cfg.get("spend_limits"),
                                            "cage config")
        floor = _dec(cfg.get("balance_floor_xah"))
        if floor is None or floor < 0:
            errors.append("cage balance_floor_xah is not a finite "
                          "non-negative value — cage invalid")
        direction = cfg.get("direction")
        if not isinstance(direction, dict):
            errors.append("cage direction is not a dict — cage invalid")
        else:
            for side in ("spend_asset", "accumulate_asset"):
                v = direction.get(side)
                if v is not None and not _valid_asset_id(v):
                    errors.append(f"cage direction {side} {v!r} is not "
                                  f"a canonical asset ID — cage invalid")
        sweep = cfg.get("sweep_address")
        if sweep is not None and not (
                isinstance(sweep, str)
                and C.is_valid_classic_address(sweep)):
            errors.append("cage sweep_address is not a valid address "
                          "— cage invalid")
        if not isinstance(cfg.get("rules"), dict):
            errors.append("cage rules is not a dict — cage invalid")
        return errors

    @staticmethod
    def _validate_limits(limits, where):
        errors = []
        if not isinstance(limits, dict) or not limits:
            return [f"{where} spend_limits is missing or empty "
                    f"— cage invalid"]
        for asset, lim in limits.items():
            if not isinstance(lim, dict):
                errors.append(f"{where} spend_limits[{asset!r}] is not "
                              f"a dict — cage invalid")
                continue
            for key, ceiling in (("per_tx", APPROVED_CEILINGS["per_tx"]),
                                 ("per_day",
                                  APPROVED_CEILINGS["per_day"])):
                v = _dec(lim.get(key))
                if v is None or v <= 0:
                    errors.append(
                        f"{where} spend_limits[{asset!r}].{key} is not "
                        f"a positive finite value — cage invalid")
                elif v > ceiling:
                    errors.append(
                        f"{where} spend_limits[{asset!r}].{key} exceeds "
                        f"the approved ceiling {ceiling} — cage invalid")
        return errors

    # ---------- locking / durable writes ----------

    def _locked(self):
        """Cage-owned cross-process lock (fcntl, the source pattern).

        Returns a context manager; the lock serializes digest claims,
        reservations, outcome updates, and kill engagement across
        processes (F2/F3)."""
        cage = self

        class _Lock:
            def __enter__(self):
                self.f = open(cage.lock_path, "a+")
                fcntl.flock(self.f, fcntl.LOCK_EX)
                return self

            def __exit__(self, *exc):
                try:
                    fcntl.flock(self.f, fcntl.LOCK_UN)
                finally:
                    self.f.close()
                return False

        return _Lock()

    @staticmethod
    def _atomic_write_json(path, obj):
        """Write JSON via a UNIQUE temp path, then os.replace (F2:
        no shared temp path races)."""
        tmp = path.with_name(
            f".{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:12]}")
        tmp.write_text(json.dumps(obj))
        os.replace(tmp, path)

    # ---------- F3: explicit initialization + strict state ----------

    @classmethod
    def initialize(cls, data_dir):
        """Explicit initialization step: creates the schema-versioned
        init marker, cage state, claims store, and spend ledger.
        Evaluation in an uninitialized dir denies (F3). Re-running on
        a healthy initialized dir is a no-op; on a malformed one it
        raises rather than resetting anything."""
        d = Path(data_dir)
        d.mkdir(parents=True, exist_ok=True)
        init_path = d / "cage_init.json"
        if init_path.exists():
            marker = json.loads(init_path.read_text())
            if not isinstance(marker, dict) or \
                    marker.get("schema_version") != SCHEMA_VERSION:
                raise ValueError("existing init marker is malformed "
                                 "— refusing to reinitialize over it")
            return marker
        marker = {"schema_version": SCHEMA_VERSION,
                  "initialized_at": int(time.time())}
        cls._atomic_write_json(init_path, marker)
        state = {"schema_version": SCHEMA_VERSION, "failure_streak": 0,
                 "killed": False, "kill_reason": None, "outcomes": []}
        cls._atomic_write_json(d / "cage_state.json", state)
        cls._atomic_write_json(d / "claims.json",
                               {"schema_version": SCHEMA_VERSION,
                                "claims": {}})
        cls._atomic_write_json(d / "state.json", {"entries": []})
        return marker

    def _check_initialized(self):
        """Returns an error string, or None when initialized and the
        marker matches this cage's configured bot account."""
        try:
            raw = self.init_path.read_text()
        except FileNotFoundError:
            return "cage is not initialized — refusing (F3)"
        except OSError as e:
            return f"cage init marker unreadable ({e}) — refusing"
        try:
            marker = json.loads(raw)
        except json.JSONDecodeError as e:
            return f"cage init marker is corrupt ({e}) — refusing"
        if not isinstance(marker, dict) or \
                marker.get("schema_version") != SCHEMA_VERSION:
            return "cage init marker has an invalid schema — refusing"
        return None

    def _load_cage_state(self):
        """Strict cage-state load. Returns (state, error). Missing or
        malformed state after initialization is an error — state is
        NEVER silently reset to fresh (F3)."""
        try:
            raw = self.state_path.read_text()
        except FileNotFoundError:
            return None, "cage state file is missing after " \
                         "initialization — refusing (F3)"
        except OSError as e:
            return None, f"cage state unreadable ({e}) — refusing"
        try:
            st = json.loads(raw)
        except json.JSONDecodeError as e:
            return None, f"cage state is corrupt ({e}) — refusing"
        if not isinstance(st, dict):
            return None, "cage state has an invalid shape — refusing"
        if st.get("schema_version") != SCHEMA_VERSION:
            return None, "cage state schema_version mismatch — refusing"
        if not _is_int(st.get("failure_streak")) \
                or st["failure_streak"] < 0:
            return None, "cage state failure_streak is not a " \
                         "non-negative integer — refusing"
        if not _is_bool(st.get("killed")):
            return None, "cage state killed is not a boolean — refusing"
        if st.get("kill_reason") is not None and \
                not isinstance(st.get("kill_reason"), str):
            return None, "cage state kill_reason is malformed — refusing"
        outcomes = st.get("outcomes")
        if not isinstance(outcomes, list) or \
                not all(isinstance(o, str) for o in outcomes):
            return None, "cage state outcomes is malformed — refusing"
        return st, None

    def _load_claims(self):
        """Strict claims-store load. Returns (claims_dict, error)."""
        try:
            raw = self.claims_path.read_text()
        except FileNotFoundError:
            return None, "claims file is missing after " \
                         "initialization — refusing (F3)"
        except OSError as e:
            return None, f"claims file unreadable ({e}) — refusing"
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as e:
            return None, f"claims file is corrupt ({e}) — refusing"
        if not isinstance(doc, dict) or \
                doc.get("schema_version") != SCHEMA_VERSION or \
                not isinstance(doc.get("claims"), dict):
            return None, "claims file has an invalid schema — refusing"
        for digest, claim in doc["claims"].items():
            if not (isinstance(digest, str) and len(digest) == 64):
                return None, "claims file has a malformed digest key " \
                             "— refusing"
            if not isinstance(claim, dict) or \
                    claim.get("status") not in (
                        "claimed", "completed", "released"):
                return None, "claims file has a malformed claim " \
                             "record — refusing"
            if not isinstance(claim.get("rid"), str) or \
                    not claim["rid"]:
                return None, "claims file claim has no reservation " \
                             "id — refusing"
            if not _is_time(claim.get("ts")):
                return None, "claims file claim has an invalid " \
                             "timestamp — refusing"
            spends = claim.get("spends")
            if not isinstance(spends, dict) or not all(
                    isinstance(k, str) and _dec(v) is not None
                    and _dec(v) >= 0 for k, v in spends.items()):
                return None, "claims file claim has malformed spends " \
                             "— refusing"
        return doc["claims"], None

    def _save_claims(self, claims):
        self._atomic_write_json(
            self.claims_path,
            {"schema_version": SCHEMA_VERSION, "claims": claims})

    def _validate_spend_ledger(self):
        """Strict cage-side validation of the inherited tracker's
        spend ledger BEFORE the tracker counts or prunes anything
        (F3): every entry must carry a valid status, timestamp,
        amount, and identity. Returns (entries, error)."""
        path = self.data_dir / "state.json"
        try:
            raw = path.read_text()
        except FileNotFoundError:
            return None, "spend ledger is missing after " \
                         "initialization — refusing (F3)"
        except OSError as e:
            return None, f"spend ledger unreadable ({e}) — refusing"
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as e:
            return None, f"spend ledger is corrupt ({e}) — refusing"
        if not isinstance(doc, dict) or \
                not isinstance(doc.get("entries"), list):
            return None, "spend ledger has an invalid shape — refusing"
        for e in doc["entries"]:
            if not isinstance(e, dict):
                return None, "spend ledger entry is not a dict " \
                             "— refusing"
            if not isinstance(e.get("rid"), str) or not e["rid"]:
                return None, "spend ledger entry has no valid " \
                             "reservation id — refusing"
            if not _is_int(e.get("ts")) or e["ts"] < 0:
                return None, "spend ledger entry has an invalid " \
                             "timestamp — refusing"
            if not isinstance(e.get("asset"), str) or not e["asset"]:
                return None, "spend ledger entry has an invalid " \
                             "asset — refusing"
            amt = _dec(e.get("amount"))
            if amt is None or amt < 0:
                return None, "spend ledger entry has an invalid " \
                             "amount — refusing"
            if e.get("status") not in ("pending", "confirmed"):
                return None, "spend ledger entry has an invalid " \
                             "status — refusing"
            if e.get("tx_hash") is not None and \
                    not isinstance(e.get("tx_hash"), str):
                return None, "spend ledger entry has an invalid " \
                             "tx_hash — refusing"
            if e.get("last_ledger") is not None and \
                    not _is_int(e.get("last_ledger")):
                return None, "spend ledger entry has an invalid " \
                             "last_ledger — refusing"
        return doc["entries"], None

    def _pending_xah_commitments(self, entries):
        """XAH already committed by pending reservations that a
        balance view may not yet reflect (F4)."""
        total = Decimal(0)
        for e in entries:
            if e.get("status") == "pending" and e.get("asset") == "XAH":
                total += _dec(e["amount"])
        return total

    # ---------- audit (F7: explicit records, reported success) ----------

    def _audit(self, entry):
        """Append one JSON line to the cage audit log. Returns
        success; never raises. Entries carry only public data."""
        entry = dict(entry)
        entry.setdefault("ts", int(time.time()))
        try:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry, default=str) + "\n")
            return True
        except (OSError, ValueError, TypeError):
            return False

    # ---------- kill switch / outcomes (F3: serialized, atomic) ----------

    def engage_kill(self, reason):
        """Engage the kill switch: KILL file + state flag, updated
        under the cage lock in one durable state write."""
        try:
            with self._locked():
                st, err = self._load_cage_state()
                try:
                    self.kill_path.write_text(json.dumps(
                        {"reason": reason, "ts": int(time.time())}))
                except OSError:
                    pass  # the state flag still engages the kill
                if st is not None:
                    st["killed"] = True
                    st["kill_reason"] = reason
                    try:
                        self._atomic_write_json(self.state_path, st)
                    except OSError:
                        pass
        except OSError:
            try:
                self.kill_path.write_text(json.dumps(
                    {"reason": reason, "ts": int(time.time())}))
            except OSError:
                pass
        self._audit({"event": "kill_engaged", "reason": reason})

    def record_outcome(self, outcome, outcome_id=None):
        """Record a validated outcome, identified by outcome_id (a
        tx hash / ledger identity). Serialized under the cage lock;
        repeat outcome_ids are deduplicated. A failure increments
        the streak and, at the trip threshold, sets killed in the
        SAME durable update — an at-threshold state can never be
        stored un-killed (F3). Returns the resulting cage state."""
        if not isinstance(outcome_id, str) or not outcome_id:
            raise ValueError("record_outcome requires an outcome_id "
                             "(tx identity) — refusing")
        if isinstance(outcome, bool):
            success = outcome
        elif isinstance(outcome, str) and outcome.lower() in (
                "success", "failure"):
            success = outcome.lower() == "success"
        else:
            raise ValueError(f"unknown outcome {outcome!r}")
        err = self._check_initialized()
        if err:
            raise ValueError(err)
        with self._locked():
            st, err = self._load_cage_state()
            if err:
                raise ValueError(err)
            if outcome_id in st["outcomes"]:
                return st  # duplicate outcome: counted once (F3)
            st["outcomes"].append(outcome_id)
            if success:
                st["failure_streak"] = 0
            else:
                st["failure_streak"] = int(st["failure_streak"]) + 1
                trip = int(self.config["auto_trip_failure_streak"])
                if st["failure_streak"] >= trip:
                    st["killed"] = True
                    st["kill_reason"] = (
                        f"validated-failure streak "
                        f"{st['failure_streak']} >= {trip}")
            self._atomic_write_json(self.state_path, st)
            if st.get("killed") and not success:
                try:
                    self.kill_path.write_text(json.dumps(
                        {"reason": st.get("kill_reason"),
                         "ts": int(time.time())}))
                except OSError:
                    pass
        self._audit({"event": "outcome",
                     "outcome": "success" if success else "failure",
                     "outcome_id": outcome_id,
                     "failure_streak": st["failure_streak"],
                     "killed": st["killed"]})
        return st

    def reconcile_claim(self, digest, action, operator=False):
        """Operator-only reconciliation of an unresolved claim (F2).
        The decision layer cannot release claims: operator must be
        exactly True. action is 'complete' or 'release'. Returns
        True when the claim was updated."""
        if operator is not True:
            return False
        if action not in ("complete", "release"):
            return False
        with self._locked():
            claims, err = self._load_claims()
            if err or digest not in claims:
                return False
            claim = claims[digest]
            if claim["status"] != "claimed":
                return False
            if action == "release":
                self.tracker.release_reservation(claim["rid"])
                claim["status"] = "released"
            else:
                claim["status"] = "completed"
            self._save_claims(claims)
        self._audit({"event": "claim_reconciled", "tx_sha256": digest,
                     "action": action})
        return True

    # ---------- helpers ----------

    def _limits(self):
        return self.config.get("spend_limits") or \
            self.policy.get("spend_limits") or {}

    def _effective_policy(self):
        return {"spend_limits": self._limits()}

    # ---------- the cage evaluation (F7: never raises) ----------

    def evaluate(self, prop, prop_path, context=None):
        """Run all cage checks; sign at most once, only on a full
        pass. Returns a result dict and NEVER raises for malformed
        inputs — bad shapes come back as denials. The final audit
        record is always attempted; result['audit_final_recorded']
        reports whether it landed."""
        result = {"allowed": False, "denials": [], "rid": None,
                  "signature": None, "tx_sha256": None,
                  "rule_slot": None, "warnings": [],
                  "audit_final_recorded": False,
                  "audit_authorized_recorded": False,
                  "completion_recorded": False,
                  "retained_for_reconciliation": False}
        if isinstance(context, dict):
            slot = context.get("rule_slot")
            result["rule_slot"] = slot if isinstance(slot, str) else None
            if isinstance(prop, dict) and \
                    isinstance(prop.get("tx_sha256"), str):
                result["tx_sha256"] = prop["tx_sha256"]
        try:
            self._evaluate_inner(prop, prop_path, context, result)
        except Exception as e:  # last-resort fail-closed (F7)
            result["allowed"] = False
            result["denials"].append(
                f"cage internal error ({e}) — refusing")
        result["audit_final_recorded"] = self._audit({
            "event": "evaluate_final",
            "rule_slot": result["rule_slot"],
            "tx_sha256": result["tx_sha256"],
            "verdict": "pass" if result["allowed"] else "deny",
            "denials": list(result["denials"]),
            "rid": result["rid"],
            "warnings": list(result["warnings"])})
        return result

    def _evaluate_inner(self, prop, prop_path, context, result):
        denials = result["denials"]

        # --- 0. input shapes, config validity, initialization ---
        if not isinstance(context, dict):
            denials.append("context is not a dict — refusing")
            return
        slot = context.get("rule_slot")
        if slot is not None and not isinstance(slot, str):
            denials.append("rule_slot is not a string — refusing")
            return
        if not isinstance(prop, dict):
            denials.append("proposal envelope is not a dict — refusing")
            return
        if prop_path is None or not isinstance(
                prop_path, (str, os.PathLike)):
            denials.append("proposal path is missing or invalid "
                           "— refusing")
            return
        if self.config_errors:
            denials += [f"invalid cage configuration: {e}"
                        for e in self.config_errors]
            return
        init_err = self._check_initialized()
        if init_err:
            denials.append(init_err)
            return

        # decision clock (F5): one injected `now` for every time check
        now = context.get("now", time.time())
        if not _is_time(now):
            denials.append("decision clock `now` is not a finite "
                           "number — refusing")
            return
        now = float(now)

        # --- 1. kill switch: config flag, KILL file, cage state ---
        if self.config.get("kill_switch"):
            denials.append("kill switch engaged in cage config "
                           "— refusing")
            return
        if self.kill_path.exists():
            denials.append("kill switch KILL file present — refusing")
            return
        state, err = self._load_cage_state()
        if err:
            denials.append(err)
            return
        if state.get("killed"):
            denials.append("kill switch engaged in cage state "
                           "— refusing")
            return
        trip = int(self.config["auto_trip_failure_streak"])
        if int(state["failure_streak"]) >= trip:
            # Belt-and-braces (F3): an at-threshold streak must never
            # authorize, even if a killed flag were somehow absent.
            denials.append("failure streak is at the auto-trip "
                           "threshold — refusing")
            return

        # --- 2. envelope verify + invariants (source, unmodified) ---
        try:
            tx = C.verify_proposal(prop, Path(prop_path))
        except Exception as e:  # ProposalError / KeyError / etc.
            denials.append(f"envelope verification failed: {e}")
            return
        result["tx_sha256"] = C.tx_sha256(tx)
        if prop.get("tx_sha256") != result["tx_sha256"]:
            denials.append("tx digest differs from envelope — refusing")
            self.engage_kill("envelope/tx digest mismatch")
            return
        try:
            C.verify_envelope_invariants(prop, tx, TESTNET_ID)
        except Exception as e:
            denials.append(f"envelope invariants failed: {e}")
        # TTL measured against the decision clock (F5)
        ttl = self.policy["proposal_ttl_seconds"]
        created = prop.get("created_at")
        if not _is_time(created):
            denials.append("proposal created_at is invalid — refusing")
        else:
            age = now - float(created)
            if age > ttl:
                denials.append(
                    f"proposal is {int(age)}s old, older than TTL "
                    f"{ttl}s — rebuild it")
            if age < -300:
                denials.append("proposal created_at is too far in "
                               "the future — refusing")

        # --- F1: the tx must belong to the configured bot account ---
        bot = self.config.get("bot_account")
        if prop.get("account") != bot or tx.get("Account") != bot:
            denials.append(
                "envelope/transaction account does not match the "
                "configured bot account — refusing (F1)")

        ttype = tx.get("TransactionType")

        # --- 3. network: testnet only, in config, policy, envelope ---
        if self.policy.get("network_lock") != TESTNET:
            denials.append("policy network_lock is not xahau-testnet "
                           "— refusing")
        if prop.get("network") != TESTNET:
            denials.append(
                f"proposal network {prop.get('network')!r} is not "
                f"{TESTNET!r} — refusing")
        if tx.get("NetworkID") != TESTNET_ID:
            denials.append(
                f"transaction NetworkID {tx.get('NetworkID')} != "
                f"{TESTNET_ID} — refusing")

        # --- rule slot: named, known, boolean-ON, matching tx type ---
        rules = self.config.get("rules") or {}
        if slot is None:
            denials.append("no rule slot named in context — refusing")
        elif slot not in RULE_SLOTS:
            denials.append(f"unknown rule slot {slot!r} — refusing")
        elif slot in self.slot_errors:
            denials.append(self.slot_errors[slot])
        elif (rules.get(slot) or {}).get("on") is not True:
            denials.append(f"rule slot {slot} is OFF — refusing")
        elif ttype not in RULE_SLOTS[slot]:
            denials.append(
                f"rule slot {slot} may not invoke {ttype} — refusing")

        # --- 4. narrowed tx types ---
        if ttype not in NARROWED_TX_TYPES:
            denials.append(
                f"TransactionType {ttype!r} is not in the autobot "
                f"allowlist {sorted(NARROWED_TX_TYPES)} — refusing")

        # --- 5. tx shape (source schemas) + amount sanity ---
        if ttype in NARROWED_TX_TYPES:
            denials += C.validate_tx_shape(tx, NARROWED_TX_TYPES)
            try:
                denials += C.validate_amounts(tx)
            except Exception as e:
                denials.append(f"amount validation failed: {e}")

        spends = None
        if ttype in NARROWED_TX_TYPES:
            try:
                spends = C.tx_spends(tx)
            except Exception as e:
                denials.append(f"could not compute spends: {e}")

        # --- 6. fee cap (effective cap already ceiling-validated) ---
        max_fee = self.config.get("max_fee_drops")
        fee = tx.get("Fee")
        if not (isinstance(fee, str) and fee.isdigit()):
            denials.append(f"fee {fee!r} is not a drops integer "
                           f"— refusing")
        elif int(fee) > int(max_fee):
            denials.append(
                f"fee {fee} drops exceeds max_fee_drops {max_fee}")

        # --- 7. per-tx cap ---
        limits = self._limits()
        if spends is not None:
            for asset, amt in spends.items():
                lim = limits.get(asset)
                if lim is None:
                    denials.append(
                        f"no spend limit configured for {asset} "
                        f"— fail closed")
                elif amt > _dec(lim.get("per_tx")):
                    denials.append(
                        f"{asset} spend {amt} > per-tx limit "
                        f"{lim.get('per_tx')}")

        # --- strict spend-ledger validation before tracker use (F3)
        entries, lerr = self._validate_spend_ledger()
        if lerr:
            denials.append(lerr)
            entries = None

        # --- 8. daily cap (check only; reservation comes later) ---
        if spends is not None and entries is not None:
            try:
                denials += self.tracker.check(
                    spends, self._effective_policy())
            except C.CorruptStateError as e:
                denials.append(f"spend ledger corrupt: {e}")
                self.engage_kill("corrupt spend ledger")
            except Exception as e:
                denials.append(f"spend tracker check failed: {e}")

        # --- 9. destination allowlist (Payment) ---
        if ttype == "Payment":
            dest = tx.get("Destination")
            allow = self.policy.get("destination_allowlist") or []
            if not allow:
                denials.append(
                    "destination allowlist is empty — no payments "
                    "until destinations are allowlisted")
            elif not any(e.get("address") == dest and
                         e.get("destination_tag") ==
                         tx.get("DestinationTag") for e in allow):
                denials.append(
                    f"destination {dest} is not allowlisted — refusing")
            if slot == "R4":
                sweep = self.config.get("sweep_address")
                if not sweep:
                    denials.append(
                        "R4 sweep address is not configured — refusing")
                elif dest != sweep:
                    denials.append(
                        f"R4 sweep may only go to the configured sweep "
                        f"address — refusing payment to {dest}")

        # --- 10. OfferCreate venue rule (F1/F5) ---
        if ttype == "OfferCreate":
            denials += self._offer_checks(tx, context, now)

        # --- 11. balance floor, for EVERY tx (F1/F4) ---
        balance_ev, berr = self._balance_evidence(context, now)
        if berr:
            denials.append(berr)
        elif entries is not None and spends is not None:
            denials += self._floor_denials(
                tx, spends, balance_ev, entries)

        # --- 12. duplicate / replay (pre-check; the authoritative
        # claim happens under the cage lock below, F2) ---
        claims, cerr = self._load_claims()
        if cerr:
            denials.append(cerr)
        elif result["tx_sha256"] in claims and \
                claims[result["tx_sha256"]]["status"] in (
                        "claimed", "completed"):
            denials.append(
                f"tx {result['tx_sha256'][:12]}… is already claimed "
                f"or signed — duplicate refused")

        if denials:
            return

        # === all checks passed: claim + reserve atomically (F2/F4),
        # then audit authorization, then sign ONCE ===
        digest = result["tx_sha256"]
        rid = None
        with self._locked():
            # re-validate everything stateful under the lock
            state2, err2 = self._load_cage_state()
            if err2:
                denials.append(err2)
                return
            if state2.get("killed") or self.kill_path.exists():
                denials.append("kill switch engaged — refusing")
                return
            claims, cerr = self._load_claims()
            if cerr:
                denials.append(cerr)
                return
            existing = claims.get(digest)
            if existing and existing["status"] in ("claimed",
                                                   "completed"):
                denials.append(
                    "tx digest was claimed concurrently — duplicate "
                    "refused (F2)")
                return
            entries2, lerr2 = self._validate_spend_ledger()
            if lerr2:
                denials.append(lerr2)
                return
            # floor re-check inside the lock: commitments and this
            # debit are counted together against the balance view,
            # and the headroom is reserved in this same section (F4)
            denials += self._floor_denials(tx, spends, balance_ev,
                                           entries2)
            if denials:
                return
            try:
                reserve_denials, rid = self.tracker.try_reserve(
                    spends, self._effective_policy())
            except C.CorruptStateError as e:
                # NB: no engage_kill here — we already hold the cage
                # lock, and engage_kill takes it again on a separate
                # descriptor (self-deadlock). Deny; the outer check
                # path engages the kill on the next evaluation.
                denials.append(f"spend ledger corrupt at reserve: {e}")
                return
            if reserve_denials:
                denials += reserve_denials
                return
            result["rid"] = rid
            claims[digest] = {
                "status": "claimed", "rid": rid, "ts": now,
                "rule_slot": slot,
                "spends": {k: str(v) for k, v in spends.items()},
                "signature": None}
            try:
                self._save_claims(claims)
            except OSError as e:
                self.tracker.release_reservation(rid)
                result["rid"] = None
                denials.append(
                    f"could not durably claim the tx digest ({e}) "
                    f"— refusing to sign")
                return

        # authorization audit record: explicit, and it must land
        # BEFORE the signer is called (F7)
        if not self._audit({
                "event": "signing_authorized", "rule_slot": slot,
                "tx_sha256": digest, "verdict": "pass",
                "denials": [], "rid": rid,
                "quote": context.get("quote")}):
            released = self._release_claim(digest, rid)
            result["rid"] = None
            if not released:
                result["retained_for_reconciliation"] = True
            denials.append("authorization audit record is not "
                           "writable — refusing to sign")
            return
        result["audit_authorized_recorded"] = True

        try:
            signature = self.signer.sign(tx)
        except Exception as e:
            released = self._release_claim(digest, rid)
            result["rid"] = None
            if not released:
                result["retained_for_reconciliation"] = True
            denials.append(f"signer raised: {e} — reservation "
                           f"{'released' if released else 'retained'}")
            return
        result["signature"] = signature
        result["allowed"] = True

        # completion record: if it cannot be written, the claim and
        # reservation are RETAINED for reconciliation — never
        # auto-released after a signature exists (F2/F7)
        try:
            with self._locked():
                claims, cerr = self._load_claims()
                if cerr:
                    raise OSError(cerr)
                claims[digest]["status"] = "completed"
                claims[digest]["signature"] = signature
                self._complete_claim(claims)
            result["completion_recorded"] = True
        except Exception as e:
            result["retained_for_reconciliation"] = True
            result["warnings"].append(
                f"completion record failed ({e}) — claim and "
                f"reservation retained for reconciliation")
        self._audit({
            "event": "signing_completed", "rule_slot": slot,
            "tx_sha256": digest, "rid": rid,
            "completion_recorded": result["completion_recorded"]})

    def _complete_claim(self, claims):
        """Persist the claims store after a successful sign. Split
        out so completion-write failures are testable (F2)."""
        self._save_claims(claims)

    def _release_claim(self, digest, rid):
        """Release a reservation + claim that never produced a
        signature. Returns False (claim retained) on any failure."""
        try:
            with self._locked():
                claims, err = self._load_claims()
                if err:
                    return False
                self.tracker.release_reservation(rid)
                if digest in claims:
                    claims[digest]["status"] = "released"
                    self._save_claims(claims)
            return True
        except Exception:
            return False

    # ---------- venue rule (check 10, F1/F5) ----------

    def _offer_checks(self, tx, context, now):
        denials = []
        direction = self.config.get("direction") or {}
        spend_asset = direction.get("spend_asset")
        accum_asset = direction.get("accumulate_asset")
        if not spend_asset or not accum_asset:
            return ["offer direction is not fully configured in the "
                    "cage config — refusing"]
        gets, pays = tx.get("TakerGets"), tx.get("TakerPays")
        gets_key = canonical_asset(gets)
        pays_key = canonical_asset(pays)
        if gets_key is None or pays_key is None:
            return ["offer amounts do not carry canonical asset "
                    "identities — refusing (F5)"]
        try:
            gets_val = C.amount_value(gets)
            pays_val = C.amount_value(pays)
        except Exception as e:
            return [f"offer amounts are not readable: {e}"]
        if gets_val <= 0 or pays_val <= 0:
            return ["offer amounts must be positive — refusing"]
        if gets_key != spend_asset or pays_key != accum_asset:
            denials.append(
                f"offer direction {gets_key} -> {pays_key} does not "
                f"match configured direction {spend_asset} -> "
                f"{accum_asset} — refusing")
            return denials
        # F1: the quote must be a recorded evidence object, bound to
        # network, book (canonical asset pair), source, observation
        # identity, timestamp, and price — all mandatory.
        quote = context.get("quote")
        if not isinstance(quote, dict):
            denials.append("no quote evidence in context — refusing "
                           "(F1)")
            return denials
        if not isinstance(quote.get("source"), str) or \
                not quote["source"]:
            denials.append("quote evidence has no source — refusing "
                           "(F1)")
        if quote.get("network") != TESTNET:
            denials.append("quote evidence network is not "
                           "xahau-testnet — refusing (F1)")
        if quote.get("spend_asset") != spend_asset or \
                quote.get("accumulate_asset") != accum_asset:
            denials.append("quote evidence asset pair does not match "
                           "the configured book — refusing (F1)")
        if not isinstance(quote.get("observation_id"), str) or \
                not quote["observation_id"]:
            denials.append("quote evidence has no observation/ledger "
                           "identity — refusing (F1)")
        qprice = _dec(quote.get("price"))
        if qprice is None or qprice <= 0:
            denials.append("quote evidence price is invalid "
                           "— refusing")
            return denials
        qts = quote.get("timestamp")
        if not _is_time(qts):
            denials.append("quote evidence timestamp is not a finite "
                           "number — refusing (F5)")
            return denials
        max_age = int(self.config["quote_max_age_seconds"])
        age = now - float(qts)
        if age < 0 or age > max_age:
            denials.append(
                f"quote evidence is stale ({int(age)}s old, max "
                f"{max_age}s) — refusing")
            return denials
        # exact price comparison on the amounts the ledger will
        # interpret: TakerGets is sold, TakerPays is bought (F5)
        offer_price = gets_val / pays_val
        if offer_price > qprice:
            denials.append(
                f"offer price {offer_price} (spend per accumulate) "
                f"is worse than limit price {qprice} from the quote "
                f"evidence — refusing")
        # Expiration: REQUIRED, strict unsigned-32-bit int, and the
        # remaining life is measured from DECISION time (F5)
        exp = tx.get("Expiration")
        if exp is None:
            denials.append("offer has no Expiration — refusing")
            return denials
        if not _is_int(exp) or exp < 0 or exp > 4294967295:
            denials.append(f"offer Expiration {exp!r} is not an "
                           f"unsigned 32-bit integer — refusing (F5)")
            return denials
        exp_unix = exp + C.RIPPLE_EPOCH
        max_exp = int(self.config["offer_max_expiry_seconds"])
        remaining = exp_unix - now
        if remaining <= 0:
            denials.append("offer Expiration is not after the "
                           "decision time — refusing (F5)")
        elif remaining > max_exp:
            denials.append(
                f"offer remaining life {int(remaining)}s exceeds "
                f"max {max_exp}s (24h) from decision time "
                f"— refusing (F5)")
        return denials

    # ---------- balance evidence + floor (checks 11, F1/F4) ----------

    def _balance_evidence(self, context, now):
        """Validate the bound balance evidence object. Returns
        (evidence_dict, error). Unbound caller assertions (bare
        balance_xah / reserve_xah) are NOT accepted (F1)."""
        ev = context.get("balance_evidence")
        if ev is None:
            if "balance_xah" in context or "reserve_xah" in context:
                return None, "unbound balance assertions are not " \
                             "accepted — balance_evidence is " \
                             "required (F1)"
            return None, "no balance evidence in context — refusing " \
                         "(F1)"
        if not isinstance(ev, dict):
            return None, "balance evidence is not a dict — refusing"
        if ev.get("account") != self.config.get("bot_account"):
            return None, "balance evidence account does not match " \
                         "the configured bot account — refusing (F1)"
        if ev.get("network") != TESTNET:
            return None, "balance evidence network is not " \
                         "xahau-testnet — refusing (F1)"
        if not _is_int(ev.get("ledger_index")) or \
                ev["ledger_index"] <= 0:
            return None, "balance evidence has no validated ledger " \
                         "index — refusing (F1)"
        ts = ev.get("timestamp")
        if not _is_time(ts):
            return None, "balance evidence timestamp is not a " \
                         "finite number — refusing (F1/F5)"
        age = now - float(ts)
        if age < 0 or age > BALANCE_MAX_AGE_SECONDS:
            return None, f"balance evidence is stale ({int(age)}s " \
                         f"old, max {BALANCE_MAX_AGE_SECONDS}s) " \
                         f"— refusing (F1)"
        balance = _dec(ev.get("balance_xah"))
        reserve = _dec(ev.get("reserve_xah"))
        if balance is None or reserve is None:
            return None, "balance evidence values are not finite " \
                         "numbers — refusing (F4)"
        if balance < 0 or reserve < 0:
            return None, "balance evidence values must be " \
                         "non-negative — refusing (F4)"
        return {"balance": balance, "reserve": reserve}, None

    def _floor_denials(self, tx, spends, balance_ev, entries):
        """Balance floor for EVERY tx (F4): the fee counts, pending
        commitments count, and OfferCreate adds the resting-offer
        object reserve to the post-tx requirement."""
        if spends is None:
            return ["spends unavailable for balance check — refusing"]
        debit = spends.get("XAH", Decimal(0))
        committed = self._pending_xah_commitments(entries)
        post_reserve = balance_ev["reserve"]
        if tx.get("TransactionType") == "OfferCreate":
            post_reserve += OFFER_OBJECT_RESERVE_XAH
        floor = _dec(self.config.get("balance_floor_xah", "0"))
        required = BASE_RESERVE_XAH + post_reserve + floor
        after = balance_ev["balance"] - committed - debit
        if after < required:
            return [f"balance floor breach: balance "
                    f"{balance_ev['balance']} - pending commitments "
                    f"{committed} - this debit {debit} = {after} XAH "
                    f"< required floor {required} XAH (1 base + "
                    f"{post_reserve} reserves + {floor} floor) "
                    f"— refusing (F4)"]
        return []
