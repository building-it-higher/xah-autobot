#!/usr/bin/env python3
"""autobot_cage: the caged-autonomy gate for the XAH Autobot Trader (T1).

Implements Cage Spec v0.1 (approved by Mike 2026-12-14, Grok = A:
proposes, deterministic rules dispose), as revised by SOL's audits:
REVISE on ad6f783 (F1-F7, fix round 1, head d923bfd) and REVISE on
d923bfd (F1-F7 remainders, this fix round 2). Given a proposal
envelope, a policy, a cage config, and a context that may only
REFERENCE trusted evidence, this module runs EVERY cage check in
spec section 3 order BEFORE a signer is ever called. Any failed,
missing, corrupt, or ambiguous input denies — fail closed, always.

Fix-round-2 design points:
- F1: evidence and time live OUTSIDE the proposal path. The cage is
  constructed with a trusted evidence reader (quote / balance /
  rule-trigger records resolved by reference ID) and a trusted
  clock. The proposal context may only carry references
  (observation_id, ledger_index, trigger_id); raw caller-supplied
  quote/balance/clock values are denied. The rule slot is
  established by the trusted trigger record; the context slot must
  match it.
- F2: claims have distinct states — `claimed` (reserved, pre-
  handoff), `active` (signer handoff in progress, carrying a
  handoff token + reservation id), `unresolved` (signer outcome or
  completion uncertain, awaiting reconciliation), `completed`,
  `released`. Reconciliation refuses `active` claims, requires
  operator authority from a construction-time operator verifier
  (a caller-supplied boolean is NOT authority), and binds to the
  exact claim id + reservation id + expected status. Claim +
  reservation are persisted as one journaled transaction: a journal
  intent (fsynced file + directory) precedes the reservation, the
  claim write completes it, and any partial state detected on load
  (leftover journal, orphan reservation) blocks evaluation until
  an operator resolves it. Only a dedicated PreResultFailure from
  the signer releases a claim; any other signer exception leaves
  the claim `unresolved` (SOL's signer-exception ruling).
- F3: initialization runs under the cage lock, refuses over ANY
  pre-existing state in the data dir, writes the init marker LAST
  (every write fsynced), and binds the initialized state to the
  configured bot account + network, re-validated on every
  evaluation. The signer handoff is synchronized: immediately
  before the signer call, under the lock, kill state is re-checked
  and the claim transitions to `active` — a kill recorded before
  the handoff prevents the signer call. Outcomes are accepted only
  from a construction-time trusted outcome verifier.
- F4: every reservation/claim persists its potential owner-reserve
  increase (0.2 XAH for an OfferCreate, else 0) in the same locked
  transaction as the claim; the balance floor sums the reserve
  increases of ALL outstanding claims whose increase the current
  balance view does not yet reflect (view ledger index <= the
  ledger index the claim was checked against), plus pending spend
  commitments, plus the current tx's own increase.
- F5: price comparison is exact — Fraction arithmetic built from
  the decimal strings, cross-multiplied, NO division rounding.
  Issued amounts must be ledger-representable before comparison:
  after stripping trailing zeros, at most 15 significant digits and
  an adjusted exponent in [-96, 80] (the ledger IOU bounds this
  cage enforces; stated here per the audit ask). Spend accounting
  is cage-side with canonical asset keys (exact currency string —
  full 40-hex for nonstandard codes — plus issuer), never the
  inherited display-based keys.
- F6: config + policy are deep-copied and frozen at construction
  (later mutation of the caller's objects has no effect). Effective
  fee cap and spend limits are the STRICTEST of cage config and
  policy; effective tx types are the intersection of the cage's
  narrowed list and the policy's allowed list.
- F7: authorization, completion, and final are separate audit
  records with separately reported results
  (claim_completion_recorded, completion_audit_recorded,
  audit_final_recorded). A usable result requires a recorded
  terminal completion: if claim completion or its audit record
  fails, the result is `allowed` (the authorization fact) but NOT
  usable — the token is withheld and the claim + reservation are
  retained as `unresolved`.

This module contains NO real signing code, NO key material handling,
NO network access, and NO submission path. The only signer shipped
here is StubSigner, a test double that counts calls and returns a
clearly fake stub string. A real signer is a later, separately gated
phase (T3) and does not belong in this file.

Reuse: envelope verification, invariants, tx shape schemas, amount
validation, and the rolling-24h SpentTracker are reused from
xahau_common, unmodified. Where the inherited tracker trusts its
stored entries or keys spends by display label, the cage validates
strictly and accounts canonically cage-side (F3/F5).
"""
import copy
import fcntl
import json
import math
import os
import sys
import time
import uuid
from decimal import Decimal, InvalidOperation, localcontext
from fractions import Fraction
from pathlib import Path
from types import MappingProxyType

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
CLAIM_STATUSES = ("claimed", "active", "unresolved", "completed",
                  "released")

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


class PreResultFailure(Exception):
    """Dedicated signal that a signer failed BEFORE it could produce
    any result (SOL's signer-exception ruling, fix round 2). Only
    this signal releases a reservation/claim; every other signer
    exception is treated as an uncertain outcome and the claim is
    retained as `unresolved`."""


class StubSigner:
    """Test double signer. Counts calls, records tx digests, and
    returns a clearly fake stub string. It holds no key material and
    produces nothing a ledger would accept. With fail_pre_result it
    raises PreResultFailure — its guaranteed pre-result failure mode
    (the constrained T1 stub contract SOL's ruling accepts)."""

    def __init__(self, fail_pre_result=False):
        self.calls = 0
        self.signed = []
        self.fail_pre_result = fail_pre_result

    def sign(self, tx):
        self.calls += 1
        if self.fail_pre_result:
            raise PreResultFailure("stub signer pre-result failure")
        digest = C.tx_sha256(tx)
        self.signed.append(digest)
        return "STUBSIG:" + digest


# ---------- small strict-type helpers ----------

def _is_bool(v):
    return isinstance(v, bool)


def _is_dictlike(v):
    """True for plain dicts and frozen mapping-proxy snapshots."""
    return isinstance(v, (dict, MappingProxyType))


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


def _ledger_representable(d):
    """Ledger-representability rule enforced by this cage for issued
    amounts (F5): the value, after stripping trailing zeros, has at
    most 15 significant digits and an adjusted exponent (power of
    ten of its most significant digit) within [-96, 80]."""
    if d is None or not d.is_finite() or d <= 0:
        return False
    with localcontext() as ctx:
        ctx.prec = 60
        n = d.normalize()
    digits = n.as_tuple().digits
    if len(digits) > 15:
        return False
    adjusted = n.adjusted()
    return -96 <= adjusted <= 80


def canonical_asset(amount):
    """Canonical asset ID for a tx amount: 'XAH' for native drops, or
    'CUR.issuer' with CUR the EXACT ledger currency string (full
    40-hex for nonstandard codes). Display labels are never used, so
    two distinct currency codes that render to the same text stay
    distinct (F5). Issued amounts must be ledger-representable.
    Returns None for a malformed amount."""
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
        v = _dec(amount.get("value"))
        if v is None or not _ledger_representable(v):
            return None
        cur_id = cur.upper() if len(cur) == 40 else cur
        return f"{cur_id}.{issuer}"
    return None


def canonical_tx_spends(tx):
    """Cage-side spend accounting with CANONICAL asset keys (F5):
    same spend semantics as the inherited tx_spends (offers spend
    TakerGets; Payment/URITokenBuy spend Amount; Remit spends every
    entry; the fee always spends native XAH), but keys are canonical
    asset IDs, never display labels. Raises ValueError on a
    malformed amount."""
    spends = {}

    def add(amount):
        key = canonical_asset(amount)
        if key is None:
            raise ValueError("amount has no canonical asset identity")
        spends[key] = spends.get(key, Decimal(0)) + C.amount_value(amount)

    ttype = tx.get("TransactionType")
    if ttype == "OfferCreate":
        add(tx.get("TakerGets"))
    elif ttype in ("Payment", "URITokenBuy"):
        add(tx.get("Amount"))
    elif ttype == "Remit":
        for entry in tx.get("Amounts", []) or []:
            inner = entry.get("AmountEntry") if isinstance(entry, dict) \
                else None
            if not isinstance(inner, dict):
                raise ValueError("malformed Remit entry")
            add(inner.get("Amount"))
    spends["XAH"] = spends.get("XAH", Decimal(0)) + \
        C.drops_to_xah(tx.get("Fee", "0"))
    return spends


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


def _normalize_limit_key(key):
    """Normalize a spend-limit table key to a canonical asset ID:
    'XAH', a 3-char or 40-hex currency + issuer, or a plain currency
    NAME (e.g. 'EURGH') encoded to its 40-hex ledger code. Returns
    None for a malformed key."""
    if not isinstance(key, str):
        return None
    if key == "XAH":
        return "XAH"
    if "." not in key:
        return None
    cur, issuer = key.rsplit(".", 1)
    if not C.is_valid_classic_address(issuer):
        return None
    if len(cur) == 40 and all(c in "0123456789abcdefABCDEF" for c in cur):
        return f"{cur.upper()}.{issuer}"
    if len(cur) == 3 and cur.isascii() and cur.isalnum():
        return f"{cur}.{issuer}"
    try:
        return f"{C.currency_code(cur)}.{issuer}"
    except Exception:
        return None


def _freeze(obj):
    """Recursively freeze a snapshot: dicts become mapping proxies,
    lists/tuples become tuples, sets become frozensets (F6)."""
    if isinstance(obj, dict):
        return MappingProxyType({k: _freeze(v) for k, v in obj.items()})
    if isinstance(obj, (list, tuple)):
        return tuple(_freeze(v) for v in obj)
    if isinstance(obj, (set, frozenset)):
        return frozenset(obj)
    return obj


def _exact_fraction(amount):
    """Exact Fraction for a tx amount in its own units (native drops
    converted to XAH). No division rounding anywhere (F5)."""
    if isinstance(amount, str):
        return Fraction(int(amount), 1000000)
    return Fraction(Decimal(str(amount["value"])))




class Cage:
    """The cage. One instance per data dir / policy / config.

    Construction-time trusted interfaces (F1/F2/F3):
    - evidence_reader: object with get_trigger(trigger_id),
      get_balance(account, ledger_index), and
      get_quote(observation_id) methods returning record dicts (or
      None). Records are resolved OUTSIDE the proposal path.
    - clock: callable returning the decision time (or an object with
      a now() method). Defaults to time.time.
    - operator_verifier: callable proof -> bool (or object with
      verify(proof)). Authenticates reconciliation. A boolean proof
      is never authority.
    - outcome_verifier: callable outcome_id -> verdict (or object
      with get_outcome(outcome_id)); verdicts are True/False or the
      strings 'success'/'failure'. Anything else denies the outcome.
    """

    def __init__(self, data_dir, policy, config=None, signer=None,
                 evidence_reader=None, clock=None,
                 operator_verifier=None, outcome_verifier=None):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        # F6: deep-copy + freeze snapshots of policy and config. The
        # cage decides from the snapshots ONLY; later mutation of
        # the caller's objects cannot change a validated decision.
        cfg = default_cage_config()
        if isinstance(config, dict):
            config = copy.deepcopy(config)
            for k, v in config.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    merged = dict(cfg[k])
                    merged.update(v)
                    cfg[k] = merged
                else:
                    cfg[k] = v
        self._config_snapshot = _freeze(cfg)
        self._policy_snapshot = _freeze(copy.deepcopy(policy)) \
            if isinstance(policy, dict) else policy
        self.config = self._config_snapshot
        self.policy = self._policy_snapshot
        self.signer = signer if signer is not None else StubSigner()
        self.evidence_reader = evidence_reader
        self.clock = clock
        self.operator_verifier = operator_verifier
        self.outcome_verifier = outcome_verifier
        # Test/operator hook invoked (outside the lock) immediately
        # before the synchronized signer handoff (F3).
        self.pre_handoff_hook = None
        self.kill_path = self.data_dir / "KILL"
        self.state_path = self.data_dir / "cage_state.json"
        self.claims_path = self.data_dir / "claims.json"
        self.init_path = self.data_dir / "cage_init.json"
        self.journal_path = self.data_dir / "claim_journal.json"
        self.lock_path = self.data_dir / "cage.lock"
        self.audit_path = self.data_dir / "cage_audit.log"
        self.tracker = C.SpentTracker(
            state_path=self.data_dir / "state.json",
            lock_path=self.data_dir / "state.lock")
        # F6: config + policy are validated ONCE, here. Any problem
        # makes the cage invalid and every evaluation denies.
        self.config_errors = self._validate_config_and_policy()
        # Effective (strictest) limits + effective tx types, computed
        # from the snapshots (F6). Meaningful only when valid.
        self.effective_fee_cap = None
        self.effective_limits = {}
        self.effective_tx_types = []
        if not self.config_errors:
            self.effective_fee_cap = min(
                int(self.config["max_fee_drops"]),
                int(self.policy["max_fee_drops"]))
            self.effective_limits = self._compute_effective_limits()
            self.effective_tx_types = [
                t for t in NARROWED_TX_TYPES
                if t in list(self.policy["allowed_tx_types"])]
        # Rule slots whose activation value is not boolean True are
        # denied per-slot (a string "false" must never enable a slot).
        self.slot_errors = {}
        rules = self.config.get("rules")
        if _is_dictlike(rules):
            for slot, entry in rules.items():
                on = entry.get("on") if _is_dictlike(entry) else None
                if not _is_bool(on):
                    self.slot_errors[slot] = (
                        f"rule slot {slot} activation value {on!r} is "
                        f"not a boolean — slot denied")

    # ---------- trusted interface plumbing (F1/F2/F3) ----------

    def _now(self):
        """The trusted decision clock. Never caller-supplied."""
        c = self.clock
        try:
            if c is None:
                return float(time.time())
            if callable(c):
                return float(c())
            if hasattr(c, "now"):
                return float(c.now())
        except Exception:
            return None
        return None

    def _reader_fetch(self, kind, *args):
        """Resolve one record through the trusted evidence reader.
        Returns the record dict, or None (missing reader / missing or
        malformed record all fail closed)."""
        r = self.evidence_reader
        if r is None:
            return None
        method = {"trigger": "get_trigger", "balance": "get_balance",
                  "quote": "get_quote"}[kind]
        try:
            fn = getattr(r, method, None)
            if not callable(fn):
                return None
            rec = fn(*args)
        except Exception:
            return None
        return rec if isinstance(rec, dict) else None

    def _operator_ok(self, proof):
        """Authenticate operator authority via the construction-time
        verifier. A boolean proof is NEVER authority (F2)."""
        if isinstance(proof, bool) or proof is None:
            return False
        v = self.operator_verifier
        if v is None:
            return False
        try:
            if callable(v):
                return v(proof) is True
            if hasattr(v, "verify"):
                return v.verify(proof) is True
        except Exception:
            return False
        return False

    def _verified_outcome(self, outcome_id):
        """Resolve a validated outcome through the trusted outcome
        verifier. Returns True (success), False (failure), or None
        (unverifiable — caller-supplied verdicts are never read)."""
        v = self.outcome_verifier
        if v is None:
            return None
        try:
            if callable(v):
                verdict = v(outcome_id)
            elif hasattr(v, "get_outcome"):
                verdict = v.get_outcome(outcome_id)
            else:
                return None
        except Exception:
            return None
        if isinstance(verdict, bool):
            return verdict
        if isinstance(verdict, str) and verdict.lower() in (
                "success", "failure"):
            return verdict.lower() == "success"
        return None

    # ---------- F6: one-time config / policy validation ----------

    def _validate_config_and_policy(self):
        errors = []
        cfg, pol = self.config, self.policy
        if not _is_dictlike(pol):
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
        if not isinstance(pol.get("allowed_tx_types"), (list, tuple)) or \
                not all(isinstance(t, str)
                        for t in pol["allowed_tx_types"]):
            errors.append("policy allowed_tx_types is not a list of "
                          "strings — cage invalid")
        allow = pol.get("destination_allowlist")
        if not isinstance(allow, (list, tuple)) or not all(
                _is_dictlike(e) and isinstance(e.get("address"), str)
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
        if not _is_dictlike(direction):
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
        if not _is_dictlike(cfg.get("rules")):
            errors.append("cage rules is not a dict — cage invalid")
        return errors

    @staticmethod
    def _validate_limits(limits, where):
        errors = []
        if not _is_dictlike(limits) or not limits:
            return [f"{where} spend_limits is missing or empty "
                    f"— cage invalid"]
        for asset, lim in limits.items():
            if _normalize_limit_key(asset) is None:
                errors.append(f"{where} spend_limits key {asset!r} is "
                              f"not a canonical asset ID — cage invalid")
                continue
            if not _is_dictlike(lim):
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

    def _compute_effective_limits(self):
        """Effective spend limits (F6): for every asset named by
        either table (keys normalized to canonical IDs), the
        STRICTEST per-tx / per-day of cage config and policy."""
        eff = {}
        tables = []
        for src in (self.config.get("spend_limits"),
                    self.policy.get("spend_limits")):
            table = {}
            if _is_dictlike(src):
                for key, lim in src.items():
                    canon = _normalize_limit_key(key)
                    if canon is not None and _is_dictlike(lim):
                        table[canon] = lim
            tables.append(table)
        for table in tables:
            for asset, lim in table.items():
                cur = eff.setdefault(asset, {})
                for field in ("per_tx", "per_day"):
                    v = _dec(lim.get(field))
                    if v is None:
                        continue
                    if field not in cur or v < cur[field]:
                        cur[field] = v
        return eff

    def _limits(self):
        return self.effective_limits

    def _effective_policy(self):
        return {"spend_limits": self.effective_limits}

    # ---------- locking / durable writes ----------

    def _locked(self):
        """Cage-owned cross-process lock (fcntl, the source pattern).

        The lock serializes initialization, digest claims,
        reservations, outcome updates, kill engagement, and the
        signer handoff across processes (F2/F3)."""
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
    def _fsync_dir(path):
        try:
            fd = os.open(str(path), os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    @classmethod
    def _atomic_write_json(cls, path, obj):
        """Durable JSON write (F2): unique temp path, file fsync,
        os.replace, then directory fsync — so a completed write
        survives a system crash, not just a process exit."""
        path = Path(path)
        tmp = path.with_name(
            f".{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:12]}")
        with open(tmp, "w") as f:
            f.write(json.dumps(obj))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        cls._fsync_dir(path.parent)

    # ---------- claim journal (F2: one durable transaction) ----------

    def _journal_write(self, entry):
        self._atomic_write_json(self.journal_path, entry)

    def _journal_clear(self):
        try:
            self.journal_path.unlink()
        except FileNotFoundError:
            pass
        self._fsync_dir(self.data_dir)

    def _journal_pending(self):
        """A leftover journal intent means a claim transaction was
        interrupted mid-write. Returns the journal dict or None.
        Malformed journal content also blocks (fail closed)."""
        try:
            raw = self.journal_path.read_text()
        except FileNotFoundError:
            return None
        except OSError as e:
            return {"status": "intent", "error": f"unreadable: {e}"}
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as e:
            return {"status": "intent", "error": f"corrupt: {e}"}
        if isinstance(doc, dict) and doc.get("status") == "intent":
            return doc
        return {"status": "intent", "error": "malformed journal"}

    # ---------- F3: explicit initialization + strict state ----------

    @classmethod
    def initialize(cls, data_dir, bot_account=None, network=TESTNET):
        """Explicit initialization step, run UNDER the cage lock
        (F3). Refuses if ANY state already exists in the data dir —
        initialization never overwrites prior state. Writes the
        spend ledger, claims store, and cage state first (each
        fsynced), and the init marker LAST; the marker binds the
        initialized state to the configured bot account + network."""
        if not (isinstance(bot_account, str)
                and C.is_valid_classic_address(bot_account)):
            raise ValueError("initialize requires a valid bot_account "
                             "— refusing")
        if network != TESTNET:
            raise ValueError("initialize is testnet-only — refusing")
        d = Path(data_dir)
        d.mkdir(parents=True, exist_ok=True)
        cage = cls.__new__(cls)
        cage.data_dir = d
        cage.lock_path = d / "cage.lock"
        with cage._locked():
            existing = [p.name for p in d.iterdir()
                        if p.name != "cage.lock"]
            if existing:
                raise ValueError(
                    f"data dir already contains state {sorted(existing)} "
                    f"— refusing to initialize over it (F3)")
            cls._atomic_write_json(d / "state.json", {"entries": []})
            cls._atomic_write_json(
                d / "claims.json",
                {"schema_version": SCHEMA_VERSION, "claims": {}})
            cls._atomic_write_json(
                d / "cage_state.json",
                {"schema_version": SCHEMA_VERSION, "failure_streak": 0,
                 "killed": False, "kill_reason": None, "outcomes": []})
            marker = {"schema_version": SCHEMA_VERSION,
                      "bot_account": bot_account, "network": network,
                      "initialized_at": int(time.time())}
            cls._atomic_write_json(d / "cage_init.json", marker)
            return marker

    def _check_initialized(self):
        """Returns an error string, or None when initialized and the
        marker binds THIS cage's configured bot account + testnet."""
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
        if marker.get("bot_account") != self.config.get("bot_account"):
            return "cage init marker is bound to a different bot " \
                   "account — refusing (F3)"
        if marker.get("network") != TESTNET:
            return "cage init marker is not bound to xahau-testnet " \
                   "— refusing (F3)"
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
                    claim.get("status") not in CLAIM_STATUSES:
                return None, "claims file has a malformed claim " \
                             "record — refusing"
            if not isinstance(claim.get("claim_id"), str) or \
                    not claim["claim_id"]:
                return None, "claims file claim has no claim id " \
                             "— refusing"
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
            inc = _dec(claim.get("offer_reserve_increase"))
            if inc is None or inc < 0:
                return None, "claims file claim has a malformed " \
                             "offer reserve increase — refusing"
            bli = claim.get("balance_ledger_index")
            if bli is not None and not _is_int(bli):
                return None, "claims file claim has a malformed " \
                             "balance ledger index — refusing"
            for opt in ("handoff_token", "signature", "rule_slot"):
                if claim.get(opt) is not None and \
                        not isinstance(claim.get(opt), str):
                    return None, f"claims file claim has a malformed " \
                                 f"{opt} — refusing"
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

    @staticmethod
    def _pending_xah_commitments(entries):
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
                f.flush()
                os.fsync(f.fileno())
            return True
        except (OSError, ValueError, TypeError):
            return False


    # ---------- kill switch / outcomes (F3: serialized, verified) -----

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

    def _kill_engaged(self):
        """(engaged, error) from cage state + KILL file + config."""
        if self.config.get("kill_switch"):
            return True, None
        if self.kill_path.exists():
            return True, None
        st, err = self._load_cage_state()
        if err:
            return False, err
        return bool(st.get("killed")), None

    def record_outcome(self, outcome_id):
        """Record a validated outcome. The verdict comes ONLY from
        the construction-time trusted outcome verifier (F3) — a
        caller-supplied verdict is never accepted. Serialized under
        the cage lock; repeat outcome_ids are deduplicated; a
        failure increments the streak and, at the trip threshold,
        sets killed in the SAME durable update. Returns the
        resulting cage state; raises ValueError when the outcome is
        unverifiable or state is unusable."""
        if not isinstance(outcome_id, str) or not outcome_id:
            raise ValueError("record_outcome requires an outcome_id "
                             "(tx identity) — refusing")
        success = self._verified_outcome(outcome_id)
        if success is None:
            raise ValueError(
                "outcome is not verifiable by the trusted outcome "
                "verifier — refusing (F3)")
        err = self._check_initialized()
        if err:
            raise ValueError(err)
        with self._locked():
            st, err = self._load_cage_state()
            if err:
                raise ValueError(err)
            if outcome_id in st["outcomes"]:
                return dict(st)  # duplicate outcome: counted once (F3)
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
        return dict(st)

    # ---------- reconciliation / journal recovery (F2) ----------

    def reconcile_claim(self, digest, action, proof=None, rid=None,
                        claim_id=None):
        """Operator reconciliation of an UNRESOLVED claim (F2).
        Fencing: refuses while a claim is `active` (a signer handoff
        is in progress) or in any status other than `unresolved`;
        authority comes only from the construction-time operator
        verifier (a boolean proof denies); the call must bind the
        exact claim id AND reservation id. action is 'complete' or
        'release'. Returns True when the claim was updated."""
        if action not in ("complete", "release"):
            return False
        if not self._operator_ok(proof):
            return False
        if not isinstance(rid, str) or not rid or \
                not isinstance(claim_id, str) or not claim_id:
            return False
        with self._locked():
            claims, err = self._load_claims()
            if err or digest not in claims:
                return False
            claim = claims[digest]
            if claim["status"] != "unresolved":
                return False  # fencing: live/settled claims refuse
            if claim["rid"] != rid or claim["claim_id"] != claim_id:
                return False
            if action == "release":
                self.tracker.release_reservation(claim["rid"])
                claim["status"] = "released"
            else:
                claim["status"] = "completed"
            claim["handoff_token"] = None
            self._save_claims(claims)
        self._audit({"event": "claim_reconciled", "tx_sha256": digest,
                     "action": action})
        return True

    def reconcile_journal(self, proof=None):
        """Operator resolution of a leftover claim journal (F2): a
        partial claim transaction was interrupted. Releases any
        orphan reservation the journal names and clears the journal.
        Requires verifier-authenticated operator authority."""
        if not self._operator_ok(proof):
            return False
        with self._locked():
            journal = self._journal_pending()
            if journal is None:
                return False
            rid = journal.get("rid")
            if isinstance(rid, str) and rid:
                try:
                    self.tracker.release_reservation(rid)
                except Exception:
                    return False
            self._journal_clear()
        self._audit({"event": "journal_reconciled"})
        return True

    # ---------- claim transitions (bound to claim id + rid) ----------

    def _transition_claim(self, digest, claim_id, rid, from_status,
                          to_status, signature=None, keep_token=False):
        """Move one claim between statuses, bound to its exact claim
        id, reservation id, and expected current status. Caller must
        hold the cage lock. Returns the handoff token for 'active',
        True on other transitions, False on any binding mismatch."""
        claims, err = self._load_claims()
        if err:
            return False
        claim = claims.get(digest)
        if claim is None or claim["claim_id"] != claim_id or \
                claim["rid"] != rid or claim["status"] != from_status:
            return False
        claim["status"] = to_status
        if to_status == "active":
            claim["handoff_token"] = uuid.uuid4().hex
        elif not keep_token:
            claim["handoff_token"] = None
        if signature is not None:
            claim["signature"] = signature
        self._save_claims(claims)
        return claim["handoff_token"] if to_status == "active" else True

    def _release_claim(self, digest, claim_id, rid, from_status):
        """Release a reservation + claim (bound, status-checked).
        Used for pre-result failures and pre-handoff aborts only.
        Caller must NOT hold the lock. Returns True on release."""
        try:
            with self._locked():
                claims, err = self._load_claims()
                if err:
                    return False
                claim = claims.get(digest)
                if claim is None or claim["claim_id"] != claim_id or \
                        claim["rid"] != rid or \
                        claim["status"] != from_status:
                    return False
                self.tracker.release_reservation(rid)
                claim["status"] = "released"
                claim["handoff_token"] = None
                self._save_claims(claims)
            return True
        except Exception:
            return False

    def _mark_unresolved(self, digest, claim_id, rid, from_status):
        """Retain a claim as `unresolved` for reconciliation."""
        try:
            with self._locked():
                return self._transition_claim(
                    digest, claim_id, rid, from_status,
                    "unresolved") is not False
        except Exception:
            return False

    def _complete_claim(self, claims):
        """Persist the claims store after a successful sign. Split
        out so completion-write failures are testable (F7)."""
        self._save_claims(claims)

    # ---------- the cage evaluation (F7: never raises) ----------

    def evaluate(self, prop, prop_path, context=None):
        """Run all cage checks; sign at most once, only on a full
        pass. Returns a result dict and NEVER raises for malformed
        inputs — bad shapes come back as denials. Result fields
        report each completion stage separately (F7):
        claim_completion_recorded, completion_audit_recorded,
        audit_final_recorded; `usable` is True only when a recorded
        terminal completion exists and the token may be handed off."""
        result = {"allowed": False, "usable": False, "denials": [],
                  "rid": None, "claim_id": None, "signature": None,
                  "tx_sha256": None, "rule_slot": None, "warnings": [],
                  "audit_final_recorded": False,
                  "audit_authorized_recorded": False,
                  "completion_recorded": False,
                  "claim_completion_recorded": False,
                  "completion_audit_recorded": False,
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
            result["usable"] = False
            result["signature"] = None
            result["denials"].append(
                f"cage internal error ({e}) — refusing")
        result["audit_final_recorded"] = self._audit({
            "event": "evaluate_final",
            "rule_slot": result["rule_slot"],
            "tx_sha256": result["tx_sha256"],
            "verdict": "pass" if result["allowed"] else "deny",
            "usable": result["usable"],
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
        journal = self._journal_pending()
        if journal is not None:
            denials.append(
                "a partial claim transaction is journaled and "
                "unresolved — blocked pending operator reconciliation "
                "(F2)")
            return

        # F1: the proposal path carries REFERENCES only. Raw evidence
        # or a raw decision clock in the context denies outright.
        for raw_key in ("balance_xah", "reserve_xah", "now"):
            if raw_key in context:
                denials.append(
                    f"raw caller-supplied {raw_key!r} in the proposal "
                    f"context is not accepted — trusted interfaces only "
                    f"(F1)")
                return
        for ref_key, allowed_keys in (
                ("quote", {"observation_id"}),
                ("quote_ref", {"observation_id"}),
                ("balance_evidence", {"ledger_index"}),
                ("balance_ref", {"ledger_index"})):
            ref = context.get(ref_key)
            if ref is not None and (
                    not isinstance(ref, dict)
                    or not set(ref.keys()) <= allowed_keys):
                denials.append(
                    f"{ref_key} must be a reference carrying only "
                    f"{sorted(allowed_keys)} — raw evidence in the "
                    f"proposal path is denied (F1)")
                return

        # trusted decision clock (F1/F5): one time for every check
        now = self._now()
        if now is None or not _is_time(now):
            denials.append("trusted decision clock did not produce a "
                           "finite time — refusing")
            return
        now = float(now)

        # --- 1. kill switch: config flag, KILL file, cage state ---
        engaged, kerr = self._kill_engaged()
        if kerr:
            denials.append(kerr)
            return
        if engaged:
            denials.append("kill switch engaged — refusing")
            return
        state, err = self._load_cage_state()
        if err:
            denials.append(err)
            return
        trip = int(self.config["auto_trip_failure_streak"])
        if int(state["failure_streak"]) >= trip:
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

        # --- F1: rule trigger established on the trusted side ---
        trigger = self._resolve_trigger(context, result)
        if trigger is not None and slot is not None and \
                trigger["rule_slot"] != slot:
            denials.append(
                f"context rule slot {slot!r} does not match the "
                f"trusted trigger slot {trigger['rule_slot']!r} "
                f"— refusing (F1)")
            slot = trigger["rule_slot"]
            result["rule_slot"] = slot
        elif trigger is not None and slot is None:
            slot = trigger["rule_slot"]
            result["rule_slot"] = slot

        # --- rule slot: named, known, boolean-ON, matching tx type ---
        rules = self.config.get("rules") or {}
        if slot is None:
            denials.append("no rule slot established — refusing")
        elif slot not in RULE_SLOTS:
            denials.append(f"unknown rule slot {slot!r} — refusing")
        elif slot in self.slot_errors:
            denials.append(self.slot_errors[slot])
        elif (rules.get(slot) or {}).get("on") is not True:
            denials.append(f"rule slot {slot} is OFF — refusing")
        elif ttype not in RULE_SLOTS[slot]:
            denials.append(
                f"rule slot {slot} may not invoke {ttype} — refusing")

        # --- 4. effective tx types: cage-narrowed ∩ policy (F6) ---
        if ttype not in NARROWED_TX_TYPES:
            denials.append(
                f"TransactionType {ttype!r} is not in the autobot "
                f"allowlist {sorted(NARROWED_TX_TYPES)} — refusing")
        elif ttype not in self.effective_tx_types:
            denials.append(
                f"TransactionType {ttype!r} is not in the effective "
                f"(policy-intersected) allowlist — refusing (F6)")

        # --- 5. tx shape (source schemas) + amount sanity ---
        if ttype in NARROWED_TX_TYPES:
            denials += C.validate_tx_shape(tx, NARROWED_TX_TYPES)
            try:
                denials += C.validate_amounts(tx)
            except Exception as e:
                denials.append(f"amount validation failed: {e}")

        # --- canonical cage-side spend accounting (F5) ---
        spends = None
        if ttype in NARROWED_TX_TYPES:
            try:
                spends = canonical_tx_spends(tx)
            except Exception as e:
                denials.append(f"could not compute canonical spends: {e}")

        # --- 6. fee cap: effective = strictest of cage + policy (F6)
        max_fee = self.effective_fee_cap
        fee = tx.get("Fee")
        if not (isinstance(fee, str) and fee.isdigit()):
            denials.append(f"fee {fee!r} is not a drops integer "
                           f"— refusing")
        elif int(fee) > int(max_fee):
            denials.append(
                f"fee {fee} drops exceeds the effective max_fee_drops "
                f"{max_fee} (strictest of cage config and policy)")

        # --- 7. per-tx cap against effective canonical limits (F5/F6)
        limits = self._limits()
        if spends is not None:
            for asset, amt in spends.items():
                lim = limits.get(asset)
                if lim is None or "per_tx" not in lim:
                    denials.append(
                        f"no spend limit configured for {asset} "
                        f"— fail closed")
                elif amt > lim["per_tx"]:
                    denials.append(
                        f"{asset} spend {amt} > effective per-tx "
                        f"limit {lim['per_tx']}")

        # --- strict spend-ledger validation before tracker use (F3)
        entries, lerr = self._validate_spend_ledger()
        if lerr:
            denials.append(lerr)
            entries = None

        # --- claims load + orphan-reservation cross-check (F2) ---
        claims, cerr = self._load_claims()
        if cerr:
            denials.append(cerr)
            claims = None
        if entries is not None and claims is not None:
            claim_rids = {c["rid"] for c in claims.values()
                          if c["status"] != "released"}
            orphans = [e["rid"] for e in entries
                       if e.get("status") == "pending"
                       and e["rid"] not in claim_rids]
            if orphans:
                denials.append(
                    "pending spend reservation(s) without a matching "
                    "claim (partial claim transaction) — blocked "
                    "pending operator reconciliation (F2)")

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
            allow = self.policy.get("destination_allowlist") or ()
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

        # --- F1: balance evidence resolved through the trusted reader
        balance_ev, berr = self._resolve_balance(context, now)
        if berr:
            denials.append(berr)

        # --- 10. OfferCreate venue rule (trusted quote, F1/F5) ---
        if ttype == "OfferCreate":
            denials += self._offer_checks(tx, context, now)

        # --- 11. balance floor, for EVERY tx (F4) ---
        if balance_ev is not None and entries is not None \
                and spends is not None and claims is not None:
            denials += self._floor_denials(
                tx, spends, balance_ev, entries, claims)

        # --- 12. duplicate / replay (pre-check; the authoritative
        # claim happens under the cage lock below, F2) ---
        if claims is not None:
            existing = claims.get(result["tx_sha256"])
            if existing and existing["status"] in (
                    "claimed", "active", "unresolved", "completed"):
                denials.append(
                    f"tx {result['tx_sha256'][:12]}… is already "
                    f"{existing['status']} — duplicate refused")

        if denials:
            return

        # === all checks passed: ONE journaled claim transaction ===
        digest = result["tx_sha256"]
        offer_inc = OFFER_OBJECT_RESERVE_XAH if ttype == "OfferCreate" \
            else Decimal(0)
        claim_id = uuid.uuid4().hex
        rid = None
        with self._locked():
            # re-validate everything stateful under the lock
            state2, err2 = self._load_cage_state()
            if err2:
                denials.append(err2)
                return
            if state2.get("killed") or self.kill_path.exists() or \
                    self.config.get("kill_switch"):
                denials.append("kill switch engaged — refusing")
                return
            if self._journal_pending() is not None:
                denials.append(
                    "a partial claim transaction is journaled and "
                    "unresolved — blocked (F2)")
                return
            claims, cerr = self._load_claims()
            if cerr:
                denials.append(cerr)
                return
            existing = claims.get(digest)
            if existing and existing["status"] in (
                    "claimed", "active", "unresolved", "completed"):
                denials.append(
                    "tx digest was claimed concurrently — duplicate "
                    "refused (F2)")
                return
            entries2, lerr2 = self._validate_spend_ledger()
            if lerr2:
                denials.append(lerr2)
                return
            # floor re-check inside the lock, with cumulative
            # pending offer reserves (F4)
            denials += self._floor_denials(tx, spends, balance_ev,
                                           entries2, claims)
            if denials:
                return
            # journal intent FIRST (durable), then reservation, then
            # the claim — one transaction (F2)
            try:
                self._journal_write({
                    "status": "intent", "tx_sha256": digest,
                    "claim_id": claim_id, "rid": None,
                    "rule_slot": slot,
                    "spends": {k: str(v) for k, v in spends.items()},
                    "offer_reserve_increase": str(offer_inc),
                    "ts": now})
            except OSError as e:
                denials.append(
                    f"could not journal the claim transaction ({e}) "
                    f"— refusing to sign")
                return
            try:
                reserve_denials, rid = self.tracker.try_reserve(
                    spends, self._effective_policy())
            except C.CorruptStateError as e:
                # NB: no engage_kill here — we already hold the cage
                # lock (self-deadlock). The journal stays as evidence;
                # clear it since no reservation was made.
                self._journal_clear()
                denials.append(f"spend ledger corrupt at reserve: {e}")
                return
            if reserve_denials:
                self._journal_clear()
                denials += reserve_denials
                return
            result["rid"] = rid
            result["claim_id"] = claim_id
            try:
                self._journal_write({
                    "status": "intent", "tx_sha256": digest,
                    "claim_id": claim_id, "rid": rid,
                    "rule_slot": slot,
                    "spends": {k: str(v) for k, v in spends.items()},
                    "offer_reserve_increase": str(offer_inc),
                    "ts": now})
                claims[digest] = {
                    "status": "claimed", "claim_id": claim_id,
                    "rid": rid, "ts": now, "rule_slot": slot,
                    "spends": {k: str(v) for k, v in spends.items()},
                    "offer_reserve_increase": str(offer_inc),
                    "balance_ledger_index": balance_ev["ledger_index"],
                    "handoff_token": None, "signature": None}
                self._save_claims(claims)
                self._journal_clear()
            except OSError as e:
                # The journal (with the rid) survives as the recovery
                # record; the evaluation is blocked, never spendable.
                denials.append(
                    f"claim transaction could not complete ({e}) — "
                    f"journal retained for operator reconciliation")
                result["retained_for_reconciliation"] = True
                return

        # authorization audit record: explicit, and it must land
        # BEFORE the signer handoff (F7)
        if not self._audit({
                "event": "signing_authorized", "rule_slot": slot,
                "tx_sha256": digest, "verdict": "pass",
                "denials": [], "rid": rid, "claim_id": claim_id}):
            released = self._release_claim(digest, claim_id, rid,
                                           "claimed")
            result["rid"] = None
            if not released:
                result["retained_for_reconciliation"] = True
                self._mark_unresolved(digest, claim_id, rid, "claimed")
            denials.append("authorization audit record is not "
                           "writable — refusing to sign")
            return
        result["audit_authorized_recorded"] = True

        # pre-handoff hook (operator/test seam, outside the lock)
        if callable(self.pre_handoff_hook):
            try:
                self.pre_handoff_hook()
            except Exception as e:
                released = self._release_claim(digest, claim_id, rid,
                                               "claimed")
                if not released:
                    result["retained_for_reconciliation"] = True
                    self._mark_unresolved(digest, claim_id, rid,
                                          "claimed")
                result["rid"] = None
                denials.append(f"pre-handoff hook failed ({e}) "
                               f"— refusing to sign")
                return

        # === synchronized signer handoff (F3): under the lock,
        # re-check kill, transition claim -> active with a token ===
        handoff_token = None
        with self._locked():
            killed_now, kerr = self._kill_engaged()
            if kerr:
                denials.append(kerr)
            elif killed_now:
                denials.append(
                    "kill switch engaged before signer handoff "
                    "— refusing (F3)")
            if denials:
                # still inside the lock: release inline
                claims, cerr = self._load_claims()
                if not cerr and digest in claims:
                    self.tracker.release_reservation(rid)
                    claims[digest]["status"] = "released"
                    self._save_claims(claims)
                result["rid"] = None
                return
            moved = self._transition_claim(
                digest, claim_id, rid, "claimed", "active")
            if moved is False:
                denials.append(
                    "claim could not transition to active for the "
                    "signer handoff — refusing (F2)")
                result["retained_for_reconciliation"] = True
                return
            handoff_token = moved

        try:
            signature = self.signer.sign(tx)
        except PreResultFailure as e:
            # SOL's ruling: ONLY a dedicated pre-result signal
            # releases the reservation/claim.
            released = self._release_claim(digest, claim_id, rid,
                                           "active")
            result["rid"] = None
            if not released:
                result["retained_for_reconciliation"] = True
                self._mark_unresolved(digest, claim_id, rid, "active")
            denials.append(f"signer failed before producing a result "
                           f"({e}) — reservation "
                           f"{'released' if released else 'retained'}")
            return
        except Exception as e:
            # Uncertain outcome: retain as unresolved (SOL's ruling).
            self._mark_unresolved(digest, claim_id, rid, "active")
            result["retained_for_reconciliation"] = True
            denials.append(
                f"signer raised an ambiguous error ({e}) — claim "
                f"retained as unresolved for reconciliation")
            return
        result["allowed"] = True

        # === completion (F7): completion audit FIRST, then the
        # claim-store completion; either failure withholds the
        # token and retains the claim as unresolved ===
        audit_ok = self._audit({
            "event": "signing_completed", "rule_slot": slot,
            "tx_sha256": digest, "rid": rid, "claim_id": claim_id,
            "handoff_token": handoff_token})
        result["completion_audit_recorded"] = bool(audit_ok)
        if not audit_ok:
            self._mark_unresolved(digest, claim_id, rid, "active")
            result["retained_for_reconciliation"] = True
            result["warnings"].append(
                "completion audit record failed — token withheld, "
                "claim retained as unresolved")
            return
        try:
            with self._locked():
                claims, cerr = self._load_claims()
                if cerr:
                    raise OSError(cerr)
                claim = claims.get(digest)
                if claim is None or claim["claim_id"] != claim_id or \
                        claim["rid"] != rid or \
                        claim["status"] != "active" or \
                        claim["handoff_token"] != handoff_token:
                    raise OSError(
                        "claim binding mismatch at completion (F2)")
                claim["status"] = "completed"
                claim["signature"] = signature
                claim["handoff_token"] = None
                self._complete_claim(claims)
            result["claim_completion_recorded"] = True
        except Exception as e:
            self._mark_unresolved(digest, claim_id, rid, "active")
            result["retained_for_reconciliation"] = True
            result["warnings"].append(
                f"claim completion record failed ({e}) — token "
                f"withheld, claim retained as unresolved")
            return
        result["completion_recorded"] = True
        result["usable"] = True
        result["signature"] = signature

    # ---------- trusted evidence resolution (F1) ----------

    @staticmethod
    def _ref_value(context, keys, field):
        """Extract a reference field from the context. The reference
        object may carry ONLY the reference field — anything richer
        was already denied as raw evidence."""
        for key in keys:
            ref = context.get(key)
            if isinstance(ref, dict) and field in ref:
                return ref[field]
            if key == field and isinstance(ref, (str, int)) \
                    and not isinstance(ref, bool):
                return ref
        return None

    def _resolve_trigger(self, context, result):
        """Establish the rule trigger from the trusted reader (F1).
        Denials are appended to result; returns the record or None."""
        denials = result["denials"]
        tid = context.get("trigger_id")
        if not isinstance(tid, str) or not tid:
            denials.append("no trusted rule trigger reference in "
                           "context — refusing (F1)")
            return None
        rec = self._reader_fetch("trigger", tid)
        if rec is None:
            denials.append("rule trigger is not resolvable by the "
                           "trusted evidence reader — refusing (F1)")
            return None
        if rec.get("trigger_id") != tid:
            denials.append("trigger record id does not match the "
                           "reference — refusing (F1)")
            return None
        if not isinstance(rec.get("rule_slot"), str) or \
                not rec["rule_slot"]:
            denials.append("trigger record has no rule slot "
                           "— refusing (F1)")
            return None
        if rec.get("account") != self.config.get("bot_account"):
            denials.append("trigger record account does not match "
                           "the configured bot account — refusing (F1)")
            return None
        if rec.get("network") != TESTNET:
            denials.append("trigger record network is not "
                           "xahau-testnet — refusing (F1)")
            return None
        return rec

    def _resolve_balance(self, context, now):
        """Resolve + validate the balance record through the trusted
        reader (F1). Returns (evidence_dict, error)."""
        idx = self._ref_value(context,
                              ("balance_evidence", "balance_ref",
                               "balance_ledger_index"),
                              "ledger_index")
        if idx is None:
            if any(k in context for k in
                   ("balance_evidence", "balance_ref",
                    "balance_ledger_index")):
                return None, "balance reference is malformed " \
                             "— refusing (F1)"
            return None, "no balance evidence reference in context " \
                         "— refusing (F1)"
        if not _is_int(idx) or idx <= 0:
            return None, "balance reference ledger index is not a " \
                         "positive integer — refusing (F1)"
        rec = self._reader_fetch("balance",
                                 self.config.get("bot_account"), idx)
        if rec is None:
            return None, "balance record is not resolvable by the " \
                         "trusted evidence reader — refusing (F1)"
        if rec.get("account") != self.config.get("bot_account"):
            return None, "balance record account does not match the " \
                         "configured bot account — refusing (F1)"
        if rec.get("network") != TESTNET:
            return None, "balance record network is not " \
                         "xahau-testnet — refusing (F1)"
        if rec.get("ledger_index") != idx:
            return None, "balance record ledger index does not match " \
                         "the reference — refusing (F1)"
        ts = rec.get("timestamp")
        if not _is_time(ts):
            return None, "balance record timestamp is not a finite " \
                         "number — refusing (F1/F5)"
        age = now - float(ts)
        if age < 0 or age > BALANCE_MAX_AGE_SECONDS:
            return None, f"balance record is stale ({int(age)}s old, " \
                         f"max {BALANCE_MAX_AGE_SECONDS}s) — refusing (F1)"
        balance = _dec(rec.get("balance_xah"))
        reserve = _dec(rec.get("reserve_xah"))
        if balance is None or reserve is None:
            return None, "balance record values are not finite " \
                         "numbers — refusing (F4)"
        if balance < 0 or reserve < 0:
            return None, "balance record values must be " \
                         "non-negative — refusing (F4)"
        return {"balance": balance, "reserve": reserve,
                "ledger_index": idx}, None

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
            return ["offer amounts do not carry canonical, "
                    "ledger-representable asset identities "
                    "— refusing (F5)"]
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
        # F1: the quote is resolved through the TRUSTED reader by
        # reference — never taken from the proposal caller.
        oid = self._ref_value(context, ("quote", "quote_ref",
                                        "observation_id"),
                              "observation_id")
        if not isinstance(oid, str) or not oid:
            denials.append("no quote reference in context — refusing "
                           "(F1)")
            return denials
        quote = self._reader_fetch("quote", oid)
        if quote is None:
            denials.append("quote record is not resolvable by the "
                           "trusted evidence reader — refusing (F1)")
            return denials
        if quote.get("observation_id") != oid:
            denials.append("quote record id does not match the "
                           "reference — refusing (F1)")
        if not isinstance(quote.get("source"), str) or \
                not quote["source"]:
            denials.append("quote record has no source — refusing (F1)")
        if quote.get("network") != TESTNET:
            denials.append("quote record network is not "
                           "xahau-testnet — refusing (F1)")
        if quote.get("spend_asset") != spend_asset or \
                quote.get("accumulate_asset") != accum_asset:
            denials.append("quote record asset pair does not match "
                           "the configured book — refusing (F1)")
        raw_price = quote.get("price")
        if isinstance(raw_price, bool) or not isinstance(
                raw_price, (str, int, Decimal)):
            denials.append("quote record price is not an exact "
                           "decimal value — refusing (F5)")
            return denials
        qprice = _dec(raw_price)
        if qprice is None or qprice <= 0:
            denials.append("quote record price is invalid — refusing")
            return denials
        qts = quote.get("timestamp")
        if not _is_time(qts):
            denials.append("quote record timestamp is not a finite "
                           "number — refusing (F5)")
            return denials
        max_age = int(self.config["quote_max_age_seconds"])
        age = now - float(qts)
        if age < 0 or age > max_age:
            denials.append(
                f"quote record is stale ({int(age)}s old, max "
                f"{max_age}s) — refusing")
            return denials
        # F5: EXACT price comparison — cross-multiplied Fractions
        # built from the decimal strings; no division, no rounding.
        # Offer price (spend per accumulate) = gets / pays; it must
        # be <= the limit price: gets * 1 <= limit * pays, exactly.
        gets_f = _exact_fraction(gets)
        pays_f = _exact_fraction(pays)
        limit_f = Fraction(qprice)
        if gets_f > limit_f * pays_f:
            denials.append(
                f"offer price (spend per accumulate) is worse than "
                f"limit price {qprice} from the trusted quote record "
                f"— refusing (exact comparison, F5)")
        # Expiration: REQUIRED, strict unsigned-32-bit int, and the
        # remaining life is measured from the trusted decision time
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

    # ---------- balance floor (check 11, F4) ----------

    def _floor_denials(self, tx, spends, balance_ev, entries, claims):
        """Balance floor for EVERY tx (F4): the fee counts, pending
        spend commitments count, and the owner-reserve increases of
        ALL outstanding claims (this tx's own included) count until
        the balance view's ledger index passes the index the claim
        was checked against."""
        if spends is None:
            return ["spends unavailable for balance check — refusing"]
        debit = spends.get("XAH", Decimal(0))
        committed = self._pending_xah_commitments(entries)
        view_index = balance_ev["ledger_index"]
        prior_reserves = Decimal(0)
        for claim in claims.values():
            if claim["status"] in ("claimed", "active", "unresolved",
                                   "completed"):
                bli = claim.get("balance_ledger_index")
                if bli is None or view_index <= bli:
                    prior_reserves += _dec(
                        claim["offer_reserve_increase"])
        own_inc = OFFER_OBJECT_RESERVE_XAH if \
            tx.get("TransactionType") == "OfferCreate" else Decimal(0)
        post_reserve = balance_ev["reserve"] + prior_reserves + own_inc
        floor = _dec(self.config.get("balance_floor_xah", "0"))
        required = BASE_RESERVE_XAH + post_reserve + floor
        after = balance_ev["balance"] - committed - debit
        if after < required:
            return [f"balance floor breach: balance "
                    f"{balance_ev['balance']} - pending commitments "
                    f"{committed} - this debit {debit} = {after} XAH "
                    f"< required floor {required} XAH (1 base + "
                    f"{post_reserve} reserves incl. {prior_reserves} "
                    f"pending offer reserves + {floor} floor) "
                    f"— refusing (F4)"]
        return []
