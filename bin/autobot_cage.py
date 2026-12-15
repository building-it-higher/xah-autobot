#!/usr/bin/env python3
"""autobot_cage: the caged-autonomy gate for the XAH Autobot Trader (T1).

Implements Cage Spec v0.1 (approved by Mike 2026-12-14, Grok = A:
proposes, deterministic rules dispose). Given a proposal envelope, a
policy, a cage config, and a context, this module runs EVERY cage check
in spec section 3 order BEFORE a signer is ever called. Any failed,
missing, corrupt, or ambiguous input denies — fail closed, always.

This module contains NO real signing code, NO key material handling,
NO network access, and NO submission path. The only signer shipped
here is StubSigner, a test double that counts calls and returns a
clearly fake stub string. A real signer is a later, separately gated
phase (T3) and does not belong in this file.

Reuse: envelope verification, invariants, tx shape schemas, amount
validation, spend accounting, and the rolling-24h SpentTracker are all
reused from xahau_common, unmodified.
"""
import json
import sys
import time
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
QUOTE_MAX_AGE_SECONDS = 300              # quote snapshot freshness
OFFER_MAX_EXPIRY_SECONDS = 86400         # offers expire within 24h
AUTO_TRIP_FAILURE_STREAK = 3             # validated failures before kill

NARROWED_TX_TYPES = ["Payment", "OfferCreate", "OfferCancel",
                     "ClaimReward", "TrustSet"]

# Rule slot -> tx types it may invoke (Cage Spec section 4).
RULE_SLOTS = {
    "R1": {"OfferCreate", "OfferCancel"},   # scheduled buy
    "R2": {"OfferCreate", "OfferCancel"},   # dip buy
    "R3": {"ClaimReward"},                  # claim & stack
    "R4": {"Payment"},                      # sweep out (sweep address only)
}

# Tx types that move spend out of the wallet and therefore require
# balance-floor context (fee-only types are exempt from the context
# requirement, though the fee still counts against the caps).
SPEND_TX_TYPES = {"Payment", "OfferCreate"}


def default_cage_config():
    """Cage config mirroring the approved leans. Fail closed by default:
    every rule slot is OFF, no sweep address, no accumulate asset."""
    return {
        "network": TESTNET,
        "max_fee_drops": 100000,
        "spend_limits": {"XAH": {"per_tx": "25", "per_day": "100"}},
        "kill_switch": False,
        "auto_trip_failure_streak": AUTO_TRIP_FAILURE_STREAK,
        "quote_max_age_seconds": QUOTE_MAX_AGE_SECONDS,
        "offer_max_expiry_seconds": OFFER_MAX_EXPIRY_SECONDS,
        "balance_floor_xah": "0",          # extra floor beyond reserves
        # Explicit offer direction: spend_asset -> accumulate_asset,
        # each "XAH" or "CUR.issuer". accumulate_asset None = unset,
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


class Cage:
    """The cage. One instance per data dir / policy / config."""

    def __init__(self, data_dir, policy, config=None, signer=None):
        if not isinstance(policy, dict):
            raise ValueError("policy must be a dict — refusing to build a cage")
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.policy = policy
        cfg = default_cage_config()
        if config:
            for k, v in config.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    merged = dict(cfg[k])
                    merged.update(v)
                    cfg[k] = merged
                else:
                    cfg[k] = v
        self.config = cfg
        self.signer = signer if signer is not None else StubSigner()
        self.kill_path = self.data_dir / "KILL"
        self.state_path = self.data_dir / "cage_state.json"
        self.seen_path = self.data_dir / "seen_tx.json"
        self.audit_path = self.data_dir / "cage_audit.log"
        self.tracker = C.SpentTracker(
            state_path=self.data_dir / "state.json",
            lock_path=self.data_dir / "state.lock")

    # ---------- persistent state (fail closed on corruption) ----------

    def _load_cage_state(self):
        """Returns (state, error). A missing file is a fresh state; a
        corrupt or malformed file is an error — never silently reset."""
        try:
            raw = self.state_path.read_text()
        except FileNotFoundError:
            return {"failure_streak": 0, "killed": False}, None
        except OSError as e:
            return None, f"cage state unreadable ({e}) — refusing"
        try:
            st = json.loads(raw)
        except json.JSONDecodeError as e:
            return None, f"cage state is corrupt ({e}) — refusing"
        if not isinstance(st, dict) or \
                not isinstance(st.get("failure_streak", 0), int):
            return None, "cage state has an invalid shape — refusing"
        st.setdefault("failure_streak", 0)
        st.setdefault("killed", False)
        return st, None

    def _save_cage_state(self, st):
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(st))
        tmp.replace(self.state_path)

    def _load_seen(self):
        """Returns (seen_list, error). Corrupt seen-file = error."""
        try:
            raw = self.seen_path.read_text()
        except FileNotFoundError:
            return [], None
        except OSError as e:
            return None, f"seen-tx file unreadable ({e}) — refusing"
        try:
            seen = json.loads(raw)
        except json.JSONDecodeError as e:
            return None, f"seen-tx file is corrupt ({e}) — refusing"
        if not isinstance(seen, list):
            return None, "seen-tx file has an invalid shape — refusing"
        return seen, None

    def _record_seen(self, digest):
        seen, err = self._load_seen()
        if err:
            raise ValueError(err)
        seen.append(digest)
        tmp = self.seen_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(seen))
        tmp.replace(self.seen_path)

    def _audit(self, entry):
        """Append one JSON line to the cage audit log. Returns success.
        Entries carry only public data: rule slot, tx digest, verdict,
        denial reasons, reservation id, quote snapshot. Never secrets."""
        entry = dict(entry)
        entry["ts"] = int(time.time())
        try:
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry, default=str) + "\n")
            return True
        except OSError:
            return False

    def engage_kill(self, reason):
        """Engage the kill switch: KILL file + state flag + audit."""
        st, err = self._load_cage_state()
        if st is None:
            st = {"failure_streak": 0, "killed": False}
        st["killed"] = True
        st["kill_reason"] = reason
        try:
            self.kill_path.write_text(
                json.dumps({"reason": reason, "ts": int(time.time())}))
        except OSError:
            pass  # the state flag still engages the kill
        try:
            self._save_cage_state(st)
        except OSError:
            pass
        self._audit({"event": "kill_engaged", "reason": reason})

    def record_outcome(self, outcome):
        """Record a validated outcome ('success'/'failure' or bool).

        A validated failure increments the streak; a success resets it.
        At the configured streak the kill switch auto-trips. Returns
        the resulting cage state."""
        if isinstance(outcome, bool):
            success = outcome
        elif isinstance(outcome, str) and outcome.lower() in (
                "success", "failure"):
            success = outcome.lower() == "success"
        else:
            raise ValueError(f"unknown outcome {outcome!r}")
        st, err = self._load_cage_state()
        if err:
            raise ValueError(err)
        if success:
            st["failure_streak"] = 0
        else:
            st["failure_streak"] = int(st.get("failure_streak", 0)) + 1
        self._save_cage_state(st)
        self._audit({"event": "outcome", "outcome": "success" if success
                     else "failure",
                     "failure_streak": st["failure_streak"]})
        trip = int(self.config.get("auto_trip_failure_streak",
                                   AUTO_TRIP_FAILURE_STREAK))
        if not success and st["failure_streak"] >= trip:
            self.engage_kill(
                f"validated-failure streak {st['failure_streak']} "
                f">= {trip}")
            st, _ = self._load_cage_state()
        return st

    # ---------- helpers ----------

    def _limits(self):
        limits = self.config.get("spend_limits") or \
            self.policy.get("spend_limits") or {}
        return limits

    def _effective_policy(self):
        """Policy shape the SpentTracker understands (spend limits)."""
        return {"spend_limits": self._limits()}

    @staticmethod
    def _dec(value):
        try:
            d = Decimal(str(value))
        except (InvalidOperation, ValueError, TypeError):
            return None
        return d if d.is_finite() else None

    # ---------- the cage evaluation ----------

    def evaluate(self, prop, prop_path, context=None):
        """Run all cage checks in spec order. Only if every check
        passes: reserve spend, then call the signer exactly once.

        Returns a dict: {allowed, denials, rid, signature, tx_sha256,
        rule_slot}. The signer is NEVER called on a denial."""
        context = context or {}
        slot = context.get("rule_slot")
        result = {"allowed": False, "denials": [], "rid": None,
                  "signature": None, "tx_sha256": None, "rule_slot": slot}
        denials = result["denials"]

        def finish():
            self._audit({
                "event": "evaluate",
                "rule_slot": slot,
                "tx_sha256": result["tx_sha256"],
                "verdict": "pass" if result["allowed"] else "deny",
                "denials": list(denials),
                "rid": result["rid"],
                "quote": context.get("quote"),
            })
            return result

        # --- 1. kill switch: config flag, KILL file, cage state ---
        if self.config.get("kill_switch"):
            denials.append("kill switch engaged in cage config — refusing")
            return finish()
        if self.kill_path.exists():
            denials.append("kill switch KILL file present — refusing")
            return finish()
        state, err = self._load_cage_state()
        if err:
            denials.append(err)
            return finish()
        if state.get("killed"):
            denials.append("kill switch engaged in cage state — refusing")
            return finish()

        # --- 2. envelope verify + invariants (source, unmodified) ---
        if not isinstance(prop, dict):
            denials.append("proposal envelope is not a dict — refusing")
            return finish()
        result["tx_sha256"] = prop.get("tx_sha256")
        try:
            tx = C.verify_proposal(prop, prop_path)
        except Exception as e:  # ProposalError / KeyError / etc.
            denials.append(f"envelope verification failed: {e}")
            return finish()
        result["tx_sha256"] = C.tx_sha256(tx)
        if prop.get("tx_sha256") != result["tx_sha256"]:
            denials.append("tx digest differs from envelope — refusing")
            self.engage_kill("envelope/tx digest mismatch")
            return finish()
        try:
            C.verify_envelope_invariants(prop, tx, TESTNET_ID)
        except Exception as e:
            denials.append(f"envelope invariants failed: {e}")
        # TTL (policy_check's rule, applied here in envelope step)
        ttl = self.policy.get("proposal_ttl_seconds")
        if ttl is not None:
            try:
                age = int(time.time()) - int(prop.get("created_at", 0))
                if age > int(ttl):
                    denials.append(
                        f"proposal is {age}s old, older than TTL "
                        f"{ttl}s — rebuild it")
            except (ValueError, TypeError):
                denials.append("proposal created_at is invalid — refusing")

        ttype = tx.get("TransactionType")

        # --- 3. network: testnet only, in config, policy, envelope ---
        if self.config.get("network") != TESTNET:
            denials.append(
                f"cage network {self.config.get('network')!r} is not "
                f"{TESTNET!r} — refusing")
        if self.policy.get("network_lock") != TESTNET:
            denials.append(
                f"policy network_lock {self.policy.get('network_lock')!r} "
                f"is not {TESTNET!r} — refusing")
        if prop.get("network") != TESTNET:
            denials.append(
                f"proposal network {prop.get('network')!r} is not "
                f"{TESTNET!r} — refusing")
        if tx.get("NetworkID") != TESTNET_ID:
            denials.append(
                f"transaction NetworkID {tx.get('NetworkID')} != "
                f"{TESTNET_ID} — refusing")

        # --- rule slot: must be named, known, ON, and match tx type ---
        rules = self.config.get("rules") or {}
        if slot is None:
            denials.append("no rule slot named in context — refusing")
        elif slot not in RULE_SLOTS:
            denials.append(f"unknown rule slot {slot!r} — refusing")
        elif not (rules.get(slot) or {}).get("on"):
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

        # spends (needed by caps, balance floor, reservation)
        spends = None
        if ttype in NARROWED_TX_TYPES:
            try:
                spends = C.tx_spends(tx)
            except Exception as e:
                denials.append(f"could not compute spends: {e}")

        # --- 6. fee cap ---
        max_fee = self.config.get("max_fee_drops",
                                  self.policy.get("max_fee_drops"))
        try:
            fee_drops = int(str(tx.get("Fee")))
            if max_fee is None or fee_drops > int(max_fee):
                denials.append(
                    f"fee {tx.get('Fee')} drops exceeds max_fee_drops "
                    f"{max_fee}")
        except (ValueError, TypeError):
            denials.append(f"fee {tx.get('Fee')!r} is not an integer "
                           f"— refusing")

        # --- 7. per-tx cap ---
        limits = self._limits()
        if spends is not None:
            for asset, amt in spends.items():
                lim = limits.get(asset)
                if lim is None:
                    denials.append(
                        f"no spend limit configured for {asset} "
                        f"— fail closed")
                elif amt > self._dec(lim.get("per_tx")):
                    denials.append(
                        f"{asset} spend {amt} > per-tx limit "
                        f"{lim.get('per_tx')}")

        # --- 8. daily cap (check only; reservation comes later) ---
        if spends is not None:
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

        # --- 10. OfferCreate venue rule ---
        if ttype == "OfferCreate":
            denials += self._offer_checks(tx, prop, context)

        # --- 11. balance floor ---
        if ttype in SPEND_TX_TYPES:
            denials += self._balance_checks(spends, context)

        # --- 12. duplicate / replay ---
        seen, serr = self._load_seen()
        if serr:
            denials.append(serr)
        elif result["tx_sha256"] in seen:
            denials.append(
                f"tx {result['tx_sha256'][:12]}… was already signed "
                f"— duplicate refused")

        if denials:
            return finish()

        # --- all checks passed: reserve, audit, then sign ONCE ---
        try:
            reserve_denials, rid = self.tracker.try_reserve(
                spends, self._effective_policy())
        except C.CorruptStateError as e:
            denials.append(f"spend ledger corrupt at reserve: {e}")
            self.engage_kill("corrupt spend ledger")
            return finish()
        if reserve_denials:
            denials += reserve_denials
            return finish()
        result["rid"] = rid
        if not self._audit({
                "event": "signing_authorized", "rule_slot": slot,
                "tx_sha256": result["tx_sha256"], "verdict": "pass",
                "denials": [], "rid": rid,
                "quote": context.get("quote")}):
            self.tracker.release_reservation(rid)
            result["rid"] = None
            denials.append("audit log is not writable — refusing to sign")
            return finish()
        try:
            signature = self.signer.sign(tx)
        except Exception as e:
            self.tracker.release_reservation(rid)
            result["rid"] = None
            denials.append(f"signer raised: {e} — reservation released")
            return finish()
        try:
            self._record_seen(result["tx_sha256"])
        except Exception as e:
            denials.append(f"could not record signed tx: {e}")
            return finish()
        result["signature"] = signature
        result["allowed"] = True
        return finish()

    # ---------- venue rule (check 10) ----------

    def _offer_checks(self, tx, prop, context):
        denials = []
        direction = self.config.get("direction") or {}
        spend_asset = direction.get("spend_asset")
        accum_asset = direction.get("accumulate_asset")
        if not spend_asset or not accum_asset:
            return ["offer direction is not fully configured in the "
                    "cage config — refusing"]
        gets, pays = tx.get("TakerGets"), tx.get("TakerPays")
        try:
            gets_key = C.asset_key(gets)
            pays_key = C.asset_key(pays)
            gets_val = C.amount_value(gets)
            pays_val = C.amount_value(pays)
        except Exception as e:
            return [f"offer amounts are not readable: {e}"]
        if gets_key != spend_asset or pays_key != accum_asset:
            denials.append(
                f"offer direction {gets_key} -> {pays_key} does not "
                f"match configured direction {spend_asset} -> "
                f"{accum_asset} — refusing")
            return denials
        # recorded quote snapshot: required, fresh, positive
        quote = context.get("quote")
        if not isinstance(quote, dict):
            denials.append("no quote snapshot in context — refusing")
            return denials
        qprice = self._dec(quote.get("price"))
        qts = quote.get("timestamp")
        if qprice is None or qprice <= 0:
            denials.append("quote snapshot price is invalid — refusing")
            return denials
        if not isinstance(qts, (int, float)):
            denials.append("quote snapshot has no timestamp — refusing")
            return denials
        max_age = int(self.config.get("quote_max_age_seconds",
                                      QUOTE_MAX_AGE_SECONDS))
        age = time.time() - qts
        if age < 0 or age > max_age:
            denials.append(
                f"quote snapshot is stale ({int(age)}s old, max "
                f"{max_age}s) — refusing")
            return denials
        if quote.get("spend_asset") is not None and \
                quote.get("spend_asset") != spend_asset:
            denials.append("quote snapshot spend asset mismatches the "
                           "configured direction — refusing")
            return denials
        if quote.get("accumulate_asset") is not None and \
                quote.get("accumulate_asset") != accum_asset:
            denials.append("quote snapshot accumulate asset mismatches "
                           "the configured direction — refusing")
            return denials
        # offer price (spend per accumulate unit) at-or-better than the
        # limit price derived from the snapshot (limit = snapshot price)
        if pays_val <= 0:
            denials.append("offer TakerPays must be positive — refusing")
            return denials
        offer_price = gets_val / pays_val
        if offer_price > qprice:
            denials.append(
                f"offer price {offer_price} (spend per accumulate) is "
                f"worse than limit price {qprice} from the quote "
                f"snapshot — refusing")
        # Expiration: REQUIRED, Ripple epoch, <= max expiry from the
        # proposal's creation time
        exp = tx.get("Expiration")
        if exp is None:
            denials.append("offer has no Expiration — refusing")
            return denials
        try:
            exp_unix = int(exp) + C.RIPPLE_EPOCH
        except (ValueError, TypeError):
            denials.append(f"offer Expiration {exp!r} is invalid "
                           f"— refusing")
            return denials
        created = prop.get("created_at")
        if not isinstance(created, (int, float)):
            denials.append("proposal created_at is invalid — refusing")
            return denials
        max_exp = int(self.config.get("offer_max_expiry_seconds",
                                      OFFER_MAX_EXPIRY_SECONDS))
        window = exp_unix - int(created)
        if window <= 0:
            denials.append("offer Expiration is not after the proposal "
                           "time — refusing")
        elif window > max_exp:
            denials.append(
                f"offer expiry window {window}s exceeds max "
                f"{max_exp}s (24h) — refusing")
        return denials

    # ---------- balance floor (check 11) ----------

    def _balance_checks(self, spends, context):
        balance = self._dec(context.get("balance_xah"))
        reserve = self._dec(context.get("reserve_xah"))
        if balance is None or reserve is None:
            return ["balance context missing or invalid (balance_xah "
                    "and reserve_xah are required for spend txs) "
                    "— refusing"]
        if spends is None:
            return ["spends unavailable for balance check — refusing"]
        xah_spend = spends.get("XAH", Decimal(0))
        floor = self._dec(self.config.get("balance_floor_xah", "0"))
        if floor is None:
            return ["configured balance floor is invalid — refusing"]
        after = balance - xah_spend
        required = BASE_RESERVE_XAH + reserve + floor
        if after < required:
            return [f"balance floor breach: after-spend balance "
                    f"{after} XAH < required floor {required} XAH "
                    f"(1 base + {reserve} reserves + {floor} floor) "
                    f"— refusing"]
        return []
