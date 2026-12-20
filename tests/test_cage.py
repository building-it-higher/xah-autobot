#!/usr/bin/env python3
"""T1 cage adversarial tests — no network, no keys, stub signer only.

Run: python3 tests/test_cage.py

Covers the original T1 suite plus the SOL fix round on ad6f783
(F1-F7): bound evidence objects, atomic digest claims under a cage
lock, strict initialized state, floor-with-commitments, canonical
asset identity and decision-clock venue checks, hard config
ceilings, and audit completeness.

Every denial case asserts the stub signer's call count stays 0:
the cage must deny BEFORE signing, always. Positive cases assert
the stub is called exactly once.
"""
import importlib.util
import os
os.environ.setdefault("XAHAU_DATA_DIR",
                       __import__("tempfile").mkdtemp(prefix="xahau-test-"))
import json
import sys
import tempfile
import threading
import time
from decimal import Decimal
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"
_xrpl_pkgs = os.environ.get("XRPL_PKGS")
if _xrpl_pkgs:
    sys.path.insert(0, _xrpl_pkgs)


def load(path, as_name):
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader(as_name, str(path))
    spec = importlib.util.spec_from_loader(as_name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[as_name] = mod
    loader.exec_module(mod)
    return mod


C = load(BIN / "xahau_common.py", "xahau_common")
A = load(BIN / "autobot_cage.py", "autobot_cage")

PASS = []


def check(name, cond):
    PASS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


from xrpl.wallet import Wallet
ACCT = Wallet.create().classic_address
DEST = Wallet.create().classic_address   # the R4 sweep address
OTHER = Wallet.create().classic_address
ISS = Wallet.create().classic_address
EURGH = C.currency_code("EURGH")          # full 40-hex canonical code
ACCUM = f"{EURGH}.{ISS}"


OP_TOKEN = "operator-proof-token"   # test-double operator proof


class MemReader:
    """In-memory TRUSTED evidence reader (fix round 2, F1): the
    cage resolves quote / balance / trigger records through this
    reader by reference only — the proposal caller never supplies
    the records themselves."""

    def __init__(self):
        self.quotes = {}
        self.balances = {}
        self.triggers = {}
        self.offers = {}

    def get_quote(self, observation_id):
        return self.quotes.get(observation_id)

    def get_balance(self, account, ledger_index):
        return self.balances.get((account, ledger_index))

    def get_trigger(self, trigger_id):
        return self.triggers.get(trigger_id)

    def get_offer(self, claim_id):
        return self.offers.get(claim_id)


class FakeClock:
    """Trusted decision clock fixture: the cage reads time only
    from here, never from the proposal context. Tracks real time
    plus a test-settable delta (seconds)."""

    def __init__(self, t):
        self.delta = 0.0

    def __call__(self):
        return time.time() + self.delta


_CUR = {"reader": None}   # reader of the most recently built Env
_COUNTER = {"bal": 1000, "quote": 0, "trig": 0}


def policy(**kw):
    p = {"policy_version": C.POLICY_VERSION,
         "network_lock": "xahau-testnet",
         "max_fee_drops": 100000,
         "spend_limits": {"XAH": {"per_tx": "25", "per_day": "100"}},
         "destination_allowlist": [
             {"address": DEST, "destination_tag": None},
             {"address": OTHER, "destination_tag": None}],
         "proposal_ttl_seconds": 86400,
         # F6: effective types are the cage-narrowed list INTERSECTED
         # with the policy list — fixtures must allow OfferCreate /
         # OfferCancel explicitly for the positive offer cases.
         "allowed_tx_types": list(C.DEFAULT_ALLOWED_TX_TYPES)
         + ["OfferCreate", "OfferCancel"]}
    p.update(kw)
    return p


def cage_config(**over):
    cfg = A.default_cage_config()
    cfg["bot_account"] = ACCT
    cfg["rules"] = {"R1": {"on": True}, "R2": {"on": False},
                    "R3": {"on": True}, "R4": {"on": True}}
    cfg["sweep_address"] = DEST
    cfg["direction"] = {"spend_asset": "XAH", "accumulate_asset": ACCUM}
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict):
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


def bal_ev(**kw):
    """Register a balance record in the trusted reader and return
    only its REFERENCE ({ledger_index}) for the context (F1)."""
    _COUNTER["bal"] += 1
    ev = {"account": ACCT, "network": "xahau-testnet",
          "balance_xah": "50", "reserve_xah": "2", "owner_count": 10,
          "ledger_index": _COUNTER["bal"], "timestamp": time.time()}
    ev.update(kw)
    _CUR["reader"].balances[(ev["account"], ev["ledger_index"])] = ev
    return {"ledger_index": ev["ledger_index"]}


def quote_ev(**kw):
    """Register a quote record in the trusted reader and return
    only its REFERENCE ({observation_id}) for the context (F1)."""
    _COUNTER["quote"] += 1
    q = {"source": "test-orderbook", "network": "xahau-testnet",
         "spend_asset": "XAH", "accumulate_asset": ACCUM,
         "price": "2", "timestamp": time.time(),
         "observation_id": f"obs-{_COUNTER['quote']}"}
    q.update(kw)
    _CUR["reader"].quotes[q["observation_id"]] = q
    return {"observation_id": q["observation_id"]}


def trig(slot, prop=None, kind="one_shot", **over):
    """Register a trusted rule-trigger record and return its id.
    Fix round 3 shape: every record carries a validity window
    (issued_at/expires_at) and a binding — one_shot binds the
    proposal digest (pass prop=), recurring binds an evidence
    observation id (pass observation_id= via over)."""
    _COUNTER["trig"] += 1
    tid = f"trig-{_COUNTER['trig']}"
    rec = {"trigger_id": tid, "rule_slot": slot, "account": ACCT,
           "network": "xahau-testnet", "kind": kind,
           "issued_at": time.time() - 5,
           "expires_at": time.time() + 3600,
           "proposal_digest": prop["tx_sha256"] if prop else None,
           "observation_id": None}
    rec.update(over)
    _CUR["reader"].triggers[tid] = rec
    return tid


class Env:
    """A fresh, explicitly initialized cage in a fresh temp dir."""

    def __init__(self, pol=None, cfg=None, signer=None):
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        C.XAHAU_DIR = self.tmp
        C.PROPOSALS_DIR = self.tmp / "proposals"
        C.POLICY_PATH = self.tmp / "policy.json"
        C.STATE_PATH = self.tmp / "state.json"
        C.STATE_LOCK_PATH = self.tmp / "state.lock"
        C.AUDIT_PATH = self.tmp / "audit.log"
        self.signer = signer if signer is not None else A.StubSigner()
        self.reader = MemReader()
        self.clock = FakeClock(time.time())
        self.outcomes = {}
        _CUR["reader"] = self.reader
        A.Cage.initialize(self.tmp / "cage", bot_account=ACCT)
        self.cage = A.Cage(
            self.tmp / "cage", pol or policy(),
            cfg if cfg is not None else cage_config(),
            signer=self.signer, evidence_reader=self.reader,
            clock=self.clock,
            operator_verifier=lambda proof: proof == OP_TOKEN,
            outcome_verifier=lambda oid: self.outcomes.get(oid))

    def reg_outcome(self, outcome_id, verdict):
        """Register a validated outcome with the trusted verifier."""
        self.outcomes[outcome_id] = verdict

    def offer_ev(self, claim_id, digest, **kw):
        """Register a trusted OFFER record for a claim (F4, fix
        round 4): ledger evidence identifying the claimed offer
        itself, resolved through the reader by claim id."""
        rec = {"claim_id": claim_id, "tx_sha256": digest,
               "account": ACCT, "network": "xahau-testnet",
               "sequence": 1, "ledger_index": 1}
        rec.update(kw)
        self.reader.offers[claim_id] = rec
        return rec

    def propose(self, tx, network="xahau-testnet", action="send",
                account=ACCT):
        h, path = C.save_proposal(tx, network, account, action)
        return json.loads(path.read_text()), path

    def denied(self, name, prop, path, ctx):
        r = self.cage.evaluate(prop, path, ctx)
        check(name, not r["allowed"] and self.signer.calls == 0
              and len(r["denials"]) > 0)
        return r


def pay_tx(**kw):
    tx = {"Account": ACCT, "TransactionType": "Payment",
          "Destination": DEST, "Amount": C.xah_to_drops(Decimal("5")),
          "Fee": "15", "Sequence": 1, "LastLedgerSequence": 999999,
          "NetworkID": 21338}
    tx.update(kw)
    return tx


def offer_tx(**kw):
    tx = {"Account": ACCT, "TransactionType": "OfferCreate",
          "TakerGets": C.xah_to_drops(Decimal("10")),
          "TakerPays": {"currency": EURGH, "issuer": ISS, "value": "5"},
          "Expiration": C.ripple_time_from_now(3600),
          "Fee": "15", "Sequence": 1, "LastLedgerSequence": 999999,
          "NetworkID": 21338}
    tx.update(kw)
    return tx


def claim_tx(**kw):
    tx = {"Account": ACCT, "TransactionType": "ClaimReward",
          "Issuer": ISS, "Fee": "15", "Sequence": 1,
          "LastLedgerSequence": 999999, "NetworkID": 21338}
    tx.update(kw)
    return tx


def pay_ctx(prop=None, **kw):
    slot = kw.get("rule_slot", "R4")
    ctx = {"rule_slot": slot, "balance_evidence": bal_ev(),
           "trigger_id": trig(slot, prop=prop)}
    ctx.update(kw)
    return ctx


def offer_ctx(prop=None, **kw):
    slot = kw.get("rule_slot", "R1")
    ctx = {"rule_slot": slot, "balance_evidence": bal_ev(),
           "quote": quote_ev(), "trigger_id": trig(slot, prop=prop)}
    ctx.update(kw)
    return ctx


# ---------- positive cases ----------
env = Env()
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("good R4 Payment to sweep address passes, stub called once",
      r["allowed"] and env.signer.calls == 1
      and r["signature"] == "STUBSIG:" + r["tx_sha256"] and r["rid"])
audit_text = env.cage.audit_path.read_text()
check("audit log has authorization, completion, and final records",
      '"signing_authorized"' in audit_text
      and '"signing_completed"' in audit_text
      and '"evaluate_final"' in audit_text
      and r["tx_sha256"] in audit_text
      and r["audit_final_recorded"] and r["completion_recorded"])

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
r = env.cage.evaluate(prop, path, offer_ctx(prop=prop))
check("good R1 OfferCreate at limit price passes, stub called once",
      r["allowed"] and env.signer.calls == 1)

env = Env()
prop, path = env.propose(claim_tx(), action="claim")
r = env.cage.evaluate(prop, path,
                      {"rule_slot": "R3", "balance_evidence": bal_ev(),
                       "trigger_id": trig("R3", prop=prop)})
check("good R3 ClaimReward passes, stub called once",
      r["allowed"] and env.signer.calls == 1)

env = Env()
cancel = {"Account": ACCT, "TransactionType": "OfferCancel",
          "OfferSequence": 7, "Fee": "15", "Sequence": 1,
          "LastLedgerSequence": 999999, "NetworkID": 21338}
prop, path = env.propose(cancel, action="cancel")
r = env.cage.evaluate(prop, path,
                      {"rule_slot": "R1", "balance_evidence": bal_ev(),
                       "trigger_id": trig("R1", prop=prop)})
check("good R1 OfferCancel passes, stub called once",
      r["allowed"] and env.signer.calls == 1)

# ---------- kill switch ----------
env = Env()
env.cage.kill_path.write_text("{}")
prop, path = env.propose(pay_tx())
env.denied("kill file present denied, stub 0", prop, path, pay_ctx())

env = Env(cfg=cage_config(kill_switch=True))
prop, path = env.propose(pay_tx())
env.denied("kill flag in config denied, stub 0", prop, path, pay_ctx())

env = Env()
(env.cage.state_path).write_text("{not json")
prop, path = env.propose(pay_tx())
env.denied("corrupt cage state denied, stub 0", prop, path, pay_ctx())

# ---------- envelope / network ----------
env = Env()
prop, path = env.propose(pay_tx())
prop["tx"]["Amount"] = C.xah_to_drops(Decimal("5000"))  # tamper, no rehash
env.denied("tampered envelope denied, stub 0", prop, path, pay_ctx())

env = Env()
prop, path = env.propose(pay_tx(NetworkID=21337),
                         network="xahau-mainnet")
env.denied("mainnet proposal denied, stub 0", prop, path, pay_ctx())

env = Env()
prop, path = env.propose(pay_tx(NetworkID=21337))
env.denied("NetworkID 21337 denied, stub 0", prop, path, pay_ctx())

# ---------- tx types / shape ----------
for ttype, tx, action in [
        ("Remit", {"Account": ACCT, "TransactionType": "Remit",
                   "Destination": DEST,
                   "Amounts": [{"AmountEntry": {
                       "Amount": C.xah_to_drops(Decimal("1"))}}],
                   "Fee": "15", "Sequence": 1,
                   "LastLedgerSequence": 999999, "NetworkID": 21338},
         "remit"),
        ("URITokenMint", {"Account": ACCT,
                          "TransactionType": "URITokenMint",
                          "URI": "697066733A2F2F74657374",
                          "Fee": "15", "Sequence": 1,
                          "LastLedgerSequence": 999999, "NetworkID": 21338},
         "uritoken-mint"),
        ("AccountSet", {"Account": ACCT, "TransactionType": "AccountSet",
                        "AppLoader": "3C21444F43545950452068746D6C3E",
                        "Fee": "15", "Sequence": 1,
                        "LastLedgerSequence": 999999, "NetworkID": 21338},
         "pwa-publish"),
        ("SetHook", {"Account": ACCT, "TransactionType": "SetHook",
                     "CreateCode": "00",
                     "Fee": "15", "Sequence": 1,
                     "LastLedgerSequence": 999999, "NetworkID": 21338},
         "sethook")]:
    env = Env()
    prop, path = env.propose(tx, action=action)
    env.denied(f"disallowed type {ttype} denied, stub 0",
               prop, path, pay_ctx())

env = Env()
smug = pay_tx()
smug["Paths"] = []
prop, path = env.propose(smug)
env.denied("smuggled Paths field denied, stub 0", prop, path, pay_ctx())

# ---------- caps / fee ----------
env = Env()
prop, path = env.propose(pay_tx(Fee="200000"))
env.denied("fee over cap denied, stub 0", prop, path, pay_ctx())

env = Env()
prop, path = env.propose(pay_tx(Amount=C.xah_to_drops(Decimal("30"))))
env.denied("per-tx over cap denied, stub 0", prop, path, pay_ctx())

env = Env()
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "preloaded", "ts": int(time.time()), "asset": "XAH",
     "amount": "97", "status": "confirmed", "tx_hash": None,
     "last_ledger": None}]}))
prop, path = env.propose(pay_tx())
env.denied("daily cap exceeded denied, stub 0", prop, path, pay_ctx())

env = Env()
(env.cage.data_dir / "state.json").write_text("{corrupt")
prop, path = env.propose(pay_tx())
env.denied("corrupt spend ledger denied, stub 0", prop, path, pay_ctx())

# ---------- destination / sweep ----------
env = Env(pol=policy(destination_allowlist=[]))
prop, path = env.propose(pay_tx())
env.denied("empty allowlist denied, stub 0", prop, path, pay_ctx())

env = Env()
prop, path = env.propose(pay_tx(Destination=OTHER))
env.denied("R4 Payment to non-sweep address denied, stub 0",
           prop, path, pay_ctx())

# ---------- OfferCreate venue rule ----------
env = Env()
noexp = offer_tx()
del noexp["Expiration"]
prop, path = env.propose(noexp, action="buy")
env.denied("offer without Expiration denied, stub 0",
           prop, path, offer_ctx())

env = Env()
prop, path = env.propose(
    offer_tx(Expiration=C.ripple_time_from_now(90000)), action="buy")
env.denied("offer expiry >24h denied, stub 0", prop, path, offer_ctx())

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("stale quote snapshot denied, stub 0", prop, path,
           offer_ctx(quote=quote_ev(timestamp=time.time() - 1000)))

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
ctx = offer_ctx()
del ctx["quote"]
env.denied("missing quote snapshot denied, stub 0", prop, path, ctx)

env = Env()
prop, path = env.propose(
    offer_tx(TakerPays={"currency": EURGH, "issuer": ISS, "value": "4"}),
    action="buy")
env.denied("offer price worse than limit denied, stub 0",
           prop, path, offer_ctx())

env = Env()
prop, path = env.propose(offer_tx(
    TakerGets={"currency": EURGH, "issuer": ISS, "value": "5"},
    TakerPays=C.xah_to_drops(Decimal("10"))), action="buy")
env.denied("wrong offer direction denied, stub 0", prop, path, offer_ctx())

# ---------- balance floor ----------
env = Env()
prop, path = env.propose(pay_tx())
env.denied("balance floor breach denied, stub 0", prop, path,
           pay_ctx(balance_evidence=bal_ev(balance_xah="6")))

env = Env()
prop, path = env.propose(pay_tx())
env.denied("missing balance context denied, stub 0", prop, path,
           {"rule_slot": "R4", "trigger_id": trig("R4")})

# ---------- duplicate / replay ----------
env = Env()
prop, path = env.propose(pay_tx())
r1 = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
r2 = env.cage.evaluate(prop, path, pay_ctx())
check("duplicate tx denied, stub stays 1",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1)

# ---------- rule slots ----------
env = Env()
prop, path = env.propose(pay_tx())
env.denied("unknown rule slot denied, stub 0", prop, path,
           pay_ctx(rule_slot="R9"))

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("OFF rule slot (R2) denied, stub 0", prop, path,
           offer_ctx(rule_slot="R2"))

# ---------- signer failure: ONLY PreResultFailure releases ----------
env = Env(signer=A.StubSigner(fail_pre_result=True))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
state_file = env.cage.data_dir / "state.json"
entries = json.loads(state_file.read_text())["entries"] \
    if state_file.exists() else []
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("signer PreResultFailure denies, reservation + claim released",
      not r["allowed"] and env.signer.calls == 1 and entries == []
      and claims[r["tx_sha256"]]["status"] == "released")


class RaisingSigner:
    """A signer raising an AMBIGUOUS error: SOL's ruling retains
    the claim as unresolved — release is not permitted."""

    def __init__(self):
        self.calls = 0

    def sign(self, tx):
        self.calls += 1
        raise RuntimeError("stub signer boom")


env = Env(signer=RaisingSigner())
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("ambiguous signer error retains claim unresolved + reservation",
      not r["allowed"] and not r["usable"]
      and r["retained_for_reconciliation"]
      and env.signer.calls == 1 and len(entries) == 1
      and claims[r["tx_sha256"]]["status"] == "unresolved")

# ---------- kill auto-trip on failure streak ----------
env = Env()
for i in range(3):
    env.reg_outcome(f"tx-{i}", "failure")
    env.cage.record_outcome(f"tx-{i}")
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx())
check("failure streak >=3 auto-trips kill, stub 0",
      env.cage.kill_path.exists() and not r["allowed"]
      and env.signer.calls == 0)

env = Env()
env.reg_outcome("tx-a", "failure")
env.cage.record_outcome("tx-a")
env.reg_outcome("tx-b", "failure")
env.cage.record_outcome("tx-b")
env.reg_outcome("tx-c", "success")
st = env.cage.record_outcome("tx-c")
check("success resets the failure streak",
      st["failure_streak"] == 0 and not env.cage.kill_path.exists())

# =====================================================================
# SOL fix round (F1-F7) — new discriminating cases
# =====================================================================

# ---------- F1: trusted inputs ----------
env = Env()
prop, path = env.propose(pay_tx(Account=OTHER), account=OTHER)
env.denied("F1 tx account != configured bot account denied, stub 0",
           prop, path, pay_ctx())

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
q = quote_ev()
del q["observation_id"]
env.denied("F1 quote without observation id denied, stub 0",
           prop, path, offer_ctx(quote=q))

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("F1 quote on wrong network denied, stub 0",
           prop, path, offer_ctx(quote=quote_ev(network="xahau-mainnet")))

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("F1 quote asset pair mismatch denied, stub 0",
           prop, path,
           offer_ctx(quote=quote_ev(accumulate_asset=f"USD.{ISS}")))

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1 balance evidence for another account denied, stub 0",
           prop, path, pay_ctx(balance_evidence=bal_ev(account=OTHER)))

env = Env()
prop, path = env.propose(pay_tx())
ev = bal_ev()
del ev["ledger_index"]
env.denied("F1 balance evidence without ledger index denied, stub 0",
           prop, path, pay_ctx(balance_evidence=ev))

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1 stale balance evidence denied, stub 0",
           prop, path,
           pay_ctx(balance_evidence=bal_ev(timestamp=time.time() - 1000)))

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1 unbound balance assertions denied, stub 0",
           prop, path,
           {"rule_slot": "R4", "balance_xah": "50", "reserve_xah": "2"})

# ---------- F2: atomic claims, concurrency, reconciliation ----------
class SlowSigner(A.StubSigner):
    def sign(self, tx):
        time.sleep(0.25)
        return super().sign(tx)


env = Env(signer=SlowSigner())
prop, path = env.propose(pay_tx())
results = []

def _eval():
    results.append(env.cage.evaluate(prop, path, pay_ctx(prop=prop)))

threads = [threading.Thread(target=_eval) for _ in range(2)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("F2 concurrent evaluations of one digest: exactly one stub call",
      env.signer.calls == 1
      and sum(1 for r in results if r["allowed"]) == 1)

env = Env()
prop, path = env.propose(pay_tx())

def _boom(claims):
    raise OSError("completion write boom")

env.cage._complete_claim = _boom
r1 = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims = json.loads(env.cage.claims_path.read_text())["claims"]
claim = claims[r1["tx_sha256"]]
r2 = env.cage.evaluate(prop, path, pay_ctx())
check("F2/F7 failed completion write: token withheld, claim "
      "unresolved and blocked, stub 1",
      r1["allowed"] and not r1["usable"] and r1["signature"] is None
      and r1["retained_for_reconciliation"]
      and claim["status"] == "unresolved"
      and not r2["allowed"] and env.signer.calls == 1)
check("F2 reconcile fencing: no proof and boolean proof both deny",
      env.cage.reconcile_claim(r1["tx_sha256"], "complete") is False
      and env.cage.reconcile_claim(
          r1["tx_sha256"], "complete", proof=True, rid=claim["rid"],
          claim_id=claim["claim_id"],
          expected_status="unresolved") is False)
check("F2 reconcile binds claim id + reservation id, then completes",
      env.cage.reconcile_claim(r1["tx_sha256"], "complete",
                                proof=OP_TOKEN, rid="wrong-rid",
                                claim_id=claim["claim_id"],
                                expected_status="unresolved") is False
      and env.cage.reconcile_claim(
          r1["tx_sha256"], "complete", proof=OP_TOKEN,
          rid=claim["rid"], claim_id=claim["claim_id"],
          expected_status="unresolved") is True
      and json.loads(env.cage.claims_path.read_text())
      ["claims"][r1["tx_sha256"]]["status"] == "completed")

# ---------- F3: persistent state ----------
env = Env()
prop, path = env.propose(pay_tx())
signer2 = A.StubSigner()
cage2 = A.Cage(env.tmp / "cage-uninit", policy(), cage_config(),
               signer=signer2)
r = cage2.evaluate(prop, path, pay_ctx())
check("F3 uninitialized cage denied, stub 0",
      not r["allowed"] and signer2.calls == 0 and r["denials"])

env = Env()
env.cage.claims_path.unlink()
prop, path = env.propose(pay_tx())
env.denied("F3 claims file missing after init denied, stub 0",
           prop, path, pay_ctx())

env = Env()
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": 123, "ts": int(time.time()), "asset": "XAH",
     "amount": "97", "status": "confirmed", "tx_hash": None,
     "last_ledger": None}]}))
prop, path = env.propose(pay_tx())
env.denied("F3 malformed spend-ledger entry denied, stub 0",
           prop, path, pay_ctx())

env = Env()
(env.cage.state_path).write_text(json.dumps(
    {"schema_version": 1, "failure_streak": 0, "killed": "yes",
     "kill_reason": None, "outcomes": []}))
prop, path = env.propose(pay_tx())
env.denied("F3 non-boolean killed field denied, stub 0",
           prop, path, pay_ctx())

env = Env()
(env.cage.state_path).write_text(json.dumps(
    {"schema_version": 1, "failure_streak": -1, "killed": False,
     "kill_reason": None, "outcomes": []}))
prop, path = env.propose(pay_tx())
env.denied("F3 negative failure streak denied, stub 0",
           prop, path, pay_ctx())

env = Env()
env.reg_outcome("dup-tx", "failure")
env.cage.record_outcome("dup-tx")
st = env.cage.record_outcome("dup-tx")
check("F3 duplicate outcome id is counted once",
      st["failure_streak"] == 1)
env.reg_outcome("tx-2", "failure")
env.cage.record_outcome("tx-2")
env.reg_outcome("tx-3", "failure")
st = env.cage.record_outcome("tx-3")
state_on_disk = json.loads(env.cage.state_path.read_text())
check("F3 threshold kill is set in the same durable update",
      st["failure_streak"] == 3 and st["killed"] is True
      and state_on_disk["killed"] is True)

# ---------- F4: balance floor ----------
env = Env()
prop, path = env.propose(claim_tx(), action="claim")
env.denied("F4 fee-only ClaimReward is floor-checked, stub 0",
           prop, path,
           {"rule_slot": "R3", "trigger_id": trig("R3"),
            "balance_evidence": bal_ev(balance_xah="1.0",
                                       reserve_xah="0")})

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F4 negative reserve evidence denied, stub 0",
           prop, path,
           pay_ctx(balance_evidence=bal_ev(reserve_xah="-1")))

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("F4 resting-offer object reserve counted, stub 0",
           prop, path,
           offer_ctx(balance_evidence=bal_ev(balance_xah="13.1")))

env = Env()
prop, path = env.propose(pay_tx())
r1 = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
prop2, path2 = env.propose(pay_tx(Sequence=2))
r2 = env.cage.evaluate(
    prop2, path2,
    pay_ctx(balance_evidence=bal_ev(balance_xah="12")))
check("F4 pending commitments count against the floor",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1
      and any("pending commitments" in d for d in r2["denials"]))

# ---------- F5: venue time + asset identity ----------
env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("F5 NaN quote timestamp denied, stub 0",
           prop, path,
           offer_ctx(quote=quote_ev(timestamp=float("nan"))))

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("F5 infinite quote timestamp denied, stub 0",
           prop, path,
           offer_ctx(quote=quote_ev(timestamp=float("inf"))))

env = Env()
prop, path = env.propose(
    offer_tx(Expiration=str(C.ripple_time_from_now(3600))), action="buy")
env.denied("F5 string Expiration denied, stub 0",
           prop, path, offer_ctx())

env = Env()
prop, path = env.propose(offer_tx(Expiration=True), action="buy")
env.denied("F5 boolean Expiration denied, stub 0",
           prop, path, offer_ctx())

env = Env()
prop, path = env.propose(
    offer_tx(Expiration=C.ripple_time_from_now(-100)), action="buy")
env.denied("F5 already-expired offer denied, stub 0",
           prop, path, offer_ctx())

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.clock.delta = 1000   # trusted clock advances past freshness
env.denied("F5 decision clock rejects a stale-at-decision quote",
           prop, path, offer_ctx())

# currency-code collapse: a 20-byte code that DISPLAYS as "EUR" must
# not satisfy a direction configured for the 3-char code "EUR"
env = Env(cfg=cage_config(
    direction={"spend_asset": "XAH", "accumulate_asset": f"EUR.{ISS}"}))
collapsed = (b"EUR" + b"\x00" * 17).hex().upper()
prop, path = env.propose(offer_tx(
    TakerPays={"currency": collapsed, "issuer": ISS, "value": "5"}),
    action="buy")
ctx = offer_ctx(quote=quote_ev(accumulate_asset=f"EUR.{ISS}"))
env.denied("F5 display-collapsed currency code denied, stub 0",
           prop, path, ctx)

# ---------- F6: configuration ceilings ----------
env = Env(cfg=cage_config(max_fee_drops=200000))
prop, path = env.propose(pay_tx())
env.denied("F6 config fee cap above ceiling invalidates cage, stub 0",
           prop, path, pay_ctx())

env = Env(cfg=cage_config(
    spend_limits={"XAH": {"per_tx": "26", "per_day": "100"}}))
prop, path = env.propose(pay_tx())
env.denied("F6 config per-tx above ceiling invalidates cage, stub 0",
           prop, path, pay_ctx())

pol = policy()
del pol["proposal_ttl_seconds"]
env = Env(pol=pol)
prop, path = env.propose(pay_tx())
env.denied("F6 policy missing proposal_ttl_seconds denied, stub 0",
           prop, path, pay_ctx())

env = Env(cfg=cage_config(rules={"R1": {"on": True},
                                 "R2": {"on": False},
                                 "R3": {"on": True},
                                 "R4": {"on": "false"}}))
prop, path = env.propose(pay_tx())
env.denied("F6 string 'false' slot activation denied, stub 0",
           prop, path, pay_ctx())

env = Env(cfg=cage_config(rules={"R1": {"on": True},
                                 "R2": {"on": False},
                                 "R3": {"on": True},
                                 "R4": {"on": 1}}))
prop, path = env.propose(pay_tx())
env.denied("F6 integer 1 slot activation denied, stub 0",
           prop, path, pay_ctx())

env = Env(cfg=cage_config(
    spend_limits={"XAH": {"per_tx": "6", "per_day": "100"}}))
prop, path = env.propose(
    pay_tx(Amount=C.xah_to_drops(Decimal("10"))))
env.denied("F6 tighter-than-ceiling limits are allowed and enforced",
           prop, path, pay_ctx())

# ---------- F7: audit completeness / never raises ----------
env = Env()
r = env.cage.evaluate("not-a-dict", None, None)
check("F7 malformed proposal/context returns a denial, never raises",
      not r["allowed"] and r["denials"]
      and env.signer.calls == 0)

env = Env()
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, context=["not", "a", "dict"])
check("F7 non-dict context returns a denial, never raises",
      not r["allowed"] and r["denials"] and env.signer.calls == 0)

env = Env()
prop, path = env.propose(pay_tx())
orig_audit = env.cage._audit

def _fail_auth(entry):
    if entry.get("event") == "signing_authorized":
        return False
    return orig_audit(entry)

env.cage._audit = _fail_auth
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F7 authorization audit failure refuses before signer, "
      "reservation + claim released",
      not r["allowed"] and env.signer.calls == 0 and entries == []
      and claims[r["tx_sha256"]]["status"] == "released")

env = Env()
prop, path = env.propose(pay_tx())
orig_audit = env.cage._audit

def _fail_final(entry):
    if entry.get("event") == "evaluate_final":
        return False
    return orig_audit(entry)

env.cage._audit = _fail_final
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F7 final audit failure is reported in the result",
      r["allowed"] and env.signer.calls == 1
      and r["audit_final_recorded"] is False)

# =====================================================================
# SOL fix round 2 (REVISE on d923bfd) — remainders F1-F7
# =====================================================================

# ---------- F1: evidence + clock separation from the proposal path --
env = Env()
prop, path = env.propose(offer_tx(), action="buy")
raw_quote = {"source": "test-orderbook", "network": "xahau-testnet",
             "spend_asset": "XAH", "accumulate_asset": ACCUM,
             "price": "2", "timestamp": time.time(),
             "observation_id": "obs-forged"}
raw_bal = {"account": ACCT, "network": "xahau-testnet",
           "balance_xah": "50", "reserve_xah": "2",
           "ledger_index": 424242, "timestamp": time.time()}
env.denied("F1r fully-fielded caller-fabricated evidence denied, stub 0",
           prop, path,
           {"rule_slot": "R1", "trigger_id": trig("R1"),
            "quote": raw_quote, "balance_evidence": raw_bal})

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1r raw decision clock in context denied, stub 0",
           prop, path, pay_ctx(now=time.time()))

env = Env()
prop, path = env.propose(pay_tx())
ctx = pay_ctx()
ctx["trigger_id"] = trig("R1")   # trusted trigger for a DIFFERENT slot
env.denied("F1r context slot != trusted trigger slot denied, stub 0",
           prop, path, ctx)

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1r unresolvable trigger reference denied, stub 0",
           prop, path, pay_ctx(trigger_id="trig-nope"))

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1r unresolvable balance reference denied, stub 0",
           prop, path, pay_ctx(balance_evidence={"ledger_index": 999999}))

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("F1r unresolvable quote reference denied, stub 0",
           prop, path,
           offer_ctx(quote={"observation_id": "obs-nope"}))

# ---------- F2: live-claim fencing, journal, orphan reservation -----
env = Env(signer=SlowSigner())
prop, path = env.propose(pay_tx())
holder = []
t = threading.Thread(
    target=lambda: holder.append(
        env.cage.evaluate(prop, path, pay_ctx(prop=prop))))
t.start()
active_claim = None
for _ in range(100):
    try:
        cs = json.loads(env.cage.claims_path.read_text())["claims"]
        for d, c in cs.items():
            if c["status"] == "active":
                active_claim = (d, c)
    except Exception:
        pass
    if active_claim:
        break
    time.sleep(0.02)
fenced = active_claim is not None and env.cage.reconcile_claim(
    active_claim[0], "release", proof=OP_TOKEN,
    rid=active_claim[1]["rid"],
    claim_id=active_claim[1]["claim_id"],
    expected_status="active") is False
t.join()
check("F2r reconcile refuses a LIVE (active) claim; signer completes",
      fenced and env.signer.calls == 1 and holder[0]["allowed"]
      and json.loads(env.cage.claims_path.read_text())
      ["claims"][active_claim[0]]["status"] == "completed")

env = Env()
(env.cage.journal_path).write_text(json.dumps(
    {"status": "intent", "tx_sha256": "ab" * 32, "claim_id": "x",
     "rid": None, "rule_slot": "R4", "spends": {"XAH": "5"},
     "offer_reserve_increase": "0", "ts": time.time()}))
prop, path = env.propose(pay_tx())
env.denied("F2r leftover claim journal blocks evaluation, stub 0",
           prop, path, pay_ctx())
check("F2r journal reconciliation requires operator authority",
      env.cage.reconcile_journal(proof=True) is False
      and env.cage.reconcile_journal(proof=OP_TOKEN) is True
      and not env.cage.journal_path.exists())
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2r evaluation passes after journal reconciliation",
      r["allowed"] and env.signer.calls == 1)

env = Env()
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "orphan-rid", "ts": int(time.time()), "asset": "XAH",
     "amount": "1", "status": "pending", "tx_hash": None,
     "last_ledger": None}]}))
prop, path = env.propose(pay_tx())
env.denied("F2r orphan reservation (no claim) blocks, stub 0",
           prop, path, pay_ctx())

# ---------- F3: init over prior state, binding, handoff kill --------
def _raises_valueerror(fn):
    try:
        fn()
        return False
    except ValueError:
        return True


env = Env()
check("F3r initialize refuses over existing initialized state",
      _raises_valueerror(
          lambda: A.Cage.initialize(env.tmp / "cage", bot_account=ACCT)))

stray = Path(tempfile.mkdtemp())
(stray / "leftover.txt").write_text("x")
check("F3r initialize refuses over any pre-existing state file",
      _raises_valueerror(
          lambda: A.Cage.initialize(stray, bot_account=ACCT)))

env = Env()
signer_other = A.StubSigner()
cage_other = A.Cage(env.tmp / "cage", policy(),
                    cage_config(bot_account=OTHER), signer=signer_other,
                    evidence_reader=env.reader, clock=env.clock,
                    operator_verifier=lambda p: p == OP_TOKEN,
                    outcome_verifier=lambda oid: None)
prop, path = env.propose(pay_tx())
r = cage_other.evaluate(prop, path, pay_ctx())
check("F3r init marker bound to a different account denies, stub 0",
      not r["allowed"] and signer_other.calls == 0
      and any("init marker" in d for d in r["denials"]))

env = Env()
env.cage.pre_handoff_hook = lambda: env.cage.engage_kill("drill kill")
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F3r kill before signer handoff prevents the signer call",
      not r["allowed"] and env.signer.calls == 0
      and claims[r["tx_sha256"]]["status"] == "released")

env = Env()
check("F3r unverifiable outcome is refused (no caller verdicts)",
      _raises_valueerror(lambda: env.cage.record_outcome("no-such-id")))

# ---------- F4: cumulative pending offer reserves -------------------
env = Env()
# Fix round 3 (SOL's note): amounts are chosen so the two native
# debits + pending commitment ALONE pass the floor (23.3 - 20.00003
# = 3.29997 >= 3.2 required without prior reserves) — the denial
# is driven by the first offer's 0.2 reserve commitment, which
# raises the requirement to 3.4.
view = bal_ev(balance_xah="23.3", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
prop2, path2 = env.propose(offer_tx(Sequence=2), action="buy")
r2 = env.cage.evaluate(prop2, path2,
                       offer_ctx(prop=prop2, balance_evidence=view))
check("F4r second offer counts the first offer's pending reserve",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1
      and any("pending offer reserves" in d for d in r2["denials"]))

env = Env()
view = bal_ev(balance_xah="30", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
prop2, path2 = env.propose(offer_tx(Sequence=2), action="buy")
r2 = env.cage.evaluate(prop2, path2,
                       offer_ctx(prop=prop2, balance_evidence=view))
check("F4r two offers pass when headroom covers cumulative reserves",
      r1["allowed"] and r2["allowed"] and env.signer.calls == 2)

env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
prop2, path2 = env.propose(claim_tx(Fee="100000"), action="claim")
r2 = env.cage.evaluate(prop2, path2,
                       {"rule_slot": "R3",
                        "trigger_id": trig("R3", prop=prop2),
                        "balance_evidence": view})
check("F4r fee-only tx after an offer counts its pending reserve",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1
      and any("pending offer reserves" in d for d in r2["denials"]))

# ---------- F5: exact price + representability ----------------------
env = Env()
prop, path = env.propose(
    offer_tx(TakerPays={"currency": EURGH, "issuer": ISS, "value": "3"}),
    action="buy")
env.denied("F5r price boundary: division-rounded-equal but exactly "
           "worse denied, stub 0",
           prop, path,
           offer_ctx(quote=quote_ev(
               price="3.3333333333333333333333333333")))

env = Env()
prop, path = env.propose(
    offer_tx(TakerPays={"currency": EURGH, "issuer": ISS,
                        "value": "1.234567890123456"}),
    action="buy")
env.denied("F5r 16-significant-digit issued amount denied, stub 0",
           prop, path, offer_ctx())

# ---------- F6: effective policy + immutable snapshot ---------------
env = Env(pol=policy(max_fee_drops=10))
prop, path = env.propose(pay_tx())
env.denied("F6r tighter POLICY fee cap is effective, stub 0",
           prop, path, pay_ctx())

env = Env(pol=policy(spend_limits={"XAH": {"per_tx": "3",
                                           "per_day": "100"}}))
prop, path = env.propose(pay_tx())
env.denied("F6r tighter POLICY spend limit is effective, stub 0",
           prop, path, pay_ctx())

pol = policy()
cfg = cage_config()
env = Env(pol=pol, cfg=cfg)
pol["max_fee_drops"] = 1
pol["spend_limits"]["XAH"]["per_tx"] = "1"
cfg["max_fee_drops"] = 1
cfg["rules"]["R4"]["on"] = False
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F6r post-construction mutation of inputs has no effect",
      r["allowed"] and env.signer.calls == 1)

# ---------- F7: the three completion failures, separately -----------
env = Env()
prop, path = env.propose(pay_tx())
env.cage._complete_claim = _boom
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F7r claim-store completion failure: fields separate, "
      "token withheld, claim unresolved",
      r["allowed"] and not r["usable"] and r["signature"] is None
      and r["claim_completion_recorded"] is False
      and r["completion_audit_recorded"] is True
      and r["audit_final_recorded"] is True
      and claims[r["tx_sha256"]]["status"] == "unresolved")

env = Env()
prop, path = env.propose(pay_tx())
orig_audit = env.cage._audit

def _fail_completion_audit(entry):
    if entry.get("event") == "signing_completed":
        return False
    return orig_audit(entry)

env.cage._audit = _fail_completion_audit
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F7r completion-AUDIT failure: token withheld, claim retained",
      r["allowed"] and not r["usable"] and r["signature"] is None
      and r["completion_audit_recorded"] is False
      and r["claim_completion_recorded"] is False
      and claims[r["tx_sha256"]]["status"] == "unresolved"
      and env.signer.calls == 1)

env = Env()
prop, path = env.propose(pay_tx())
orig_audit = env.cage._audit

def _fail_final_audit(entry):
    if entry.get("event") == "evaluate_final":
        return False
    return orig_audit(entry)

env.cage._audit = _fail_final_audit
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F7r final-audit failure: usable result, flag reports it",
      r["allowed"] and r["usable"]
      and r["audit_final_recorded"] is False
      and r["completion_recorded"] is True and env.signer.calls == 1)

# =====================================================================
# SOL fix round 3 (REVISE on 8b6d0d7) — remainders F1-F6 (F7 closed)
# =====================================================================

# ---------- F1rr: trigger validity window + binding ------------------
env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1rr expired trigger denied, stub 0", prop, path,
           pay_ctx(trigger_id=trig(
               "R4", prop=prop, issued_at=time.time() - 7200,
               expires_at=time.time() - 3600)))

env = Env()
prop, path = env.propose(pay_tx())
env.denied("F1rr not-yet-valid trigger denied, stub 0", prop, path,
           pay_ctx(trigger_id=trig(
               "R4", prop=prop, issued_at=time.time() + 600,
               expires_at=time.time() + 3600)))

env = Env()
prop, path = env.propose(pay_tx())
tid = trig("R4", prop=prop)
del env.reader.triggers[tid]["expires_at"]
env.denied("F1rr trigger without a validity window denied, stub 0",
           prop, path, pay_ctx(trigger_id=tid))

env = Env()
prop, path = env.propose(pay_tx())
prop_other, _ = env.propose(pay_tx(Sequence=9))
env.denied("F1rr one-shot trigger bound to another digest denied, "
           "stub 0", prop, path,
           pay_ctx(trigger_id=trig("R4", prop=prop_other)))

env = Env(signer=A.StubSigner(fail_pre_result=True))
prop, path = env.propose(pay_tx())
tid = trig("R4", prop=prop)
r1 = env.cage.evaluate(prop, path, pay_ctx(prop=prop, trigger_id=tid))
r2 = env.cage.evaluate(prop, path, pay_ctx(prop=prop, trigger_id=tid))
check("F1rr one-shot trigger is consumed by the first claim",
      not r1["allowed"] and not r2["allowed"]
      and env.signer.calls == 1
      and any("consumed" in d for d in r2["denials"]))

env = Env()
q = quote_ev()
tid = trig("R1", kind="recurring", observation_id=q["observation_id"])
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path, offer_ctx(trigger_id=tid, quote=q))
prop2, path2 = env.propose(offer_tx(Sequence=2), action="buy")
r2 = env.cage.evaluate(prop2, path2, offer_ctx(trigger_id=tid, quote=q))
check("F1rr recurring trigger bound to the decision's evidence "
      "authorizes repeated decisions on that evidence",
      r1["allowed"] and r2["allowed"] and env.signer.calls == 2)

env = Env()
tid = trig("R1", kind="recurring", observation_id="obs-someone-else")
prop, path = env.propose(offer_tx(), action="buy")
env.denied("F1rr recurring trigger bound to other evidence denied, "
           "stub 0", prop, path, offer_ctx(trigger_id=tid))

# ---------- F1rr: proposal snapshot + stub-result binding ------------
env = Env()
prop, path = env.propose(pay_tx())
digest0 = prop["tx_sha256"]
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
prop["tx"]["Amount"] = C.xah_to_drops(Decimal("999"))  # caller mutates
check("F1rr snapshot: signed digest/token are the approved "
      "snapshot's, unaffected by later caller mutation",
      r["allowed"] and env.signer.signed == [digest0]
      and r["signature"] == "STUBSIG:" + digest0
      and r["tx_sha256"] == digest0)


class MutatingSigner:
    """Mutates the tx object it is handed and returns a token over
    the MUTATED bytes: the cage must treat the result as uncertain
    (it is not a signature over the approved snapshot)."""

    def __init__(self):
        self.calls = 0

    def sign(self, tx):
        self.calls += 1
        tx["Fee"] = "999999"
        return "STUBSIG:" + C.tx_sha256(tx)


env = Env(signer=MutatingSigner())
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F1rr signer token mismatch: uncertain, claim unresolved, "
      "caller's tx untouched (signer got its own copy)",
      env.signer.calls == 1 and not r["usable"]
      and r["signature"] is None
      and claims[r["tx_sha256"]]["status"] == "unresolved"
      and prop["tx"]["Fee"] == "15")

# ---------- F2rr: abandoned claimed/active claims --------------------
def _second_instance(env):
    return A.Cage(env.tmp / "cage", policy(), cage_config(),
                  signer=A.StubSigner(), evidence_reader=env.reader,
                  clock=env.clock,
                  operator_verifier=lambda p: p == OP_TOKEN,
                  outcome_verifier=lambda oid: None)


env = Env()
prop, path = env.propose(pay_tx())

def _crash_hook():
    raise KeyboardInterrupt()

env.cage.pre_handoff_hook = _crash_hook
crashed = False
try:
    env.cage.evaluate(prop, path, pay_ctx(prop=prop))
except KeyboardInterrupt:
    crashed = True
claims = json.loads(env.cage.claims_path.read_text())["claims"]
claim = claims[prop["tx_sha256"]]
own = env.cage.reconcile_claim(prop["tx_sha256"], "release",
                               proof=OP_TOKEN, rid=claim["rid"],
                               claim_id=claim["claim_id"],
                               expected_status="claimed")
# Fix round 4: the crashed instance is still ALIVE in this process
# and holds its ownership flock — a second instance must refuse
# while it lives (see the F2rrr fence tests). Death is simulated
# by close(), which releases the fence exactly as process death
# would via the OS.
env.cage.close()
cage_b = _second_instance(env)
ok_b = cage_b.reconcile_claim(prop["tx_sha256"], "release",
                              proof=OP_TOKEN, rid=claim["rid"],
                              claim_id=claim["claim_id"],
                              expected_status="claimed")
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F2rr abandoned CLAIMED claim: live owner fenced, a new "
      "instance reconciles it after the owner is gone",
      crashed and claim["status"] == "claimed" and own is False
      and ok_b is True
      and claims[prop["tx_sha256"]]["status"] == "released"
      and entries == [])


class CrashSigner:
    """Dies (BaseException) mid-handoff: the claim is left ACTIVE."""

    def __init__(self):
        self.calls = 0

    def sign(self, tx):
        self.calls += 1
        raise KeyboardInterrupt()


env = Env(signer=CrashSigner())
prop, path = env.propose(pay_tx())
crashed = False
try:
    env.cage.evaluate(prop, path, pay_ctx(prop=prop))
except KeyboardInterrupt:
    crashed = True
claims = json.loads(env.cage.claims_path.read_text())["claims"]
claim = claims[prop["tx_sha256"]]
own = env.cage.reconcile_claim(prop["tx_sha256"], "release",
                               proof=OP_TOKEN, rid=claim["rid"],
                               claim_id=claim["claim_id"],
                               expected_status="active")
env.cage.close()   # fix round 4: owner death releases the fence
cage_b = _second_instance(env)
ok_b = cage_b.reconcile_claim(prop["tx_sha256"], "complete",
                              proof=OP_TOKEN, rid=claim["rid"],
                              claim_id=claim["claim_id"],
                              expected_status="active")
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F2rr abandoned ACTIVE claim: live owner fenced, a new "
      "instance reconciles it after the owner is gone",
      crashed and claim["status"] == "active" and own is False
      and ok_b is True
      and claims[prop["tx_sha256"]]["status"] == "completed")

# ---------- F2rr: journal recovery at each write boundary ------------
def _journal(intent_id, digest, rid=None, claim_id="c-journal"):
    return {"status": "intent", "intent_id": intent_id,
            "tx_sha256": digest, "claim_id": claim_id, "rid": rid,
            "rule_slot": "R4", "spends": {"XAH": "5"},
            "offer_reserve_increase": "0",
            "balance_ledger_index": 1000,
            "owner_count_at_decision": 10, "offer_objects": 0,
            "owner_token": "dead-instance", "owner_pid": 99999,
            "ts": time.time()}


# boundary 1: crash between journal write and tracker call —
# no reservation exists, the journal clears safely, evaluation runs
env = Env()
(env.cage.journal_path).write_text(json.dumps(
    _journal("intent-b1", "cd" * 32)))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rr boundary 1 (intent only): journal cleared, evaluation "
      "proceeds", r["allowed"] and env.signer.calls == 1
      and not env.cage.journal_path.exists())

# boundary 2: crash between tracker call and claim write — a bound
# reservation exists with no claim: recovery ADOPTS it as unresolved
env = Env()
digest_b2 = "ef" * 32
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "r-adopt", "ts": int(time.time()), "asset": "XAH",
     "amount": "5.000015", "status": "pending", "tx_hash": digest_b2,
     "last_ledger": 999999}]}))
(env.cage.journal_path).write_text(json.dumps(
    _journal("intent-b2", digest_b2, claim_id="c-adopt")))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
calls_at_adoption = env.signer.calls
claims = json.loads(env.cage.claims_path.read_text())["claims"]
adopted = claims.get(digest_b2) or {}
rec = env.cage.reconcile_claim(digest_b2, "release", proof=OP_TOKEN,
                               rid="r-adopt", claim_id="c-adopt",
                               expected_status="unresolved")
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
prop2, path2 = env.propose(pay_tx(Sequence=2))
r2 = env.cage.evaluate(prop2, path2, pay_ctx(prop=prop2))
check("F2rr boundary 2 (reservation, no claim): adopted as "
      "unresolved, operator releases it, evaluation proceeds",
      not r["allowed"] and calls_at_adoption == 0
      and adopted.get("status") == "unresolved"
      and adopted.get("rid") == "r-adopt" and rec is True
      and entries == [] and r2["allowed"])

# boundary 3: crash between claim write and journal cleanup — the
# claim landed: journal clears, its reservation is NEVER released
env = Env()
digest_b3 = "ab" * 32
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "r-live", "ts": int(time.time()), "asset": "XAH",
     "amount": "5", "status": "pending", "tx_hash": digest_b3,
     "last_ledger": 999999}]}))
(env.cage.claims_path).write_text(json.dumps(
    {"schema_version": 1, "claims": {digest_b3: {
        "status": "claimed", "claim_id": "c-live", "rid": "r-live",
        "ts": time.time(), "rule_slot": "R4", "spends": {"XAH": "5"},
        "offer_reserve_increase": "0", "balance_ledger_index": 1000,
        "handoff_token": None, "signature": None}}}))
(env.cage.journal_path).write_text(json.dumps(
    _journal("intent-b3", digest_b3, rid="r-live",
             claim_id="c-live")))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F2rr boundary 3 (claim landed): journal cleared, live "
      "claim's reservation NOT released, evaluation proceeds",
      r["allowed"] and not env.cage.journal_path.exists()
      and any(e["rid"] == "r-live" and e["status"] == "pending"
              for e in entries)
      and claims[digest_b3]["status"] == "claimed")

# sync failure after reserve: a persistence failure — journal is
# retained, recovery adopts, operator releases, evaluation proceeds
env = Env()
prop, path = env.propose(pay_tx())

def _fsync_boom(p):
    raise OSError("fsync boom")

env.cage._fsync_path = _fsync_boom
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
journal_kept = env.cage.journal_path.exists()
del env.cage._fsync_path
rec_j = env.cage.reconcile_journal(proof=OP_TOKEN)
claims = json.loads(env.cage.claims_path.read_text())["claims"]
adopted = claims.get(prop["tx_sha256"]) or {}
rec_c = env.cage.reconcile_claim(
    prop["tx_sha256"], "release", proof=OP_TOKEN,
    rid=adopted.get("rid"), claim_id=adopted.get("claim_id"),
    expected_status="unresolved")
r2 = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rr tracker sync failure is a persistence failure: denied, "
      "journal retained, adoption + release recover it",
      not r["allowed"] and env.signer.calls == 1 and journal_kept
      and rec_j is True and adopted.get("status") == "unresolved"
      and rec_c is True and r2["allowed"])

# ---------- F3rr: synchronized handoff + kill evidence ---------------
class BlockingSigner(A.StubSigner):
    def __init__(self):
        super().__init__()
        self.started = threading.Event()
        self.release = threading.Event()

    def sign(self, tx):
        self.started.set()
        self.release.wait(5)
        return super().sign(tx)


env = Env(signer=BlockingSigner())
prop, path = env.propose(pay_tx())
holder = []
t = threading.Thread(target=lambda: holder.append(
    env.cage.evaluate(prop, path, pay_ctx(prop=prop))))
t.start()
started = env.signer.started.wait(2)
kill_done = []
kt = threading.Thread(target=lambda: kill_done.append(
    env.cage.engage_kill("mid-call kill")))
kt.start()
time.sleep(0.3)
mid_blocked = started and kt.is_alive() \
    and not env.cage.kill_path.exists()
env.signer.release.set()
t.join()
kt.join()
check("F3rr kill attempted DURING the stub call cannot take effect "
      "until the call completes; the authorized call finishes",
      mid_blocked and holder[0]["allowed"] and env.signer.calls == 1
      and kill_done == [True] and env.cage.kill_path.exists())

env = Env()
env.cage.kill_path = env.tmp / "no-such-dir" / "KILL"

def _write_boom(path, obj):
    raise OSError("write boom")

env.cage._atomic_write_json = _write_boom
raised = False
try:
    env.cage.engage_kill("drill")
except OSError:
    raised = True
audit_text = env.cage.audit_path.read_text() \
    if env.cage.audit_path.exists() else ""
check("F3rr kill with both write routes failing reports failure, "
      "never kill_engaged",
      raised and '"kill_engaged"' not in audit_text
      and '"kill_failed"' in audit_text)

# ---------- F4rr: reflection needs owner-count evidence --------------
env = Env()
view1 = bal_ev(balance_xah="13.25", reserve_xah="2", owner_count=10)
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view1))
view2 = bal_ev(balance_xah="13.25", reserve_xah="2", owner_count=10)
prop2, path2 = env.propose(claim_tx(Fee="100000"), action="claim")
r2 = env.cage.evaluate(prop2, path2,
                       {"rule_slot": "R3",
                        "trigger_id": trig("R3", prop=prop2),
                        "balance_evidence": view2})
check("F4rr newer ledger WITHOUT owner-count reflection still "
      "counts the earlier offer's reserve",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1
      and any("pending offer reserves" in d for d in r2["denials"]))

env = Env()
view1 = bal_ev(balance_xah="13.25", reserve_xah="2", owner_count=10)
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view1))
view2 = bal_ev(balance_xah="13.25", reserve_xah="2", owner_count=11)
prop2, path2 = env.propose(claim_tx(Fee="100000"), action="claim")
r2 = env.cage.evaluate(prop2, path2,
                       {"rule_slot": "R3",
                        "trigger_id": trig("R3", prop=prop2),
                        "balance_evidence": view2})
# Fix round 4 SUPERSEDES the round-3 reflection rule: an aggregate
# owner-count increase alone releases NOTHING (it does not identify
# the offer). The commitment stands until per-claim evidence —
# see the F4rrr tests below.
check("F4rr owner-count increase ALONE no longer releases the "
      "earlier offer's reserve (aggregate crediting removed)",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1
      and any("pending offer reserves" in d for d in r2["denials"]))

env = Env(signer=RaisingSigner())
view1 = bal_ev(balance_xah="13.25", reserve_xah="2", owner_count=10)
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view1))
view2 = bal_ev(balance_xah="13.25", reserve_xah="2", owner_count=10)
prop2, path2 = env.propose(claim_tx(Fee="100000"), action="claim")
r2 = env.cage.evaluate(prop2, path2,
                       {"rule_slot": "R3",
                        "trigger_id": trig("R3", prop=prop2),
                        "balance_evidence": view2})
check("F4rr an UNRESOLVED claim's reserve also survives a newer "
      "ledger index without reflection",
      not r1["allowed"] and not r2["allowed"]
      and env.signer.calls == 1
      and any("pending offer reserves" in d for d in r2["denials"]))

# ---------- F5rr: wire-format boundaries ------------------------------
check("F5rr wire minimum 1000000000000000e-96 accepts",
      A._ledger_representable(Decimal("1000000000000000e-96")))
check("F5rr just below the wire minimum denies",
      not A._ledger_representable(Decimal("999999999999999e-96")))
check("F5rr wire maximum 9999999999999999e80 accepts",
      A._ledger_representable(Decimal("9999999999999999e80")))
check("F5rr just above the wire maximum denies",
      not A._ledger_representable(Decimal("1000000000000000e81")))
check("F5rr 17 significant digits deny even though rounding "
      "would fit", not A._ledger_representable(
          Decimal("1.0000000000000001")))
check("F5rr trailing zeros strip exactly (no rounding): "
      "1.5000000000000000 accepts",
      A._ledger_representable(Decimal("1.5000000000000000")))

env = Env()
prop, path = env.propose(offer_tx(
    TakerPays={"currency": EURGH, "issuer": ISS, "value": "1e-82"}),
    action="buy")
env.denied("F5rr issued amount below the wire minimum denied, "
           "stub 0", prop, path, offer_ctx())

# ---------- F6rr: normalization collisions take the minimum ----------
def _alias_policy(reverse):
    pair = [(f"{EURGH}.{ISS}", {"per_tx": "25", "per_day": "100"}),
            (f"EURGH.{ISS}", {"per_tx": "3", "per_day": "100"})]
    if reverse:
        pair = pair[::-1]
    limits = {"XAH": {"per_tx": "25", "per_day": "100"}}
    for k, v in pair:
        limits[k] = v
    return policy(spend_limits=limits)


env_a = Env(pol=_alias_policy(False))
env_b = Env(pol=_alias_policy(True))
check("F6rr colliding aliases resolve to the minimum in BOTH "
      "orders (policy table)",
      env_a.cage.effective_limits[ACCUM]["per_tx"] == Decimal("3")
      and env_b.cage.effective_limits[ACCUM]["per_tx"] == Decimal("3"))
for env in (env_a, env_b):
    prop, path = env.propose(pay_tx(
        Amount={"currency": EURGH, "issuer": ISS, "value": "5"}))
    env.denied("F6rr the tighter colliding limit is enforced, "
               "stub 0", prop, path, pay_ctx())

env = Env(cfg=cage_config(spend_limits={
    f"{EURGH}.{ISS}": {"per_tx": "25", "per_day": "100"},
    f"EURGH.{ISS}": {"per_tx": "3", "per_day": "100"}}))
check("F6rr colliding aliases resolve to the minimum (cage table)",
      env.cage.effective_limits[ACCUM]["per_tx"] == Decimal("3"))

# =====================================================================
# SOL fix round 4 (REVISE on 1bf803b) — remainders F1-F4
# (F5, F6, F7 closed and untouched)
# =====================================================================

# ---------- F1rrr: consumption rechecked under the claim lock -------
class BarrierReader(MemReader):
    """Arranges SOL's exact overlap: the barrier syncs the two
    trigger lookups so BOTH evaluations pass the unlocked
    consumption check; the SECOND balance lookup then sleeps, so
    the overlapping evaluation reaches the claim lock only after
    the first attempt has consumed the trigger AND released its
    claim (pre-result failure) — at that point the duplicate
    check no longer blocks it, and only the claim-time
    consumption recheck can deny it."""

    def __init__(self):
        super().__init__()
        self.barrier = threading.Barrier(2)
        self.calls = 0
        self.bal_calls = 0
        self._mutex = threading.Lock()

    def get_trigger(self, trigger_id):
        with self._mutex:
            self.calls += 1
            n = self.calls
        if n <= 2:
            self.barrier.wait(5)
            time.sleep(0.05)
        return super().get_trigger(trigger_id)

    def get_balance(self, account, ledger_index):
        with self._mutex:
            self.bal_calls += 1
            n = self.bal_calls
        if n == 2:
            time.sleep(0.5)
        return super().get_balance(account, ledger_index)


class FailOnceSigner(A.StubSigner):
    """First call fails pre-result (its claim is released); any
    later call would succeed — the overlapping evaluation must
    never reach the stub."""

    def sign(self, tx):
        if self.calls == 0:
            self.calls += 1
            raise A.PreResultFailure("first attempt fails pre-result")
        return super().sign(tx)


env = Env(signer=FailOnceSigner())
barrier_reader = BarrierReader()
env.reader = barrier_reader
env.cage.evidence_reader = barrier_reader
_CUR["reader"] = barrier_reader
prop, path = env.propose(pay_tx())
ctx = pay_ctx(prop=prop)
results = []
threads = [threading.Thread(
    target=lambda: results.append(env.cage.evaluate(prop, path, ctx)))
    for _ in range(2)]
for t in threads:
    t.start()
for t in threads:
    t.join()
pre_result = [r for r in results
              if any("failed before producing a result" in d
                     for d in r["denials"])]
consumed_hit = [r for r in results
                if any("consumed" in d for d in r["denials"])]
check("F1rrr overlapping one-shot evaluations: both pass the "
      "unlocked check, exactly one reaches the stub, the other "
      "denies at claim time on consumption",
      env.signer.calls == 1 and len(results) == 2
      and len(pre_result) == 1 and len(consumed_hit) == 1
      and all(not r["allowed"] for r in results))

# ---------- F1rrr: journal <-> consumption agreement -----------------
env = Env()
prop, path = env.propose(pay_tx())
tid = trig("R4", prop=prop)
(env.cage.journal_path).write_text(json.dumps(
    {"status": "intent", "intent_id": "intent-noconsume",
     "tx_sha256": "cd" * 32, "claim_id": "c-noconsume",
     "rid": None, "rule_slot": "R4", "trigger_id": tid,
     "trigger_kind": "one_shot", "pre_existing_rids": [],
     "spends": {"XAH": "5"}, "offer_reserve_increase": "0",
     "balance_ledger_index": 1000, "owner_count_at_decision": 10,
     "offer_objects": 0, "owner_token": "dead-instance",
     "owner_pid": 99999, "ts": time.time()}))
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop, trigger_id=tid))
claims_doc = json.loads(env.cage.claims_path.read_text())
check("F1rrr journal cleared with NO reservation: the intent's "
      "trigger is NOT consumed by recovery — the real evaluation "
      "proceeds and consumes it once, by its own claim",
      r["allowed"] and env.signer.calls == 1
      and claims_doc["consumed_triggers"] == [tid])

env = Env()
digest_b = "ef" * 32
tid_b = "trig-adopted"
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "r-adopt4", "ts": int(time.time()), "asset": "XAH",
     "amount": "5.000015", "status": "pending", "tx_hash": digest_b,
     "last_ledger": 999999}]}))
(env.cage.journal_path).write_text(json.dumps(
    {"status": "intent", "intent_id": "intent-adopt4",
     "tx_sha256": digest_b, "claim_id": "c-adopt4",
     "rid": None, "rule_slot": "R4", "trigger_id": tid_b,
     "trigger_kind": "one_shot", "spends": {"XAH": "5.000015"},
     "offer_reserve_increase": "0", "balance_ledger_index": 1000,
     "owner_count_at_decision": 10, "offer_objects": 0,
     "owner_token": "dead-instance", "owner_pid": 99999,
     "ts": time.time()}))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims_doc = json.loads(env.cage.claims_path.read_text())
check("F1rrr journal adoption commits the intent's one-shot "
      "consumption WITH the adopted claim (same claims write)",
      not r["allowed"] and env.signer.calls == 0
      and claims_doc["claims"][digest_b]["status"] == "unresolved"
      and claims_doc["consumed_triggers"] == [tid_b])

env = Env()
digest_c = "ab" * 32
tid_c = "trig-landed"
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "r-live4", "ts": int(time.time()), "asset": "XAH",
     "amount": "5", "status": "pending", "tx_hash": digest_c,
     "last_ledger": 999999}]}))
(env.cage.claims_path).write_text(json.dumps(
    {"schema_version": 1, "consumed_triggers": [tid_c],
     "claims": {digest_c: {
         "status": "claimed", "claim_id": "c-live4",
         "rid": "r-live4", "ts": time.time(), "rule_slot": "R4",
         "spends": {"XAH": "5"}, "offer_reserve_increase": "0",
         "balance_ledger_index": 1000,
         "handoff_token": None, "signature": None}}}))
(env.cage.journal_path).write_text(json.dumps(
    {"status": "intent", "intent_id": "intent-landed",
     "tx_sha256": digest_c, "claim_id": "c-live4",
     "rid": "r-live4", "rule_slot": "R4", "trigger_id": tid_c,
     "trigger_kind": "one_shot", "spends": {"XAH": "5"},
     "offer_reserve_increase": "0", "balance_ledger_index": 1000,
     "owner_count_at_decision": 10, "offer_objects": 0,
     "owner_token": "dead-instance", "owner_pid": 99999,
     "ts": time.time()}))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims_doc = json.loads(env.cage.claims_path.read_text())
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
check("F1rrr claim landed + journal leftover: journal cleared, "
      "claim, reservation, and consumption all intact",
      r["allowed"] and not env.cage.journal_path.exists()
      and claims_doc["claims"][digest_c]["status"] == "claimed"
      and tid_c in claims_doc["consumed_triggers"]
      and any(e["rid"] == "r-live4" for e in entries))

# ---------- F1rrr: recurring observation verified for ALL types -----
env = Env()
q = quote_ev(timestamp=time.time() - 1000)
tid = trig("R4", kind="recurring", observation_id=q["observation_id"])
prop, path = env.propose(pay_tx())
env.denied("F1rrr recurring trigger with a STALE bound observation "
           "denies a Payment (observation verified for all types), "
           "stub 0", prop, path,
           {"rule_slot": "R4", "balance_evidence": bal_ev(),
            "trigger_id": tid, "quote": q})

env = Env()
q = quote_ev()
tid = trig("R4", kind="recurring", observation_id=q["observation_id"])
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path,
                      {"rule_slot": "R4", "balance_evidence": bal_ev(),
                       "trigger_id": tid, "quote": q})
check("F1rrr recurring trigger with a fresh bound observation "
      "authorizes a Payment",
      r["allowed"] and env.signer.calls == 1)

env = Env()
q = quote_ev()
tid = trig("R3", kind="recurring", observation_id=q["observation_id"])
prop, path = env.propose(claim_tx(), action="claim")
r = env.cage.evaluate(prop, path,
                      {"rule_slot": "R3", "balance_evidence": bal_ev(),
                       "trigger_id": tid, "quote": q})
check("F1rrr recurring trigger authorizes a ClaimReward on its "
      "bound observation",
      r["allowed"] and env.signer.calls == 1)

# ---------- F1rrr: pre-handoff mutation seam --------------------------
env = Env()
prop, path = env.propose(pay_tx())
digest0 = prop["tx_sha256"]

def _mutate_caller_tx():
    prop["tx"]["Amount"] = C.xah_to_drops(Decimal("999"))
    prop["tx"]["Fee"] = "999999"

env.cage.pre_handoff_hook = _mutate_caller_tx
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F1rrr mutation of the caller's tx AT the pre-handoff seam "
      "(after snapshot, before signer) cannot change the signed "
      "bytes", r["allowed"] and env.signer.signed == [digest0]
      and r["signature"] == "STUBSIG:" + digest0)

# ---------- F2rrr: the durable ownership fence ------------------------
env = Env()
digest_f = "aa" * 32
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "r-fence", "ts": int(time.time()), "asset": "XAH",
     "amount": "5", "status": "pending", "tx_hash": digest_f,
     "last_ledger": 999999}]}))
(env.cage.claims_path).write_text(json.dumps(
    {"schema_version": 1, "consumed_triggers": [],
     "claims": {digest_f: {
         "status": "active", "claim_id": "c-fence",
         "rid": "r-fence", "ts": time.time(), "rule_slot": "R4",
         "spends": {"XAH": "5"}, "offer_reserve_increase": "0",
         "balance_ledger_index": 1000,
         "owner_token": env.cage._instance_token,
         "owner_pid": os.getpid(),
         "handoff_token": "tok", "signature": None}}}))
cage_b = _second_instance(env)
refused_live = cage_b.reconcile_claim(
    digest_f, "release", proof=OP_TOKEN, rid="r-fence",
    claim_id="c-fence", expected_status="active") is False
env.cage.close()
ok_dead = cage_b.reconcile_claim(
    digest_f, "release", proof=OP_TOKEN, rid="r-fence",
    claim_id="c-fence", expected_status="active") is True
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F2rrr ownership fence: a second LIVE instance cannot "
      "reconcile the first instance's active claim; after the "
      "owner closes (death), it can",
      refused_live and ok_dead and entries == []
      and claims[digest_f]["status"] == "released")

env = Env()
prop, path = env.propose(pay_tx())
attempt = {}

def _second_instance_reconcile():
    claims_now = json.loads(
        env.cage.claims_path.read_text())["claims"]
    claim_now = claims_now[prop["tx_sha256"]]
    cage_b = _second_instance(env)
    attempt["result"] = cage_b.reconcile_claim(
        prop["tx_sha256"], "release", proof=OP_TOKEN,
        rid=claim_now["rid"], claim_id=claim_now["claim_id"],
        expected_status="claimed")

env.cage.pre_handoff_hook = _second_instance_reconcile
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rrr second live instance is refused at the UNLOCKED "
      "pre-handoff boundary while the owner is mid-operation; "
      "the owner's own evaluation completes",
      attempt.get("result") is False and r["allowed"]
      and env.signer.calls == 1)

# ---------- F2rrr: crash at the REAL tracker-write boundary ----------
env = Env()
prop, path = env.propose(pay_tx())
tid = trig("R4", prop=prop)
orig_jw = env.cage._journal_write

def _crash_after_reserve(entry):
    if entry.get("rid"):
        raise OSError("crash after the tracker write, before the "
                      "journal could record the reservation id")
    return orig_jw(entry)

env.cage._journal_write = _crash_after_reserve
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop, trigger_id=tid))
del env.cage._journal_write
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
tracker_rids = {e["rid"] for e in entries
                if e["status"] == "pending"}
journal_kept = env.cage.journal_path.exists()
rec_j = env.cage.reconcile_journal(proof=OP_TOKEN)
claims_doc = json.loads(env.cage.claims_path.read_text())
adopted = claims_doc["claims"].get(prop["tx_sha256"]) or {}
rec_c = env.cage.reconcile_claim(
    prop["tx_sha256"], "release", proof=OP_TOKEN,
    rid=adopted.get("rid"), claim_id=adopted.get("claim_id"),
    expected_status="unresolved")
entries_after = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
r2 = env.cage.evaluate(prop, path, pay_ctx(prop=prop, trigger_id=tid))
check("F2rrr crash after the REAL tracker write (journal rid "
      "binding patched to fail): recovery identifies the "
      "reservation by set difference, adopts it bound to the "
      "tracker rid, and commits the trigger consumption",
      not r["allowed"] and env.signer.calls == 0 and journal_kept
      and len(tracker_rids) == 1 and rec_j is True
      and adopted.get("status") == "unresolved"
      and adopted.get("rid") in tracker_rids
      and claims_doc["consumed_triggers"] == [tid]
      and rec_c is True and entries_after == []
      and not r2["allowed"])

env = Env()
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "r-x1", "ts": int(time.time()), "asset": "XAH",
     "amount": "1", "status": "pending", "tx_hash": None,
     "last_ledger": None},
    {"rid": "r-x2", "ts": int(time.time()), "asset": "XAH",
     "amount": "1", "status": "pending", "tx_hash": None,
     "last_ledger": None}]}))
(env.cage.journal_path).write_text(json.dumps(
    {"status": "intent", "intent_id": "intent-ambig",
     "tx_sha256": "12" * 32, "claim_id": "c-ambig", "rid": None,
     "rule_slot": "R4", "trigger_id": None, "trigger_kind": None,
     "pre_existing_rids": [], "spends": {"XAH": "1"},
     "offer_reserve_increase": "0", "balance_ledger_index": 1000,
     "owner_count_at_decision": 10, "offer_objects": 0,
     "owner_token": "dead-instance", "owner_pid": 99999,
     "ts": time.time()}))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rrr two new reservations against one intent: recovery "
      "BLOCKS rather than guessing, journal retained",
      not r["allowed"] and env.signer.calls == 0
      and env.cage.journal_path.exists())

env = Env()
digest_m = "34" * 32
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "r-real", "ts": int(time.time()), "asset": "XAH",
     "amount": "5", "status": "pending", "tx_hash": digest_m,
     "last_ledger": 999999}]}))
(env.cage.claims_path).write_text(json.dumps(
    {"schema_version": 1, "consumed_triggers": [],
     "claims": {digest_m: {
         "status": "claimed", "claim_id": "c-real",
         "rid": "r-real", "ts": time.time(), "rule_slot": "R4",
         "spends": {"XAH": "5"}, "offer_reserve_increase": "0",
         "balance_ledger_index": 1000,
         "handoff_token": None, "signature": None}}}))
(env.cage.journal_path).write_text(json.dumps(
    {"status": "intent", "intent_id": "intent-mismatch",
     "tx_sha256": digest_m, "claim_id": "c-real",
     "rid": "r-OTHER", "rule_slot": "R4", "trigger_id": None,
     "trigger_kind": None, "spends": {"XAH": "5"},
     "offer_reserve_increase": "0", "balance_ledger_index": 1000,
     "owner_count_at_decision": 10, "offer_objects": 0,
     "owner_token": "dead-instance", "owner_pid": 99999,
     "ts": time.time()}))
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rrr claim-landed recovery refuses to clear when the "
      "journal's reservation id disagrees with the claim's "
      "(no digest-presence clearing)",
      not r["allowed"] and env.signer.calls == 0
      and env.cage.journal_path.exists())

# ---------- F3rrr: durable kill marker, single route ------------------
env = Env()
orig_awj = A.Cage._atomic_write_json

def _state_write_boom(path, obj):
    if Path(path) == env.cage.state_path:
        raise OSError("state write boom")
    return orig_awj(path, obj)

env.cage._atomic_write_json = _state_write_boom
ok = env.cage.engage_kill("marker-only drill")
del env.cage._atomic_write_json
marker = json.loads(env.cage.kill_path.read_text())
engaged, kerr = env.cage._kill_engaged()
check("F3rrr kill with the state route failing is engaged on "
      "the DURABLE marker route alone",
      ok is True and marker["reason"] == "marker-only drill"
      and engaged is True and kerr is None)

# ---------- F4rrr: per-claim reserve evidence -------------------------
env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
env.reg_outcome("outcome-fail-1", {
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": r1["tx_sha256"]})
env.cage.record_outcome("outcome-fail-1")
r3 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrr a terminal outcome bound to the claim releases "
      "THAT claim's reserve commitment",
      r1["allowed"] and not r2["allowed"] and r3["allowed"]
      and env.signer.calls == 2
      and any("pending offer reserves" in d for d in r2["denials"]))

env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
env.reg_outcome("outcome-wrong", {
    "result": "validated_failure", "claim_id": "not-the-claim",
    "tx_sha256": r1["tx_sha256"]})
raised = _raises_valueerror(
    lambda: env.cage.record_outcome("outcome-wrong"))
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrr an outcome bound to the WRONG claim is refused "
      "and releases nothing",
      r1["allowed"] and raised and not r2["allowed"]
      and env.signer.calls == 1)

env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
env.reg_outcome("outcome-success-1", {
    "result": "success", "claim_id": r1["claim_id"],
    "tx_sha256": r1["tx_sha256"]})
env.cage.record_outcome("outcome-success-1")
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrr a SUCCESS outcome does not release the reserve "
      "(the offer may exist — only offer evidence releases it)",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1)

env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
env.offer_ev(r1["claim_id"], r1["tx_sha256"], sequence=1,
             ledger_index=view["ledger_index"])
r3 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrr trusted offer evidence identifying the claimed "
      "offer releases that claim's commitment",
      r1["allowed"] and not r2["allowed"] and r3["allowed"]
      and env.signer.calls == 2)

env = Env()
view = bal_ev(balance_xah="30", reserve_xah="2")
prop1, path1 = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop1, path1,
                       offer_ctx(prop=prop1, balance_evidence=view))
prop2, path2 = env.propose(offer_tx(Sequence=2), action="buy")
r2 = env.cage.evaluate(prop2, path2,
                       offer_ctx(prop=prop2, balance_evidence=view))
view_b = bal_ev(balance_xah="28.1", reserve_xah="2")
prop3, path3 = env.propose(
    pay_tx(Sequence=3, Amount=C.xah_to_drops(Decimal("5"))))
r_none = env.cage.evaluate(prop3, path3,
                           pay_ctx(prop=prop3,
                                   balance_evidence=view_b))
env.offer_ev(r1["claim_id"], r1["tx_sha256"], sequence=1,
             ledger_index=view_b["ledger_index"])
r_one = env.cage.evaluate(prop3, path3,
                          pay_ctx(prop=prop3,
                                  balance_evidence=view_b))
env.offer_ev(r2["claim_id"], r2["tx_sha256"], sequence=2,
             ledger_index=view_b["ledger_index"])
r_both = env.cage.evaluate(prop3, path3,
                           pay_ctx(prop=prop3,
                                   balance_evidence=view_b))
check("F4rrr two pending offers: evidence for ONE releases "
      "only that one — the other's commitment still counts",
      r1["allowed"] and r2["allowed"]
      and not r_none["allowed"] and not r_one["allowed"]
      and r_both["allowed"] and env.signer.calls == 3)

# =====================================================================
# SOL fix round 5 (REVISE on 51ec768) — remainders F1, F2, F4
# (F3, F5, F6, F7 closed and untouched)
# =====================================================================

# ---------- F1rrrr: the claim uses the VALIDATED trigger + quote -----
env = Env()
prop, path = env.propose(pay_tx())
ctx = pay_ctx(prop=prop)
tid_validated = ctx["trigger_id"]
tid_swapped = trig("R4", prop=prop)
_orig_gb = env.reader.get_balance

def _swap_trigger(account, ledger_index):
    ctx["trigger_id"] = tid_swapped   # caller mutates AFTER resolution
    return _orig_gb(account, ledger_index)

env.reader.get_balance = _swap_trigger
r = env.cage.evaluate(prop, path, ctx)
claims_doc = json.loads(env.cage.claims_path.read_text())
check("F1rrrr context trigger_id swapped after resolution: the "
      "claim still consumes the VALIDATED trigger, not the "
      "swapped-in one",
      r["allowed"] and env.signer.calls == 1
      and claims_doc["consumed_triggers"] == [tid_validated]
      and claims_doc["claims"][prop["tx_sha256"]]["trigger_id"]
      == tid_validated)

env = Env(signer=FailOnceSigner())
prop, path = env.propose(pay_tx())
ctx = pay_ctx(prop=prop)
tid_validated = ctx["trigger_id"]
tid_swapped = trig("R4", prop=prop)
_orig_gb = env.reader.get_balance

def _swap_trigger2(account, ledger_index):
    ctx["trigger_id"] = tid_swapped
    return _orig_gb(account, ledger_index)

env.reader.get_balance = _swap_trigger2
r1 = env.cage.evaluate(prop, path, ctx)
claims_doc = json.loads(env.cage.claims_path.read_text())
r2 = env.cage.evaluate(prop, path,
                       pay_ctx(prop=prop, trigger_id=tid_swapped))
check("F1rrrr pre-result release after a context swap: the "
      "VALIDATED trigger is the consumed one; the swapped-in "
      "trigger was never consumed and authorizes its own later "
      "evaluation",
      not r1["allowed"] and r2["allowed"] and env.signer.calls == 2
      and claims_doc["consumed_triggers"] == [tid_validated])

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
ctx = offer_ctx(prop=prop)
bad_quote = quote_ev(price="1")
_orig_gb = env.reader.get_balance

def _swap_quote_bad(account, ledger_index):
    ctx["quote"] = {"observation_id": bad_quote["observation_id"]}
    return _orig_gb(account, ledger_index)

env.reader.get_balance = _swap_quote_bad
r = env.cage.evaluate(prop, path, ctx)
check("F1rrrr quote reference swapped to a WORSE observation "
      "after resolution: pricing still uses the validated quote "
      "record — the offer passes",
      r["allowed"] and env.signer.calls == 1)

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
ctx = offer_ctx(prop=prop, quote=quote_ev(price="1"))
good_quote = quote_ev(price="2")
_orig_gb = env.reader.get_balance

def _swap_quote_good(account, ledger_index):
    ctx["quote"] = {"observation_id": good_quote["observation_id"]}
    return _orig_gb(account, ledger_index)

env.reader.get_balance = _swap_quote_good
r = env.cage.evaluate(prop, path, ctx)
check("F1rrrr quote reference swapped to a BETTER observation "
      "after resolution: pricing still uses the validated (bad) "
      "quote record — the offer is denied, stub 0",
      not r["allowed"] and env.signer.calls == 0)

# ---------- F2rrrr: close() fences and drains -------------------------
env = Env()
env.cage.close()
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rrrr evaluate after close() denies as closed, stub 0, "
      "and the closed instance creates no claims",
      not r["allowed"] and env.signer.calls == 0
      and any("closed" in d for d in r["denials"])
      and json.loads(env.cage.claims_path.read_text())["claims"]
      == {})
check("F2rrrr record_outcome / reconcile_claim on a closed "
      "instance refuse",
      _raises_valueerror(lambda: env.cage.record_outcome("tx-x"))
      and env.cage.reconcile_claim(
          "ab" * 32, "release", proof=OP_TOKEN, rid="r",
          claim_id="c", expected_status="unresolved") is False)

env = Env(signer=BlockingSigner())
prop, path = env.propose(pay_tx())
holder = []
t = threading.Thread(target=lambda: holder.append(
    env.cage.evaluate(prop, path, pay_ctx(prop=prop))))
t.start()
started = env.signer.started.wait(2)
close_done = []
ct = threading.Thread(target=lambda: (
    env.cage.close(), close_done.append(True)))
ct.start()
time.sleep(0.3)
# During the drain the ownership flock must STILL be held: a
# fresh open cannot take it non-blocking.
flock_held = False
try:
    _fd = open(env.cage.owner_path, "a+")
    try:
        import fcntl as _fcntl
        _fcntl.flock(_fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        _fcntl.flock(_fd, _fcntl.LOCK_UN)
    except OSError:
        flock_held = True
    finally:
        _fd.close()
except OSError:
    flock_held = True
draining = started and ct.is_alive() and flock_held
env.signer.release.set()
t.join()
ct.join()
r_after = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rrrr close() DRAINS in-flight work before releasing "
      "the ownership fence: close blocks while the signer is "
      "mid-call, the flock stays held throughout the drain, the "
      "in-flight evaluation completes, and the closed instance "
      "then refuses new work",
      draining and holder[0]["allowed"] and env.signer.calls == 1
      and close_done == [True] and not r_after["allowed"]
      and any("closed" in d for d in r_after["denials"]))

# ---------- F2rrrr: reconcile requires the EXACT expected status -----
env = Env(signer=RaisingSigner())
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
claims = json.loads(env.cage.claims_path.read_text())["claims"]
claim = claims[prop["tx_sha256"]]
check("F2rrrr reconcile_claim: a missing or mismatched "
      "expected_status denies; the exact status reconciles",
      env.cage.reconcile_claim(
          prop["tx_sha256"], "release", proof=OP_TOKEN,
          rid=claim["rid"], claim_id=claim["claim_id"]) is False
      and env.cage.reconcile_claim(
          prop["tx_sha256"], "release", proof=OP_TOKEN,
          rid=claim["rid"], claim_id=claim["claim_id"],
          expected_status="active") is False
      and env.cage.reconcile_claim(
          prop["tx_sha256"], "release", proof=OP_TOKEN,
          rid=claim["rid"], claim_id=claim["claim_id"],
          expected_status="claimed") is False
      and env.cage.reconcile_claim(
          prop["tx_sha256"], "release", proof=OP_TOKEN,
          rid=claim["rid"], claim_id=claim["claim_id"],
          expected_status="unresolved") is True)

# ---------- F2rrrr: retry recovery keys on the intent's claim id -----
env = Env(signer=FailOnceSigner())
prop, path = env.propose(pay_tx())
r1 = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
first_claim_id = r1["claim_id"]
tid2 = trig("R4", prop=prop)

def _reserve_boom(spends, pol):
    raise RuntimeError("crash before the reservation write")

env.cage.tracker.try_reserve = _reserve_boom
r2 = env.cage.evaluate(prop, path,
                       pay_ctx(prop=prop, trigger_id=tid2))
del env.cage.tracker.try_reserve
journal_kept = env.cage.journal_path.exists()
rec_j = env.cage.reconcile_journal(proof=OP_TOKEN)
claims = json.loads(env.cage.claims_path.read_text())["claims"]
untouched = claims[prop["tx_sha256"]]
r3 = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
check("F2rrrr retry interrupted BEFORE the reservation write, "
      "with an earlier RELEASED claim for the same digest: "
      "recovery clears the intent on its own evidence, the "
      "released claim is untouched, evaluations unblock",
      not r2["allowed"] and journal_kept and rec_j is True
      and untouched["status"] == "released"
      and untouched["claim_id"] == first_claim_id
      and r3["allowed"] and env.signer.calls == 2)

env = Env(signer=FailOnceSigner())
prop, path = env.propose(pay_tx())
r1 = env.cage.evaluate(prop, path, pay_ctx(prop=prop))
first_claim_id = r1["claim_id"]
tid2 = trig("R4", prop=prop)
orig_jw = env.cage._journal_write

def _crash_after_reserve2(entry):
    if entry.get("rid"):
        raise OSError("crash after the reservation, before the "
                      "claim write")
    return orig_jw(entry)

env.cage._journal_write = _crash_after_reserve2
r2 = env.cage.evaluate(prop, path,
                       pay_ctx(prop=prop, trigger_id=tid2))
del env.cage._journal_write
intent_claim_id = json.loads(
    env.cage.journal_path.read_text())["claim_id"]
rec_j = env.cage.reconcile_journal(proof=OP_TOKEN)
claims = json.loads(env.cage.claims_path.read_text())["claims"]
adopted = claims[prop["tx_sha256"]]
rec_c = env.cage.reconcile_claim(
    prop["tx_sha256"], "release", proof=OP_TOKEN,
    rid=adopted["rid"], claim_id=adopted["claim_id"],
    expected_status="unresolved")
entries = json.loads(
    (env.cage.data_dir / "state.json").read_text())["entries"]
check("F2rrrr retry interrupted AFTER the reservation write: "
      "recovery adopts the reservation under the INTENT'S claim "
      "id (not the earlier released attempt's), which then "
      "reconciles exactly",
      not r2["allowed"] and intent_claim_id != first_claim_id
      and rec_j is True and adopted["status"] == "unresolved"
      and adopted["claim_id"] == intent_claim_id
      and rec_c is True and entries == [])

# ---------- F4rrrr: offer evidence must match the approved identity --
env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
env.offer_ev(r1["claim_id"], r1["tx_sha256"], sequence=99,
             ledger_index=view["ledger_index"])
r_wrong_seq = env.cage.evaluate(
    prop2, path2, pay_ctx(prop=prop2, balance_evidence=view))
env.offer_ev(r1["claim_id"], r1["tx_sha256"], sequence=1,
             ledger_index=0)
r_zero_idx = env.cage.evaluate(
    prop2, path2, pay_ctx(prop=prop2, balance_evidence=view))
env.offer_ev(r1["claim_id"], r1["tx_sha256"], sequence=1,
             ledger_index=-3)
r_neg_idx = env.cage.evaluate(
    prop2, path2, pay_ctx(prop=prop2, balance_evidence=view))
env.offer_ev(r1["claim_id"], r1["tx_sha256"], sequence=1,
             ledger_index=view["ledger_index"],
             network="xahau-mainnet")
r_wrong_net = env.cage.evaluate(
    prop2, path2, pay_ctx(prop=prop2, balance_evidence=view))
env.offer_ev(r1["claim_id"], r1["tx_sha256"], sequence=1,
             ledger_index=view["ledger_index"])
r_exact = env.cage.evaluate(
    prop2, path2, pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrrr offer evidence releases ONLY on the exact "
      "approved identity: wrong sequence, zero index, negative "
      "index, and wrong network each release nothing; the exact "
      "match releases",
      r1["allowed"] and not r_wrong_seq["allowed"]
      and not r_zero_idx["allowed"] and not r_neg_idx["allowed"]
      and not r_wrong_net["allowed"] and r_exact["allowed"]
      and env.signer.calls == 2)

# ---------- F4rrrr: outcome atomicity ---------------------------------
env = Env()
reads = {"n": 0}
_orig_verifier = env.cage.outcome_verifier

def _counting_verifier(oid):
    reads["n"] += 1
    return _orig_verifier(oid)

env.cage.outcome_verifier = _counting_verifier
env.reg_outcome("counted-tx", "failure")
env.cage.record_outcome("counted-tx")
check("F4rrrr record_outcome reads the outcome verifier "
      "EXACTLY ONCE", reads["n"] == 1)

env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
env.reg_outcome("outcome-atomic", {
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": r1["tx_sha256"]})
orig_awj = A.Cage._atomic_write_json

def _claims_write_boom(path_, obj):
    if Path(path_) == env.cage.claims_path:
        raise OSError("claims write boom")
    return orig_awj(path_, obj)

env.cage._atomic_write_json = _claims_write_boom
raised = False
try:
    env.cage.record_outcome("outcome-atomic")
except OSError:
    raised = True
del env.cage._atomic_write_json
state_mid = json.loads(env.cage.state_path.read_text())
claims_mid = json.loads(env.cage.claims_path.read_text())
mid_claim = claims_mid["claims"][r1["tx_sha256"]]
nothing_persisted = (
    "outcome-atomic" not in state_mid["outcomes"]
    and A._find_receipt(
        claims_mid.get("processed_outcomes", []),
        "outcome-atomic") is None
    and "reserve_released_by" not in mid_claim)
st = env.cage.record_outcome("outcome-atomic")
claims_done = json.loads(env.cage.claims_path.read_text())
done_claim = claims_done["claims"][r1["tx_sha256"]]
done_receipt = A._find_receipt(
    claims_done.get("processed_outcomes", []), "outcome-atomic")
st2 = env.cage.record_outcome("outcome-atomic")
check("F4rrrr claims-write failure during record_outcome "
      "persists NOTHING (no processed receipt, no release, no "
      "streak); a retry applies the release exactly once and a "
      "repeat call is an idempotent no-op",
      r1["allowed"] and raised and nothing_persisted
      and st["failure_streak"] == 1
      and A._valid_release_record(done_claim["reserve_released_by"])
      and done_claim["reserve_released_by"]["claim_id"]
      == r1["claim_id"]
      and done_claim["reserve_released_by"]["tx_sha256"]
      == r1["tx_sha256"]
      and done_receipt is not None
      and done_receipt["claim_id"] == r1["claim_id"]
      and done_receipt["tx_sha256"] == r1["tx_sha256"]
      and done_receipt["result"] == "validated_failure"
      and st2["failure_streak"] == 1)

env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
claims_doc = json.loads(env.cage.claims_path.read_text())
claims_doc["claims"][r1["tx_sha256"]]["reserve_released_by"] = \
    {"bogus": True}
env.cage.claims_path.write_text(json.dumps(claims_doc))
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrrr a malformed persisted release record is a state "
      "problem (load refuses), never release evidence",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1
      and any("malformed reserve release" in d
              for d in r2["denials"]))

# ---------- F4rrrrr: outcome ordering — SOL's exact regression --------
# Two recorded failures; the THIRD outcome is interrupted AFTER
# the claims commit and BEFORE the state commit. On the old code
# the next evaluation saw two failures with released headroom and
# could reach the stub. Now the pending intent is recovered
# before authorization: the new cage blocks the stub call, the
# outcome is applied exactly once, and the kill is engaged.
env = Env()
env.reg_outcome("fail-one", "failure")
env.cage.record_outcome("fail-one")
env.reg_outcome("fail-two", "failure")
st_two = env.cage.record_outcome("fail-two")
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
env.reg_outcome("fail-three", {
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": r1["tx_sha256"]})
orig_awj = A.Cage._atomic_write_json

def _state_write_boom2(path_, obj):
    if Path(path_) == env.cage.state_path:
        raise OSError("state write boom")
    return orig_awj(path_, obj)

env.cage._atomic_write_json = _state_write_boom2
raised = False
try:
    env.cage.record_outcome("fail-three")
except OSError:
    raised = True
del env.cage._atomic_write_json
claims_mid = json.loads(env.cage.claims_path.read_text())
mid_claim = claims_mid["claims"][r1["tx_sha256"]]
state_mid = json.loads(env.cage.state_path.read_text())
mid_split = (
    A._valid_release_record(mid_claim.get("reserve_released_by"))
    and A._find_receipt(claims_mid.get("processed_outcomes", []),
                        "fail-three") is not None
    and state_mid["failure_streak"] == 2
    and state_mid["killed"] is False
    and env.cage.outcome_journal_path.exists())
cage2 = A.Cage(
    env.cage.data_dir, policy(), cage_config(), signer=env.signer,
    evidence_reader=env.reader, clock=env.clock,
    operator_verifier=lambda proof: proof == OP_TOKEN,
    outcome_verifier=lambda oid: env.outcomes.get(oid))
state_after = json.loads(cage2.state_path.read_text())
engaged_after, kerr_after = cage2._kill_engaged()
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r_next = cage2.evaluate(prop2, path2,
                        pay_ctx(prop=prop2, balance_evidence=view))
st_again = cage2.record_outcome("fail-three")
check("F4rrrrr third outcome interrupted between the claims and "
      "state commits: a NEW cage recovers the intent before "
      "authorizing — the next stub call is blocked, the kill is "
      "engaged after recovery, and the outcome applies exactly "
      "once",
      st_two["failure_streak"] == 2 and r1["allowed"] and raised
      and mid_split
      and not env.cage.outcome_journal_path.exists()
      and state_after["failure_streak"] == 3
      and state_after["killed"] is True
      and engaged_after is True and kerr_after is None
      and not r_next["allowed"] and env.signer.calls == 1
      and any("kill switch" in d for d in r_next["denials"])
      and st_again["failure_streak"] == 3)

# ---------- F4rrrrr: interruption between intent and claims commit ----
env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
env.reg_outcome("outcome-early-crash", {
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": r1["tx_sha256"]})
orig_awj = A.Cage._atomic_write_json

def _claims_write_boom2(path_, obj):
    if Path(path_) == env.cage.claims_path:
        raise OSError("claims write boom")
    return orig_awj(path_, obj)

env.cage._atomic_write_json = _claims_write_boom2
raised = False
try:
    env.cage.record_outcome("outcome-early-crash")
except OSError:
    raised = True
del env.cage._atomic_write_json
claims_mid = json.loads(env.cage.claims_path.read_text())
state_mid = json.loads(env.cage.state_path.read_text())
nothing_applied = (
    "reserve_released_by" not in
    claims_mid["claims"][r1["tx_sha256"]]
    and A._find_receipt(claims_mid.get("processed_outcomes", []),
                        "outcome-early-crash") is None
    and state_mid["failure_streak"] == 0
    and env.cage.outcome_journal_path.exists())
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
state_done = json.loads(env.cage.state_path.read_text())
claims_done = json.loads(env.cage.claims_path.read_text())
done_claim = claims_done["claims"][r1["tx_sha256"]]
done_receipt = A._find_receipt(
    claims_done.get("processed_outcomes", []),
    "outcome-early-crash")
st_retry = env.cage.record_outcome("outcome-early-crash")
check("F4rrrrr outcome interrupted between the intent write and "
      "the claims commit: nothing is applied, the intent stays "
      "pending, and the next evaluation recovers it FIRST — the "
      "release lands exactly once and the follow-up evaluation "
      "then proceeds on its merits",
      r1["allowed"] and raised and nothing_applied
      and r2["allowed"] and env.signer.calls == 2
      and not env.cage.outcome_journal_path.exists()
      and state_done["failure_streak"] == 1
      and A._valid_release_record(done_claim["reserve_released_by"])
      and set(done_claim["reserve_released_by"]) == {
          "kind", "outcome_id", "result", "claim_id", "tx_sha256"}
      and done_receipt is not None
      and set(done_receipt) == {
          "outcome_id", "claim_id", "tx_sha256", "result"}
      and st_retry["failure_streak"] == 1)

# ---------- F4rrrrr: an unreceipted release releases nothing ----------
env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
digest1 = r1["tx_sha256"]
doc = json.loads(env.cage.claims_path.read_text())
doc["claims"][digest1]["reserve_released_by"] = {
    "kind": "outcome", "outcome_id": "ghost-outcome",
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": digest1}
env.cage.claims_path.write_text(json.dumps(doc))
claim1 = doc["claims"][digest1]
balance_rec = env.reader.balances[(ACCT, view["ledger_index"])]
floor_view = {"balance": Decimal(balance_rec["balance_xah"]),
              "reserve": Decimal(balance_rec["reserve_xah"]),
              "ledger_index": balance_rec["ledger_index"]}
direct_unreceipted = env.cage._reserve_released(
    claim1, digest1, floor_view, doc.get("processed_outcomes"))
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
doc = json.loads(env.cage.claims_path.read_text())
doc.setdefault("processed_outcomes", []).append({
    "outcome_id": "ghost-outcome", "claim_id": r1["claim_id"],
    "tx_sha256": digest1, "result": "validated_failure"})
env.cage.claims_path.write_text(json.dumps(doc))
direct_receipted = env.cage._reserve_released(
    doc["claims"][digest1], digest1, floor_view,
    doc.get("processed_outcomes"))
r3 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrrrr a well-formed release record with NO matching "
      "processed-outcome receipt releases nothing (floor check "
      "and evaluation both hold the commitment); adding the "
      "matching receipt makes the same record release",
      r1["allowed"] and direct_unreceipted is False
      and not r2["allowed"] and direct_receipted is True
      and r3["allowed"] and env.signer.calls == 2)

# ---------- F4rrrrr: a release carried onto another claim -------------
env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
digest1 = r1["tx_sha256"]
doc = json.loads(env.cage.claims_path.read_text())
doc["claims"][digest1]["reserve_released_by"] = {
    "kind": "outcome", "outcome_id": "outcome-x",
    "result": "validated_failure", "claim_id": "claim-OTHER",
    "tx_sha256": digest1}
env.cage.claims_path.write_text(json.dumps(doc))
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r_wrong_claim = env.cage.evaluate(
    prop2, path2, pay_ctx(prop=prop2, balance_evidence=view))
doc = json.loads(env.cage.claims_path.read_text())
doc["claims"][digest1]["reserve_released_by"] = {
    "kind": "outcome", "outcome_id": "outcome-x",
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": "0" * 64}
env.cage.claims_path.write_text(json.dumps(doc))
r_wrong_digest = env.cage.evaluate(
    prop2, path2, pay_ctx(prop=prop2, balance_evidence=view))
check("F4rrrrr a release record bound to ANOTHER claim (wrong "
      "claim_id, then wrong digest) is a state problem — the "
      "load refuses and nothing is released",
      r1["allowed"] and not r_wrong_claim["allowed"]
      and not r_wrong_digest["allowed"]
      and env.signer.calls == 1
      and any("bound to a different claim" in d
              for d in r_wrong_claim["denials"])
      and any("bound to a different claim" in d
              for d in r_wrong_digest["denials"]))

# ---------- F4rrrrrr: pending outcome gates the signer handoff -------
# SOL fix round 7, gap 1: an evaluation that has ALREADY passed its
# claim step sits in the unlocked interval before handoff. In that
# interval the outcome recorder journals the third failure and lands
# its claims receipt, then its kill-state write fails. Round 6
# recovered only at load / evaluation start / claim section, so the
# handoff checked the stale (un-killed) flag and reached the stub.
# Now the handoff itself recovers the pending outcome inside the
# final signer lock and re-reads the kill state before invoking.
env = Env()
env.reg_outcome("hf-fail-one", "failure")
env.cage.record_outcome("hf-fail-one")
env.reg_outcome("hf-fail-two", "failure")
st_two = env.cage.record_outcome("hf-fail-two")
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
env.reg_outcome("hf-fail-three", {
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": r1["tx_sha256"]})
orig_awj = A.Cage._atomic_write_json
hook_state = {}

def _handoff_pause_hook():
    def _state_write_boom(path_, obj):
        if Path(path_) == env.cage.state_path:
            raise OSError("state write boom")
        return orig_awj(path_, obj)
    env.cage._atomic_write_json = _state_write_boom
    try:
        env.cage.record_outcome("hf-fail-three")
        hook_state["raised"] = False
    except OSError:
        hook_state["raised"] = True
    finally:
        del env.cage._atomic_write_json
    hook_state["intent_pending"] = \
        env.cage.outcome_journal_path.exists()
    hook_state["streak_mid"] = json.loads(
        env.cage.state_path.read_text())["failure_streak"]

env.cage.pre_handoff_hook = _handoff_pause_hook
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
view2 = bal_ev(balance_xah="50", reserve_xah="2")
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view2))
state_done = json.loads(env.cage.state_path.read_text())
st_again = env.cage.record_outcome("hf-fail-three")
check("F4rrrrrr an evaluation paused after its claim step while "
      "the third outcome is interrupted before the kill-state "
      "write: the handoff recovers the pending outcome and the "
      "recovered kill blocks the stub — zero additional signer "
      "calls, outcome applied exactly once",
      st_two["failure_streak"] == 2 and r1["allowed"]
      and hook_state.get("raised") is True
      and hook_state.get("intent_pending") is True
      and hook_state.get("streak_mid") == 2
      and not r2["allowed"] and r2["usable"] is False
      and env.signer.calls == 1
      and any("kill switch" in d for d in r2["denials"])
      and not env.cage.outcome_journal_path.exists()
      and state_done["failure_streak"] == 3
      and state_done["killed"] is True
      and st_again["failure_streak"] == 3)

# ---------- F4rrrrrr: unrecoverable outcome denies the handoff -------
# Same pause, but recovery itself still fails at handoff (claims
# AND state writes faulted): the handoff must DENY, make zero
# signer calls, RETAIN the claim (never release it), and leave the
# intent pending so a later recovery applies it exactly once.
env = Env()
env.reg_outcome("hb-fail-one", "failure")
env.cage.record_outcome("hb-fail-one")
env.reg_outcome("hb-fail-two", "failure")
env.cage.record_outcome("hb-fail-two")
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path,
                       offer_ctx(prop=prop, balance_evidence=view))
env.reg_outcome("hb-fail-three", {
    "result": "validated_failure", "claim_id": r1["claim_id"],
    "tx_sha256": r1["tx_sha256"]})
orig_awj = A.Cage._atomic_write_json
hook_state2 = {}

def _both_writes_boom(path_, obj):
    if Path(path_) in (env.cage.claims_path, env.cage.state_path):
        raise OSError("write boom")
    return orig_awj(path_, obj)

def _handoff_block_hook():
    env.cage._atomic_write_json = _both_writes_boom
    try:
        env.cage.record_outcome("hb-fail-three")
        hook_state2["raised"] = False
    except OSError:
        hook_state2["raised"] = True
    # the faults stay in place: the handoff's recovery attempt
    # must fail too
    hook_state2["intent_pending"] = \
        env.cage.outcome_journal_path.exists()

env.cage.pre_handoff_hook = _handoff_block_hook
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
view2 = bal_ev(balance_xah="50", reserve_xah="2")
r2 = env.cage.evaluate(prop2, path2,
                       pay_ctx(prop=prop2, balance_evidence=view2))
del env.cage._atomic_write_json
claims_blocked = json.loads(env.cage.claims_path.read_text())
blocked_claim = claims_blocked["claims"][r2["tx_sha256"]]
intent_still = env.cage.outcome_journal_path.exists()
st_late = env.cage.record_outcome("hb-fail-three")
state_late = json.loads(env.cage.state_path.read_text())
check("F4rrrrrr recovery itself still failing at the handoff: "
      "the handoff denies with zero signer calls, the claim is "
      "RETAINED (not released), the intent stays pending, and a "
      "later successful recovery applies the outcome exactly once",
      r1["allowed"] and hook_state2.get("raised") is True
      and hook_state2.get("intent_pending") is True
      and not r2["allowed"] and r2["usable"] is False
      and r2["retained_for_reconciliation"] is True
      and any("pending outcome" in d for d in r2["denials"])
      and env.signer.calls == 1
      and blocked_claim["status"] == "claimed"
      and intent_still
      and not env.cage.outcome_journal_path.exists()
      and st_late["failure_streak"] == 3
      and state_late["killed"] is True)

# ---------- F4rrrrrr: replay never undoes a newer kill ---------------
# SOL fix round 7, gap 2: an older outcome intent (kill_after
# False) sits pending while a NEWER manual kill lands through the
# STATE-ONLY route (marker write fails, state fallback succeeds).
# Round-6 replay wrote the intent's absolute kill_after/reason
# over the state, clearing the manual kill. Replay is now
# monotonic: an engaged kill and its reason survive verbatim.
env = Env()
env.reg_outcome("old-fail", "failure")
orig_awj = A.Cage._atomic_write_json

def _state_write_boom3(path_, obj):
    if Path(path_) == env.cage.state_path:
        raise OSError("state write boom")
    return orig_awj(path_, obj)

env.cage._atomic_write_json = _state_write_boom3
raised = False
try:
    env.cage.record_outcome("old-fail")
except OSError:
    raised = True
del env.cage._atomic_write_json
intent_doc = json.loads(env.cage.outcome_journal_path.read_text())

def _marker_boom(path_, obj):
    raise OSError("marker write boom")

env.cage._durable_marker_write = _marker_boom
engaged = env.cage.engage_kill("manual drill (operator stop)")
del env.cage._durable_marker_write
marker_absent_mid = not env.cage.kill_path.exists()
state_mid = json.loads(env.cage.state_path.read_text())
cage2 = A.Cage(
    env.cage.data_dir, policy(), cage_config(), signer=env.signer,
    evidence_reader=env.reader, clock=env.clock,
    operator_verifier=lambda proof: proof == OP_TOKEN,
    outcome_verifier=lambda oid: env.outcomes.get(oid))
state_done = json.loads(cage2.state_path.read_text())
check("F4rrrrrr replay of an older outcome intent (kill_after "
      "false) preserves a NEWER kill engaged through the "
      "state-only route — flag and reason survive verbatim, and "
      "the outcome still applies exactly once",
      raised and intent_doc["kill_after"] is False
      and engaged is True
      and marker_absent_mid
      and state_mid["killed"] is True
      and state_mid["kill_reason"] == "manual drill (operator stop)"
      and not env.cage.outcome_journal_path.exists()
      and state_done["killed"] is True
      and state_done["kill_reason"] == "manual drill (operator stop)"
      and state_done["failure_streak"] == 1
      and "old-fail" in state_done["applied_outcomes"])

# ---------- F4rrrrrr: replay engages the intent's own kill -----------
# The other direction: no newer kill exists, and the pending
# intent's kill_after is true — replay must still engage it.
env = Env()
env.reg_outcome("rk-fail-one", "failure")
env.cage.record_outcome("rk-fail-one")
env.reg_outcome("rk-fail-two", "failure")
env.cage.record_outcome("rk-fail-two")
env.reg_outcome("rk-fail-three", "failure")
orig_awj = A.Cage._atomic_write_json

def _state_write_boom4(path_, obj):
    if Path(path_) == env.cage.state_path:
        raise OSError("state write boom")
    return orig_awj(path_, obj)

env.cage._atomic_write_json = _state_write_boom4
raised = False
try:
    env.cage.record_outcome("rk-fail-three")
except OSError:
    raised = True
del env.cage._atomic_write_json
cage2 = A.Cage(
    env.cage.data_dir, policy(), cage_config(), signer=env.signer,
    evidence_reader=env.reader, clock=env.clock,
    operator_verifier=lambda proof: proof == OP_TOKEN,
    outcome_verifier=lambda oid: env.outcomes.get(oid))
state_done = json.loads(cage2.state_path.read_text())
check("F4rrrrrr with no newer kill in place, replay of a pending "
      "intent whose kill_after is true engages the kill with the "
      "intent's reason and the full streak",
      raised and env.cage.outcome_journal_path.exists() is False
      and state_done["failure_streak"] == 3
      and state_done["killed"] is True
      and isinstance(state_done["kill_reason"], str)
      and state_done["kill_reason"].startswith(
          "validated-failure streak"))

# ---------- F4rrrrrr: replay never regresses the streak --------------
# A state whose streak has advanced past the intent's
# streak_after keeps the higher streak when the older intent
# replays; the outcome id is still applied exactly once. Fix
# round 8 makes the ordering explicit: the state below carries
# outcome_seq 5 (five newer outcomes applied — the durable
# source of the streak of 5) against the intent's base_seq 0,
# so replay takes the anomaly branch and the failure max rule.
env = Env()
intent = {"status": "intent", "kind": "outcome",
          "outcome_id": "hand-intent", "claim_id": None,
          "tx_sha256": None, "result": "failure", "success": False,
          "release": False, "base_seq": 0, "streak_after": 1,
          "kill_after": False, "kill_reason_after": None}
env.cage.outcome_journal_path.write_text(json.dumps(intent))
state_doc = json.loads(env.cage.state_path.read_text())
state_doc["failure_streak"] = 5
state_doc["outcome_seq"] = 5
env.cage.state_path.write_text(json.dumps(state_doc))
cage2 = A.Cage(
    env.cage.data_dir, policy(), cage_config(), signer=env.signer,
    evidence_reader=env.reader, clock=env.clock,
    operator_verifier=lambda proof: proof == OP_TOKEN,
    outcome_verifier=lambda oid: env.outcomes.get(oid))
state_done = json.loads(cage2.state_path.read_text())
check("F4rrrrrr replay never regresses the failure streak: an "
      "intent with streak_after 1 replayed over a state already "
      "at 5 (outcome_seq 5 > base_seq 0) leaves the streak at 5 "
      "and applies the outcome once",
      state_done["failure_streak"] == 5
      and state_done["outcome_seq"] == 6
      and "hand-intent" in state_done["applied_outcomes"]
      and not env.cage.outcome_journal_path.exists())

# ---------- F4rrrrrrr: a replayed success applies its reset ---------
# SOL fix round 8 (the ONLY open item, a P2): round 7's replay
# took max(current, streak_after) — right for a failure, wrong
# for a SUCCESS (streak_after 0): the old streak survived, the
# success was marked applied, the journal cleared, and the
# reset was lost permanently. Outcomes are now ordered by
# outcome_seq / base_seq: with no newer outcome applied since
# journaling, replay applies streak_after ABSOLUTELY, so a
# recovered success resets the counter exactly once — the T1
# rule counts CONSECUTIVE validated failures.
env = Env()
env.reg_outcome("sr-fail-one", "failure")
st1 = env.cage.record_outcome("sr-fail-one")
env.reg_outcome("sr-fail-two", "failure")
st2 = env.cage.record_outcome("sr-fail-two")
env.reg_outcome("sr-success", "success")
orig_awj = A.Cage._atomic_write_json

def _state_write_boom5(path_, obj):
    if Path(path_) == env.cage.state_path:
        raise OSError("state write boom")
    return orig_awj(path_, obj)

env.cage._atomic_write_json = _state_write_boom5
raised = False
try:
    env.cage.record_outcome("sr-success")
except OSError:
    raised = True
del env.cage._atomic_write_json
intent_mid = json.loads(env.cage.outcome_journal_path.read_text())
state_mid = json.loads(env.cage.state_path.read_text())
mid_split = (
    intent_mid["base_seq"] == 2
    and intent_mid["streak_after"] == 0
    and state_mid["failure_streak"] == 2
    and state_mid["outcome_seq"] == 2
    and "sr-success" not in state_mid["applied_outcomes"])
cage2 = A.Cage(
    env.cage.data_dir, policy(), cage_config(), signer=env.signer,
    evidence_reader=env.reader, clock=env.clock,
    operator_verifier=lambda proof: proof == OP_TOKEN,
    outcome_verifier=lambda oid: env.outcomes.get(oid))
state_after = json.loads(cage2.state_path.read_text())
view2 = bal_ev(balance_xah="50", reserve_xah="2")
prop2, path2 = env.propose(
    pay_tx(Sequence=2, Amount=C.xah_to_drops(Decimal("0.1"))))
r_next = cage2.evaluate(prop2, path2,
                        pay_ctx(prop=prop2, balance_evidence=view2))
st_retry = cage2.record_outcome("sr-success")
env.reg_outcome("sr-fail-three", "failure")
st_next = cage2.record_outcome("sr-fail-three")
state_final = json.loads(cage2.state_path.read_text())
check("F4rrrrrrr two failures, then a validated success "
      "interrupted after the journal write: recovery applies "
      "the success reset exactly once (streak 0, outcome_seq 3), "
      "evaluation proceeds on its merits, a retry is a no-op, "
      "and the next single failure leaves the streak at 1 "
      "with NO kill",
      st1["failure_streak"] == 1 and st1["outcome_seq"] == 1
      and st2["failure_streak"] == 2 and st2["outcome_seq"] == 2
      and raised and mid_split
      and not env.cage.outcome_journal_path.exists()
      and state_after["failure_streak"] == 0
      and state_after["killed"] is False
      and state_after["outcome_seq"] == 3
      and state_after["applied_outcomes"].count("sr-success") == 1
      and r_next["allowed"] and env.signer.calls == 1
      and st_retry["failure_streak"] == 0
      and st_retry["outcome_seq"] == 3
      and st_next["failure_streak"] == 1
      and st_next["killed"] is False
      and state_final["outcome_seq"] == 4)

# ---------- F4rrrrrrr: reset applies, a meanwhile kill survives ------
# The kill merge stays round 7's monotonic rule, INDEPENDENT of
# the counter: a manual kill engaged while the success intent
# sat pending survives the replay verbatim — and the success
# reset still applies underneath it.
env = Env()
env.reg_outcome("kr-fail-one", "failure")
env.cage.record_outcome("kr-fail-one")
env.reg_outcome("kr-fail-two", "failure")
env.cage.record_outcome("kr-fail-two")
env.reg_outcome("kr-success", "success")
orig_awj = A.Cage._atomic_write_json

def _state_write_boom6(path_, obj):
    if Path(path_) == env.cage.state_path:
        raise OSError("state write boom")
    return orig_awj(path_, obj)

env.cage._atomic_write_json = _state_write_boom6
raised = False
try:
    env.cage.record_outcome("kr-success")
except OSError:
    raised = True
del env.cage._atomic_write_json
engaged = env.cage.engage_kill("manual drill (operator stop)")
state_mid = json.loads(env.cage.state_path.read_text())
cage2 = A.Cage(
    env.cage.data_dir, policy(), cage_config(), signer=env.signer,
    evidence_reader=env.reader, clock=env.clock,
    operator_verifier=lambda proof: proof == OP_TOKEN,
    outcome_verifier=lambda oid: env.outcomes.get(oid))
state_done = json.loads(cage2.state_path.read_text())
check("F4rrrrrrr a success replayed over a meanwhile manual "
      "kill: the reset applies (streak 0) AND the engaged kill "
      "and its reason survive verbatim",
      raised and engaged is True
      and state_mid["killed"] is True
      and state_mid["failure_streak"] == 2
      and state_mid["outcome_seq"] == 2
      and env.cage.outcome_journal_path.exists() is False
      and state_done["failure_streak"] == 0
      and state_done["killed"] is True
      and state_done["kill_reason"] == "manual drill (operator stop)"
      and state_done["outcome_seq"] == 3
      and state_done["applied_outcomes"].count("kr-success") == 1)

# ---------- F4rrrrrrr: a stale success reset is not applied ----------
# The other ordering branch: the intent's base_seq (1) is BEHIND
# the state's outcome_seq (2) — a genuinely newer outcome was
# applied after this success was journaled, so the success is
# no longer the latest word on the streak. Replay still marks
# it applied and clears the journal, but does NOT apply the
# reset, and the anomaly lands in the audit log. The next
# failure then counts from the un-reset streak and trips.
env = Env()
env.reg_outcome("an-fail-one", "failure")
env.cage.record_outcome("an-fail-one")
env.reg_outcome("an-fail-two", "failure")
env.cage.record_outcome("an-fail-two")
intent = {"status": "intent", "kind": "outcome",
          "outcome_id": "an-stale-success", "claim_id": None,
          "tx_sha256": None, "result": "success", "success": True,
          "release": False, "base_seq": 1, "streak_after": 0,
          "kill_after": False, "kill_reason_after": None}
env.cage.outcome_journal_path.write_text(json.dumps(intent))
cage2 = A.Cage(
    env.cage.data_dir, policy(), cage_config(), signer=env.signer,
    evidence_reader=env.reader, clock=env.clock,
    operator_verifier=lambda proof: proof == OP_TOKEN,
    outcome_verifier=lambda oid: env.outcomes.get(oid))
state_done = json.loads(cage2.state_path.read_text())
audit_text = env.cage.audit_path.read_text()
env.reg_outcome("an-fail-three", "failure")
st_next = cage2.record_outcome("an-fail-three")
check("F4rrrrrrr an intent whose base_seq is behind the "
      "state's outcome_seq: replay marks the stale success "
      "applied but does NOT apply its reset (streak stays 2), "
      "the ordering anomaly is audited, and the next failure "
      "trips the kill from the un-reset streak",
      state_done["failure_streak"] == 2
      and state_done["outcome_seq"] == 3
      and "an-stale-success" in state_done["applied_outcomes"]
      and not env.cage.outcome_journal_path.exists()
      and "outcome_replay_ordering_anomaly" in audit_text
      and st_next["failure_streak"] == 3
      and st_next["killed"] is True)

failed = [n for n, ok in PASS if not ok]
print(f"\n{len(PASS) - len(failed)}/{len(PASS)} cage tests passed")
if failed:
    print("FAILED:", *failed, sep="\n  ")
    sys.exit(1)
