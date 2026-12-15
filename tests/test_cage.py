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
sys.path.insert(0, "/home/hatch/workspace/tools/xrpl-pkgs")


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

    def get_quote(self, observation_id):
        return self.quotes.get(observation_id)

    def get_balance(self, account, ledger_index):
        return self.balances.get((account, ledger_index))

    def get_trigger(self, trigger_id):
        return self.triggers.get(trigger_id)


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
          "balance_xah": "50", "reserve_xah": "2",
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


def trig(slot):
    """Register a trusted rule-trigger record and return its id."""
    _COUNTER["trig"] += 1
    tid = f"trig-{_COUNTER['trig']}"
    _CUR["reader"].triggers[tid] = {
        "trigger_id": tid, "rule_slot": slot, "account": ACCT,
        "network": "xahau-testnet"}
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


def pay_ctx(**kw):
    slot = kw.get("rule_slot", "R4")
    ctx = {"rule_slot": slot, "balance_evidence": bal_ev(),
           "trigger_id": trig(slot)}
    ctx.update(kw)
    return ctx


def offer_ctx(**kw):
    slot = kw.get("rule_slot", "R1")
    ctx = {"rule_slot": slot, "balance_evidence": bal_ev(),
           "quote": quote_ev(), "trigger_id": trig(slot)}
    ctx.update(kw)
    return ctx


# ---------- positive cases ----------
env = Env()
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, offer_ctx())
check("good R1 OfferCreate at limit price passes, stub called once",
      r["allowed"] and env.signer.calls == 1)

env = Env()
prop, path = env.propose(claim_tx(), action="claim")
r = env.cage.evaluate(prop, path,
                      {"rule_slot": "R3", "balance_evidence": bal_ev(),
                       "trigger_id": trig("R3")})
check("good R3 ClaimReward passes, stub called once",
      r["allowed"] and env.signer.calls == 1)

env = Env()
cancel = {"Account": ACCT, "TransactionType": "OfferCancel",
          "OfferSequence": 7, "Fee": "15", "Sequence": 1,
          "LastLedgerSequence": 999999, "NetworkID": 21338}
prop, path = env.propose(cancel, action="cancel")
r = env.cage.evaluate(prop, path,
                      {"rule_slot": "R1", "balance_evidence": bal_ev(),
                       "trigger_id": trig("R1")})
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
r1 = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, pay_ctx())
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
    results.append(env.cage.evaluate(prop, path, pay_ctx()))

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
r1 = env.cage.evaluate(prop, path, pay_ctx())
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
      and env.cage.reconcile_claim(r1["tx_sha256"], "complete",
                                   proof=True, rid=claim["rid"],
                                   claim_id=claim["claim_id"]) is False)
check("F2 reconcile binds claim id + reservation id, then completes",
      env.cage.reconcile_claim(r1["tx_sha256"], "complete",
                                proof=OP_TOKEN, rid="wrong-rid",
                                claim_id=claim["claim_id"]) is False
      and env.cage.reconcile_claim(r1["tx_sha256"], "complete",
                                   proof=OP_TOKEN, rid=claim["rid"],
                                   claim_id=claim["claim_id"]) is True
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
r1 = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, pay_ctx())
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
    target=lambda: holder.append(env.cage.evaluate(prop, path, pay_ctx())))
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
    claim_id=active_claim[1]["claim_id"]) is False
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
r = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, pay_ctx())
claims = json.loads(env.cage.claims_path.read_text())["claims"]
check("F3r kill before signer handoff prevents the signer call",
      not r["allowed"] and env.signer.calls == 0
      and claims[r["tx_sha256"]]["status"] == "released")

env = Env()
check("F3r unverifiable outcome is refused (no caller verdicts)",
      _raises_valueerror(lambda: env.cage.record_outcome("no-such-id")))

# ---------- F4: cumulative pending offer reserves -------------------
env = Env()
view = bal_ev(balance_xah="16", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path, offer_ctx(balance_evidence=view))
prop2, path2 = env.propose(offer_tx(Sequence=2), action="buy")
r2 = env.cage.evaluate(prop2, path2, offer_ctx(balance_evidence=view))
check("F4r second offer counts the first offer's pending reserve",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1
      and any("pending offer reserves" in d for d in r2["denials"]))

env = Env()
view = bal_ev(balance_xah="30", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path, offer_ctx(balance_evidence=view))
prop2, path2 = env.propose(offer_tx(Sequence=2), action="buy")
r2 = env.cage.evaluate(prop2, path2, offer_ctx(balance_evidence=view))
check("F4r two offers pass when headroom covers cumulative reserves",
      r1["allowed"] and r2["allowed"] and env.signer.calls == 2)

env = Env()
view = bal_ev(balance_xah="13.25", reserve_xah="2")
prop, path = env.propose(offer_tx(), action="buy")
r1 = env.cage.evaluate(prop, path, offer_ctx(balance_evidence=view))
prop2, path2 = env.propose(claim_tx(Fee="100000"), action="claim")
r2 = env.cage.evaluate(prop2, path2,
                       {"rule_slot": "R3", "trigger_id": trig("R3"),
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
r = env.cage.evaluate(prop, path, pay_ctx())
check("F6r post-construction mutation of inputs has no effect",
      r["allowed"] and env.signer.calls == 1)

# ---------- F7: the three completion failures, separately -----------
env = Env()
prop, path = env.propose(pay_tx())
env.cage._complete_claim = _boom
r = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, pay_ctx())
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
r = env.cage.evaluate(prop, path, pay_ctx())
check("F7r final-audit failure: usable result, flag reports it",
      r["allowed"] and r["usable"]
      and r["audit_final_recorded"] is False
      and r["completion_recorded"] is True and env.signer.calls == 1)

failed = [n for n, ok in PASS if not ok]
print(f"\n{len(PASS) - len(failed)}/{len(PASS)} cage tests passed")
if failed:
    print("FAILED:", *failed, sep="\n  ")
    sys.exit(1)
