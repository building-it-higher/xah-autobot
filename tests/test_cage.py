#!/usr/bin/env python3
"""T1 cage adversarial tests — no network, no keys, stub signer only.

Run: python3 tests/test_cage.py

Every denial case asserts the stub signer's call count stays 0:
the cage must deny BEFORE signing, always. Positive cases assert the
stub is called exactly once.
"""
import importlib.util
import os
os.environ.setdefault("XAHAU_DATA_DIR",
                       __import__("tempfile").mkdtemp(prefix="xahau-test-"))
import json
import sys
import tempfile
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
EURGH = C.currency_code("EURGH")
ACCUM = f"EURGH.{ISS}"


def policy(**kw):
    p = {"policy_version": C.POLICY_VERSION,
         "network_lock": "xahau-testnet",
         "max_fee_drops": 100000,
         "spend_limits": {"XAH": {"per_tx": "25", "per_day": "100"}},
         "destination_allowlist": [
             {"address": DEST, "destination_tag": None},
             {"address": OTHER, "destination_tag": None}],
         "proposal_ttl_seconds": 86400,
         "allowed_tx_types": list(C.DEFAULT_ALLOWED_TX_TYPES)}
    p.update(kw)
    return p


def cage_config(**over):
    cfg = A.default_cage_config()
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


class Env:
    """A fresh cage in a fresh temp dir, with the source module's
    proposal paths pointed at the same temp tree."""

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
        self.cage = A.Cage(self.tmp / "cage", pol or policy(),
                           cfg if cfg is not None else cage_config(),
                           signer=self.signer)

    def propose(self, tx, network="xahau-testnet", action="send"):
        h, path = C.save_proposal(tx, network, ACCT, action)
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


PAY_CTX = {"rule_slot": "R4", "balance_xah": "50", "reserve_xah": "2"}


def offer_ctx(**kw):
    ctx = {"rule_slot": "R1", "balance_xah": "50", "reserve_xah": "2",
           "quote": {"price": "2", "timestamp": int(time.time())}}
    ctx.update(kw)
    return ctx


# ---------- positive cases ----------
env = Env()
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, dict(PAY_CTX))
check("good R4 Payment to sweep address passes, stub called once",
      r["allowed"] and env.signer.calls == 1
      and r["signature"] == "STUBSIG:" + r["tx_sha256"] and r["rid"])
check("audit log records the passing evaluation",
      r["tx_sha256"] in (env.cage.audit_path).read_text())

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
r = env.cage.evaluate(prop, path, offer_ctx())
check("good R1 OfferCreate at limit price passes, stub called once",
      r["allowed"] and env.signer.calls == 1)

# ---------- kill switch ----------
env = Env()
env.cage.kill_path.write_text("{}")
prop, path = env.propose(pay_tx())
env.denied("kill file present denied, stub 0", prop, path, dict(PAY_CTX))

env = Env(cfg=cage_config(kill_switch=True))
prop, path = env.propose(pay_tx())
env.denied("kill flag in config denied, stub 0", prop, path, dict(PAY_CTX))

env = Env()
(env.cage.state_path).write_text("{not json")
prop, path = env.propose(pay_tx())
env.denied("corrupt cage state denied, stub 0", prop, path, dict(PAY_CTX))

# ---------- envelope / network ----------
env = Env()
prop, path = env.propose(pay_tx())
prop["tx"]["Amount"] = C.xah_to_drops(Decimal("5000"))  # tamper, no rehash
env.denied("tampered envelope denied, stub 0", prop, path, dict(PAY_CTX))

env = Env()
prop, path = env.propose(pay_tx(NetworkID=21337),
                         network="xahau-mainnet")
env.denied("mainnet proposal denied, stub 0", prop, path, dict(PAY_CTX))

env = Env()
prop, path = env.propose(pay_tx(NetworkID=21337))
env.denied("NetworkID 21337 denied, stub 0", prop, path, dict(PAY_CTX))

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
               prop, path, dict(PAY_CTX))

env = Env()
smug = pay_tx()
smug["Paths"] = []
prop, path = env.propose(smug)
env.denied("smuggled Paths field denied, stub 0", prop, path, dict(PAY_CTX))

# ---------- caps / fee ----------
env = Env()
prop, path = env.propose(pay_tx(Fee="200000"))
env.denied("fee over cap denied, stub 0", prop, path, dict(PAY_CTX))

env = Env()
prop, path = env.propose(pay_tx(Amount=C.xah_to_drops(Decimal("30"))))
env.denied("per-tx over cap denied, stub 0", prop, path, dict(PAY_CTX))

env = Env()
(env.cage.data_dir / "state.json").write_text(json.dumps({"entries": [
    {"rid": "preloaded", "ts": int(time.time()), "asset": "XAH",
     "amount": "97", "status": "confirmed", "tx_hash": None,
     "last_ledger": None}]}))
prop, path = env.propose(pay_tx())
env.denied("daily cap exceeded denied, stub 0", prop, path, dict(PAY_CTX))

env = Env()
(env.cage.data_dir / "state.json").write_text("{corrupt")
prop, path = env.propose(pay_tx())
env.denied("corrupt spend ledger denied, stub 0", prop, path, dict(PAY_CTX))

# ---------- destination / sweep ----------
env = Env(pol=policy(destination_allowlist=[]))
prop, path = env.propose(pay_tx())
env.denied("empty allowlist denied, stub 0", prop, path, dict(PAY_CTX))

env = Env()
prop, path = env.propose(pay_tx(Destination=OTHER))
env.denied("R4 Payment to non-sweep address denied, stub 0",
           prop, path, dict(PAY_CTX))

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
           offer_ctx(quote={"price": "2",
                            "timestamp": int(time.time()) - 1000}))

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
           {"rule_slot": "R4", "balance_xah": "6", "reserve_xah": "2"})

env = Env()
prop, path = env.propose(pay_tx())
env.denied("missing balance context denied, stub 0", prop, path,
           {"rule_slot": "R4"})

# ---------- duplicate / replay ----------
env = Env()
prop, path = env.propose(pay_tx())
r1 = env.cage.evaluate(prop, path, dict(PAY_CTX))
r2 = env.cage.evaluate(prop, path, dict(PAY_CTX))
check("duplicate tx denied, stub stays 1",
      r1["allowed"] and not r2["allowed"] and env.signer.calls == 1)

# ---------- rule slots ----------
env = Env()
prop, path = env.propose(pay_tx())
env.denied("unknown rule slot denied, stub 0", prop, path,
           {"rule_slot": "R9", "balance_xah": "50", "reserve_xah": "2"})

env = Env()
prop, path = env.propose(offer_tx(), action="buy")
env.denied("OFF rule slot (R2) denied, stub 0", prop, path,
           offer_ctx(rule_slot="R2"))

# ---------- signer failure releases the reservation ----------
class RaisingSigner:
    def __init__(self):
        self.calls = 0

    def sign(self, tx):
        self.calls += 1
        raise RuntimeError("stub signer boom")


env = Env(signer=RaisingSigner())
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, dict(PAY_CTX))
state_file = env.cage.data_dir / "state.json"
entries = json.loads(state_file.read_text())["entries"] \
    if state_file.exists() else []
check("signer raising denies, reservation released, nothing recorded seen",
      not r["allowed"] and env.signer.calls == 1 and entries == []
      and not env.cage.seen_path.exists())

# ---------- kill auto-trip on failure streak ----------
env = Env()
for _ in range(3):
    env.cage.record_outcome("failure")
prop, path = env.propose(pay_tx())
r = env.cage.evaluate(prop, path, dict(PAY_CTX))
check("failure streak >=3 auto-trips kill, stub 0",
      env.cage.kill_path.exists() and not r["allowed"]
      and env.signer.calls == 0)

env = Env()
env.cage.record_outcome("failure")
env.cage.record_outcome("failure")
st = env.cage.record_outcome("success")
check("success resets the failure streak",
      st["failure_streak"] == 0 and not env.cage.kill_path.exists())

failed = [n for n, ok in PASS if not ok]
print(f"\n{len(PASS) - len(failed)}/{len(PASS)} cage tests passed")
if failed:
    print("FAILED:", *failed, sep="\n  ")
    sys.exit(1)
