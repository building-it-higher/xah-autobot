#!/usr/bin/env python3
"""Phase 2 tests — no network. Run: python3 tests/test_phase2.py

Covers: IOU reward claims (ClaimCurrency wire format, genesis-only
timing guard), the known-asset registry + EURGH issuer resolution,
PriceOracle reading (fixture-shaped objects, hex AssetPrice), and
PWALoader publish/inspect (document validation, per-byte fee,
restrictive AccountSet shape schema, envelope/policy smuggling).
"""
import importlib.util
import os
os.environ.setdefault("XAHAU_DATA_DIR",
                       __import__("tempfile").mkdtemp(prefix="xahau-test-"))
import json
import sys
import tempfile
import time
import types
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
X = load(BIN / "xahau", "xahau_cli")

PASS = []


def check(name, cond):
    PASS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


def refused(fn):
    try:
        fn()
    except SystemExit:
        return True
    return False


from xrpl.wallet import Wallet
ACCT = Wallet.create().classic_address
ISS = Wallet.create().classic_address      # IOU token issuer
PROG = Wallet.create().classic_address     # reward programme account
GEN = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"  # Xahau genesis account

# ================= Item 1: IOU reward claims =================

iou = X.build_claim(ACCT, None, ("RWD", ISS))
check("IOU claim carries ClaimCurrency {currency, issuer}",
      iou["ClaimCurrency"] == {"currency": "RWD", "issuer": ISS})
check("IOU claim Issuer defaults to the ClaimCurrency issuer",
      iou["Issuer"] == ISS)
check("IOU claim is a ClaimReward from the claiming account",
      iou["TransactionType"] == "ClaimReward" and iou["Account"] == ACCT)

iou_prog = X.build_claim(ACCT, PROG, ("RWD", ISS))
check("IOU claim keeps an explicit programme Issuer (may differ from "
      "the token issuer)", iou_prog["Issuer"] == PROG
      and iou_prog["ClaimCurrency"]["issuer"] == ISS)

long_ccy = X.build_claim(ACCT, None, ("EURGH", ISS))
check("IOU claim hex-encodes long currency codes in ClaimCurrency",
      long_ccy["ClaimCurrency"]["currency"] == C.currency_code("EURGH"))

check("IOU claim refuses XAH as the claim currency",
      refused(lambda: X.build_claim(ACCT, None, ("XAH", ISS))))
check("IOU claim refuses the genesis account as ClaimCurrency issuer",
      refused(lambda: X.build_claim(ACCT, None, ("RWD", GEN))))
check("IOU claim refuses ClaimCurrency issuer == account",
      refused(lambda: X.build_claim(ACCT, None, ("RWD", ACCT))))
check("IOU claim refuses programme Issuer == account",
      refused(lambda: X.build_claim(ACCT, ACCT, ("RWD", ISS))))
check("IOU claim refuses a bad ClaimCurrency issuer address",
      refused(lambda: X.build_claim(ACCT, None, ("RWD", "rXYZ"))))

gx = X.build_claim(ACCT)
check("genesis claim unchanged (Issuer=genesis, no ClaimCurrency)",
      gx["Issuer"] == GEN and "ClaimCurrency" not in gx)

full_iou = dict(iou, Fee="15000", Sequence=1, LastLedgerSequence=100,
                NetworkID=21338)
check("ClaimReward+ClaimCurrency passes the default shape schema",
      C.validate_tx_shape(full_iou, C.DEFAULT_ALLOWED_TX_TYPES) == [])
bad_ccy = dict(full_iou, ClaimCurrency={"currency": "XAH", "issuer": ISS})
check("shape schema rejects ClaimCurrency in XAH",
      C.validate_tx_shape(bad_ccy, C.DEFAULT_ALLOWED_TX_TYPES) != [])
bad_ci = dict(full_iou, ClaimCurrency={"currency": "RWD", "issuer": ACCT})
check("shape schema rejects ClaimCurrency issuer == Account",
      C.validate_tx_shape(bad_ci, C.DEFAULT_ALLOWED_TX_TYPES) != [])
smug = dict(full_iou, Memos=[])
check("shape schema rejects smuggled fields on an IOU claim",
      C.validate_tx_shape(smug, C.DEFAULT_ALLOWED_TX_TYPES) != [])

# --- the timing guard is genesis-only (cmd level, stubbed) ---
_REAL_RPC, _REAL_CFG, _REAL_PROPOSE = X.C.rpc, X.CFG, X.propose
X.CFG = {"network": "xahau-testnet"}
_NOW_RIPPLE = int(time.time()) - X.RIPPLE_EPOCH_OFFSET


def _rpc_recent_claim(net, method, params=None):
    assert method == "account_info"
    return {"account_data": {"RewardTime": _NOW_RIPPLE - 1000}}


X.C.rpc = _rpc_recent_claim  # genesis reward claimed ~17 min ago
_captured = {}
X.propose = lambda tx, action, lines, **kw: _captured.update(
    tx=tx, action=action, lines=lines)

_gen_args = types.SimpleNamespace(issuer=None, ccy=None, ccy_issuer=None,
                                  address=ACCT)
check("genesis claim still blocked by the not-due guard",
      refused(lambda: X.cmd_claim(_gen_args)) and not _captured)

_iou_args = types.SimpleNamespace(issuer=None, ccy="RWD", ccy_issuer=ISS,
                                  address=ACCT)
_iou_blocked = refused(lambda: X.cmd_claim(_iou_args))
check("IOU claim is NOT blocked by the genesis RewardTime guard",
      not _iou_blocked and _captured.get("tx", {}).get("ClaimCurrency")
      == {"currency": "RWD", "issuer": ISS})
check("IOU claim ceremony says it is an IOU reward from that issuer",
      any("IOU reward" in ln for ln in _captured.get("lines", [])))

_half_args = types.SimpleNamespace(issuer=None, ccy="RWD", ccy_issuer=None,
                                   address=ACCT)
check("claim refuses --ccy without --ccy-issuer",
      refused(lambda: X.cmd_claim(_half_args)))

X.C.rpc, X.CFG, X.propose = _REAL_RPC, _REAL_CFG, _REAL_PROPOSE

# ================= Item 2: known-asset registry + EURGH =================

EURGH_ISSUER = "rDdaSjBbgCGQQsGRSfMidBMyHbPoeE5KQR"
ka = C.known_asset("EURGH")
check("registry has EURGH with the verified GateHub issuer",
      ka is not None and ka["issuer"] == EURGH_ISSUER
      and ka["currency"] == "EURGH" and ka["verified"] == "2026-11-30")
check("registry lookup is case-insensitive",
      C.known_asset("eurgh") is ka)
check("registry returns None for unknown currencies",
      C.known_asset("ZZZZ") is None)

iss, known = C.resolve_issuer("EURGH", None)
check("resolve_issuer falls back to the registry",
      iss == EURGH_ISSUER and known is ka)
iss2, known2 = C.resolve_issuer("EURGH", ISS)
check("explicit --issuer always wins over the registry",
      iss2 == ISS and known2 is None)
iss3, known3 = C.resolve_issuer("ZZZZ", None)
check("unknown currency without an issuer stays unresolved (fail closed)",
      iss3 is None and known3 is None)

# --- cmd level: send/trustline resolve EURGH, unknown stays refused ---
_hooked = X.C.destination_hook_count
X.C.destination_hook_count = lambda net, addr: 0
X.CFG = {"network": "xahau-testnet"}
_cap2 = {}
X.propose = lambda tx, action, lines, **kw: _cap2.update(
    tx=tx, action=action, lines=lines)

_send_args = types.SimpleNamespace(
    to=ISS, amount="5", ccy="EURGH", issuer=None, destination_tag=None,
    address=ACCT, allow_hooks=False)
X.cmd_send(_send_args)
check("send --ccy EURGH resolves the issuer from the registry",
      _cap2["tx"]["Amount"] == {"currency": C.currency_code("EURGH"),
                                "issuer": EURGH_ISSUER, "value": "5"})
check("send ceremony notes the registry resolution",
      any("known-asset registry" in ln for ln in _cap2["lines"]))

_send_unk = types.SimpleNamespace(
    to=ISS, amount="5", ccy="ZZZZ", issuer=None, destination_tag=None,
    address=ACCT, allow_hooks=False)
check("send of an unknown currency without --issuer still refuses",
      refused(lambda: X.cmd_send(_send_unk)))

_tl_args = types.SimpleNamespace(ccy="EURGH", issuer=None, limit="1000",
                                 address=ACCT)
X.cmd_trustline(_tl_args)
check("trustline --ccy EURGH resolves the issuer from the registry",
      _cap2["tx"]["LimitAmount"]["issuer"] == EURGH_ISSUER)
_tl_unk = types.SimpleNamespace(ccy="ZZZZ", issuer=None, limit="1000",
                                address=ACCT)
check("trustline of an unknown currency without --issuer still refuses",
      refused(lambda: X.cmd_trustline(_tl_unk)))
_tl_exp = types.SimpleNamespace(ccy="EURGH", issuer=ISS, limit="1000",
                                address=ACCT)
X.cmd_trustline(_tl_exp)
check("trustline explicit --issuer wins over the registry",
      _cap2["tx"]["LimitAmount"]["issuer"] == ISS)

import contextlib
import io
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    X.cmd_assets(types.SimpleNamespace())
_out = _buf.getvalue()
check("assets command lists EURGH with its issuer",
      "EURGH" in _out and EURGH_ISSUER in _out)

X.C.destination_hook_count = _hooked
X.CFG, X.propose = _REAL_CFG, _REAL_PROPOSE

# ================= Item 3: PriceOracle read =================

# Fixture shape recorded from a live mainnet read (One Xahau oracle):
# AssetPrice arrives as a HEX string over JSON-RPC.
ORACLE_OBJ = {
    "LedgerEntryType": "Oracle",
    "Owner": ISS,
    "Provider": "6F6E65786168",        # "onexah"
    "AssetClass": "63757272656E6379",  # "currency"
    "LastUpdateTime": 1796096551,
    "PriceDataSeries": [
        {"PriceData": {"BaseAsset": "XAH", "QuoteAsset": "USD",
                       "AssetPrice": "6f18", "Scale": 6}},
        {"PriceData": {"BaseAsset": "XRP", "QuoteAsset": "USD",
                       "AssetPrice": "e92dc", "Scale": 6}},
        {"PriceData": {"BaseAsset": "EVR", "QuoteAsset": "USD"}},
    ],
}

check("oracle price parses hex-string AssetPrice (XAH/USD)",
      X.parse_oracle_price("6f18", 6) == Decimal("0.02844"))
check("oracle price parses hex-string AssetPrice (XRP/USD)",
      X.parse_oracle_price("e92dc", 6) == Decimal("0.9551"))
check("oracle price accepts an integer AssetPrice",
      X.parse_oracle_price(493, 2) == Decimal("4.93"))
check("oracle price is None when the pair has no price yet",
      X.parse_oracle_price(None, 6) is None)
check("oracle price is None on garbage input",
      X.parse_oracle_price("zz", 6) is None)

_lines = X.format_oracle_object(ORACLE_OBJ)
_text = "\n".join(_lines)
check("oracle format decodes the provider blob",
      "provider: onexah" in _text)
check("oracle format decodes the asset class blob",
      "asset class: currency" in _text)
check("oracle format prints human prices",
      "XAH/USD: 0.02844" in _text and "XRP/USD: 0.9551" in _text)
check("oracle format marks unpublished pairs",
      "EVR/USD: (no price published)" in _text)
check("oracle format shows the last update time",
      "last update:" in _text and "1796096551" in _text)

_REAL_XRPC = X.rpc
X.CFG = {"network": "xahau-mainnet"}
X.rpc = lambda method, params=None: {"account_objects": []}
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    X.cmd_oracle(types.SimpleNamespace(address=ISS))
check("oracle command says plainly when an account has no oracles",
      "no PriceOracle objects" in _buf.getvalue())

X.rpc = lambda method, params=None: {"account_objects": [ORACLE_OBJ]}
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    X.cmd_oracle(types.SimpleNamespace(address=ISS))
check("oracle command prints the account's pairs",
      "XAH/USD: 0.02844" in _buf.getvalue())
X.rpc = _REAL_XRPC
X.CFG = _REAL_CFG

# ================= Item 4: PWALoader publish/inspect =================

GOOD_HTML = b"<!DOCTYPE html><html><body>hi</body></html>"
pwa_tx = X.build_pwa_publish(ACCT, GOOD_HTML)
check("pwa builder emits ONLY AccountSet + AppLoader",
      set(pwa_tx) == {"Account", "TransactionType", "AppLoader"}
      and pwa_tx["TransactionType"] == "AccountSet")
check("pwa builder hex-encodes the document",
      pwa_tx["AppLoader"] == GOOD_HTML.hex().upper())

check("pwa accepts a BOM + leading whitespace + attributed <html>",
      X.build_pwa_publish(
          ACCT, b"\xef\xbb\xbf\n  <html lang=\"en\"><body>x</body></html>")
      ["TransactionType"] == "AccountSet")
check("pwa accepts TAB/LF/FF/CR inside the document",
      X.build_pwa_publish(
          ACCT, b"<html><body>a\tb\nc\rd\x0ce</body></html>")
      ["TransactionType"] == "AccountSet")
check("pwa refuses an empty document",
      refused(lambda: X.build_pwa_publish(ACCT, b"")))
check("pwa refuses a document over 4096 bytes",
      refused(lambda: X.build_pwa_publish(
          ACCT, b"<!DOCTYPE html><html><body>" + b"x" * 5000
          + b"</body></html>")))
check("pwa refuses non-UTF8 content",
      refused(lambda: X.build_pwa_publish(
          ACCT, b"<!DOCTYPE html><html>\xff\xfe</html>")))
check("pwa refuses C0 control characters",
      refused(lambda: X.build_pwa_publish(
          ACCT, b"<!DOCTYPE html><html>a\x01b</html>")))
check("pwa refuses DEL characters",
      refused(lambda: X.build_pwa_publish(
          ACCT, b"<!DOCTYPE html><html>a\x7fb</html>")))
check("pwa refuses a document not starting with doctype/<html>",
      refused(lambda: X.build_pwa_publish(
          ACCT, b"hello <html></html>")))
check("pwa refuses a document with no </html>",
      refused(lambda: X.build_pwa_publish(
          ACCT, b"<!DOCTYPE html><html><body>oops")))
check("pwa refuses junk after the last </html>",
      refused(lambda: X.build_pwa_publish(
          ACCT, b"<!DOCTYPE html><html></html> junk")))

# --- per-byte fee: autofill must never underpay base + bytes ---
def _rpc_fee(median):
    def _fake(net, method, params=None):
        if method == "account_info":
            return {"account_data": {"Sequence": 7}}
        if method == "fee":
            return {"drops": {"base_fee": "10", "median_fee": str(median),
                              "minimum_fee": "10", "open_ledger_fee": "10"}}
        if method == "ledger":
            return {"ledger_index": 5000}
        raise AssertionError(method)
    return _fake


_REAL_C_RPC = X.C.rpc
big_doc = b"<!DOCTYPE html><html><body>" + b"x" * 1959 + b"</body></html>"
assert len(big_doc) == 2000
X.C.rpc = _rpc_fee(10)  # quiet network: generic fee would be 30 drops
_filled = X.autofill(X.build_pwa_publish(ACCT, big_doc), "xahau-testnet")
check("autofill pays base fee + 1 drop per byte when that exceeds the "
      "generic fee", _filled["Fee"] == str(10 + 2000))
X.C.rpc = _rpc_fee(5000)  # busy network: generic 15000 stands
_filled2 = X.autofill(X.build_pwa_publish(ACCT, big_doc), "xahau-testnet")
check("autofill keeps the generic fee when it exceeds base + bytes",
      _filled2["Fee"] == "15000")
X.C.rpc = _REAL_C_RPC

# --- policy shape schema: AccountSet is AppLoader-only ---
full_pwa = dict(pwa_tx, Fee="2010", Sequence=1, LastLedgerSequence=100,
                NetworkID=21338)
check("AccountSet is in the default allowlist",
      "AccountSet" in C.DEFAULT_ALLOWED_TX_TYPES)
check("well-formed pwa proposal passes the shape schema",
      C.validate_tx_shape(full_pwa, C.DEFAULT_ALLOWED_TX_TYPES) == [])
for _field, _val in (("SetFlag", 5), ("ClearFlag", 5),
                     ("RegularKey", ISS), ("Domain", "6578616D706C652E"
                      "636F6D"), ("MessageKey", "AB" * 33),
                     ("TransferRate", 1000000000)):
    _smug = dict(full_pwa, **{_field: _val})
    check(f"shape schema rejects smuggled AccountSet field {_field}",
          C.validate_tx_shape(_smug, C.DEFAULT_ALLOWED_TX_TYPES) != [])
check("shape schema requires the AppLoader field on AccountSet",
      C.validate_tx_shape(
          {k: v for k, v in full_pwa.items() if k != "AppLoader"},
          C.DEFAULT_ALLOWED_TX_TYPES) != [])
check("shape schema rejects a non-hex AppLoader",
      C.validate_tx_shape(dict(full_pwa, AppLoader="ZZZ"),
                          C.DEFAULT_ALLOWED_TX_TYPES) != [])
check("shape schema rejects an over-4096-byte AppLoader",
      C.validate_tx_shape(
          dict(full_pwa, AppLoader=(b"x" * 4097).hex().upper()),
          C.DEFAULT_ALLOWED_TX_TYPES) != [])

# --- envelope + policy: a re-signed smuggled proposal is denied ---
def _policy_p2(**kw):
    p = {"policy_version": C.POLICY_VERSION,
         "network_lock": "xahau-testnet",
         "max_fee_drops": 100000,
         "spend_limits": {"XAH": {"per_tx": "25", "per_day": "100"}},
         "destination_allowlist": [],
         "proposal_ttl_seconds": 86400,
         "allowed_tx_types": list(C.DEFAULT_ALLOWED_TX_TYPES)}
    p.update(kw)
    return p


with tempfile.TemporaryDirectory() as _td:
    _tmp = Path(_td)
    _saved = (C.XAHAU_DIR, C.PROPOSALS_DIR)
    C.XAHAU_DIR = _tmp
    C.PROPOSALS_DIR = _tmp / "proposals"
    try:
        _h, _path = C.save_proposal(full_pwa, "xahau-testnet", ACCT,
                                    "pwa-publish")
        _prop = json.loads(_path.read_text())
        _vtx = C.verify_proposal(_prop, _path)
        C.verify_envelope_invariants(_prop, _vtx, 21338)
        check("pwa envelope round-trips and passes invariants", True)
        check("well-formed pwa proposal passes policy",
              C.policy_check(_prop, _vtx, _policy_p2()) == [])

        # Attacker-controlled proposer re-signs an envelope whose tx
        # smuggles a SetFlag — hash is self-consistent, so only the
        # policy shape schema can stop it at payload time.
        _evil = json.loads(_path.read_text())
        _evil["tx"] = dict(full_pwa, SetFlag=5)
        _evil["tx_sha256"] = C.tx_sha256(_evil["tx"])
        _core = {k: _evil[k] for k in C.ENVELOPE_HASH_KEYS}
        _evil["proposal_hash"] = __import__("hashlib").sha256(
            json.dumps(_core, sort_keys=True,
                       separators=(",", ":")).encode()).hexdigest()
        _epath = _tmp / "proposals" / (_evil["proposal_hash"] + ".json")
        _epath.write_text(json.dumps(_evil, indent=2))
        _etx = C.verify_proposal(json.loads(_epath.read_text()), _epath)
        _denials = C.policy_check(_evil, _etx, _policy_p2())
        check("re-signed SetFlag-smuggling proposal is denied by policy",
              any("SetFlag" in d for d in _denials))
    finally:
        C.XAHAU_DIR, C.PROPOSALS_DIR = _saved

check("describe_tx reports the AppLoader size",
      any(f"{len(GOOD_HTML)} bytes" in ln
          for ln in C.describe_tx(full_pwa, "pwa-publish")))

# --- read side: ledger_entry app_loader selector ---
_REAL_XRPC2 = X.rpc
X.rpc = lambda method, params=None: {"node": {
    "LedgerEntryType": "AppLoader", "Owner": ACCT,
    "AppLoader": GOOD_HTML.hex().upper(), "AppLoaderSequence": 2,
    "PreviousTxnID": "AB" * 32}}
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    X.cmd_pwa(types.SimpleNamespace(address=ACCT))
check("pwa read reports the published document size",
      f"{len(GOOD_HTML)} bytes" in _buf.getvalue())
X.rpc = lambda method, params=None: {}
_buf = io.StringIO()
with contextlib.redirect_stdout(_buf):
    X.cmd_pwa(types.SimpleNamespace(address=ACCT))
check("pwa read says plainly when nothing is published",
      "no AppLoader published" in _buf.getvalue())
X.rpc = _REAL_XRPC2

fails = [n for n, ok in PASS if not ok]
print(f"\n{len(PASS) - len(fails)}/{len(PASS)} passed")
sys.exit(1 if fails else 0)
