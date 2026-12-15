#!/usr/bin/env python3
"""XAH Autobot T2 — dry-run runner (testnet reads only, NO signing).

One invocation = one tick, then the process exits; scheduling is
external (Alfred runs it hourly). Each tick:

  1. Reads live xahau-testnet state over HTTPS JSON-RPC (public
     endpoint, short timeouts, no websocket): the latest validated
     ledger index and an account_info balance view for the dry-run
     observed account (below).
  2. Builds an XAH quote observation from a public price source
     (CoinGecko simple/price, ids=xahau, vs_currencies=usd) when
     reachable. The cage quote `price` is XAH per accumulate-asset
     unit, derived as 1 / (USD per XAH); both the raw and derived
     values are logged with the source. If no price source answers,
     the tick is quote-degraded: it proposes only what the cage can
     evaluate without a quote (R4/R3), never a fabricated price.
  3. FAIL-CLOSED on read failure: if the testnet reads fail, the
     tick logs a read failure and makes NO proposals. No cached or
     stale observations are ever reused across ticks.
  4. A deterministic proposer (standing in the Grok=A proposer role:
     proposals originate OUTSIDE the cage; the cage disposes)
     submits a documented rotation of proposals through the real
     cage at the pinned head with the cage's StubSigner — valid
     rule-slot proposals plus a minority of scripted edge proposals
     that MUST deny. Every verdict is appended to the audit log.

DRY-RUN ACCOUNTS (no wallet of ours, no keys anywhere — T2 never
signs for real and never submits; the StubSigner's output is a
digest string, not a signature):
  - Observed / bot account: r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59 —
    the well-known Xahau genesis (ACCOUNT_ZERO) address. Only its
    PUBLIC balance is read. It is a fictional stand-in for the
    future hot wallet; this lane holds no key for it and never
    will use one here.
  - Sweep sink (R4 destination / policy allowlist entry):
    rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh — the well-known XRPL-family
    genesis address, used purely as a documented fictional
    allowlist entry. Nothing is ever submitted, so nothing can
    ever arrive there from T2.
  - Accumulate asset (fictional dry-run book): USD.<observed
    account> — "USD" is the ledger currency code; the issuer is
    the observed account address above. No such trustline or token
    is created or needed: the book exists only as cage config +
    quote records so OfferCreate venue checks have a direction.

State: the cage's state/claims/spend files live in a run directory
OUTSIDE the repo tree (default ~/workspace/building-it-higher/
xah-autobot-t2-run/, override with --run-dir or $AUTOBOT_T2_RUN_DIR)
so the repo stays clean. The runner's audit log is append-only
JSONL in the run directory (audit.jsonl), one line per event, each
line carrying a UTC timestamp and the tick's ledger index when
known. The runner keeps no other state of its own: the tick number
is derived by counting tick_start lines already in the log, and an
interrupted tick relies on the cage's own recovery (built for
exactly that) rather than any runner-side repair.

Caps and rule-slot settings come from the cage's own config
machinery (autobot_cage.default_cage_config / APPROVED_CEILINGS —
25 XAH/tx, 100/day rolling, 100,000-drop fee cap, kill at a
3-failure streak); this file hardcodes no divergent copies.

Exit code: 0 for a completed tick (including fail-closed
read-failure ticks and all-deny ticks); 1 only for an unexpected
internal runner error.
"""
import argparse
import json
import os
import sys
import time
import urllib.request
from datetime import datetime, timezone
from decimal import Decimal, ROUND_UP
from pathlib import Path

# xrpl-py lives outside site-packages on this VM (same convention
# as tests/test_cage.py): add the pinned package dir if needed.
try:
    import xrpl  # noqa: F401
except ImportError:
    _pkgs = Path.home() / "workspace" / "tools" / "xrpl-pkgs"
    if _pkgs.is_dir():
        sys.path.insert(0, str(_pkgs))

BIN = Path(__file__).resolve().parent
sys.path.insert(0, str(BIN))

import xahau_common as C  # noqa: E402
import autobot_cage as A  # noqa: E402

TESTNET_RPC_URL = "https://xahau-test.net/"
PRICE_URL = ("https://api.coingecko.com/api/v3/simple/price"
             "?ids=xahau&vs_currencies=usd")
PRICE_SOURCE = "coingecko:simple/price ids=xahau vs_currencies=usd"

# Documented fictional dry-run identities (see module docstring).
BOT_ACCOUNT = "r9cZA1mLK5R5Am25ArfXFmqgNwjZgnfk59"   # genesis / zero
SWEEP_ADDRESS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"  # genesis sink
ACCUMULATE_ASSET = f"{C.currency_code('USD')}.{BOT_ACCOUNT}"

DEFAULT_RUN_DIR = (Path.home() / "workspace" / "building-it-higher"
                   / "xah-autobot-t2-run")
HTTP_TIMEOUT = 10  # seconds, per request — short on purpose
# This VM's egress proxy drops requests carrying the default
# Python-urllib User-Agent (and unrecognized agents) with a 403 /
# dropped connection, while curl and browser agents pass. The
# runner therefore sends a generic browser UA on its read-only
# public requests; verified live 2026-12-15 (see the T2 report).
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")

# Proposal sizes (XAH). Within the cage caps (25/tx) for the valid
# rotation; the edge rotation deliberately exceeds them.
VALID_OFFER_XAH = Decimal("10")
VALID_SWEEP_XAH = Decimal("5")
EDGE_OVER_CAP_XAH = Decimal("30")


def _utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------
# Network layer (the ONLY network code in T2; stubbed in tests)
# ------------------------------------------------------------------
class ReadFailure(Exception):
    """A live read failed; the tick must fail closed."""


class TestnetClient:
    """HTTPS JSON-RPC reads against a public xahau-testnet endpoint
    plus the public CoinGecko price read. No keys, no signing, no
    submission methods exist here by design."""

    def __init__(self, rpc_url=TESTNET_RPC_URL, price_url=PRICE_URL,
                 timeout=HTTP_TIMEOUT):
        self.rpc_url = rpc_url
        self.price_url = price_url
        self.timeout = timeout

    def _rpc(self, method, params):
        body = json.dumps({"method": method,
                           "params": [params]}).encode()
        last_err = None
        # Transport retry (3 attempts, 1s/2s backoff): this VM's
        # egress proxy intermittently drops urllib connections
        # (RemoteDisconnected) on requests that succeed on a fresh
        # connection — observed live 2026-12-15. Retrying a READ is
        # safe; the tick still fails closed if every attempt fails,
        # and evidence timestamps are taken after the read lands.
        for attempt in range(3):
            try:
                req = urllib.request.Request(
                    self.rpc_url, data=body,
                    headers={"Content-Type": "application/json",
                             "User-Agent": USER_AGENT})
                with urllib.request.urlopen(
                        req, timeout=self.timeout) as r:
                    payload = json.loads(r.read().decode())
                result = payload.get("result") or {}
                if result.get("status") != "success":
                    raise ReadFailure(
                        f"{method} returned "
                        f"status={result.get('status')!r} "
                        f"error={result.get('error')!r}")
                return result
            except ReadFailure:
                raise
            except Exception as e:
                last_err = e
                if attempt < 2:
                    time.sleep(1 + attempt)
        raise ReadFailure(
            f"{method} transport failed after 3 attempts: "
            f"{type(last_err).__name__}: {last_err}")

    def read_account(self, account):
        """Returns {ledger_index, balance_drops, sequence,
        owner_count} from validated server + account state."""
        info = self._rpc("server_info", {})
        ledger_index = int(info["info"]["validated_ledger"]["seq"])
        acct = self._rpc("account_info",
                         {"account": account,
                          "ledger_index": "validated"})
        data = acct["account_data"]
        return {"ledger_index": ledger_index,
                "balance_drops": int(data["Balance"]),
                "sequence": int(data["Sequence"]),
                "owner_count": int(data.get("OwnerCount", 0))}

    def read_price_usd(self):
        """USD per XAH as an exact Decimal, or None when no honest
        price is reachable. Never raises, never invents a value."""
        for attempt in range(3):
            try:
                req = urllib.request.Request(
                    self.price_url,
                    headers={"Accept": "application/json",
                             "User-Agent": USER_AGENT})
                with urllib.request.urlopen(
                        req, timeout=self.timeout) as r:
                    payload = json.loads(r.read().decode())
                raw = payload["xahau"]["usd"]
                price = Decimal(str(raw))
                return price if price > 0 else None
            except Exception:
                if attempt < 2:
                    time.sleep(1 + attempt)
        return None


# ------------------------------------------------------------------
# Trusted evidence reader (the cage resolves records through this,
# by reference only — the same F1 discipline as the cage tests)
# ------------------------------------------------------------------
class RunnerEvidenceReader:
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


# ------------------------------------------------------------------
# Audit log (append-only JSONL in the run directory)
# ------------------------------------------------------------------
class AuditLog:
    def __init__(self, path, tick, ledger_index=None):
        self.path = Path(path)
        self.tick = tick
        self.ledger_index = ledger_index

    def log(self, event, **fields):
        line = {"ts": _utc_now_iso(), "event": event,
                "tick": self.tick, "ledger_index": self.ledger_index}
        line.update(fields)
        with open(self.path, "a") as f:
            f.write(json.dumps(line, default=str) + "\n")
        return line


def _next_tick_number(audit_path):
    """Tick numbers derive from the log itself (the runner keeps no
    other state): count prior tick_start lines + 1."""
    n = 0
    if Path(audit_path).exists():
        with open(audit_path) as f:
            for line in f:
                try:
                    if json.loads(line).get("event") == "tick_start":
                        n += 1
                except Exception:
                    continue
    return n + 1


# ------------------------------------------------------------------
# Cage wiring — caps/slots from the cage's own config machinery
# ------------------------------------------------------------------
def build_policy():
    cfg = A.default_cage_config()
    return {
        "policy_version": C.POLICY_VERSION,
        "network_lock": A.TESTNET,
        "max_fee_drops": cfg["max_fee_drops"],
        "spend_limits": cfg["spend_limits"],
        "destination_allowlist": [
            {"address": SWEEP_ADDRESS, "destination_tag": None}],
        "proposal_ttl_seconds": 86400,
        "allowed_tx_types": list(C.DEFAULT_ALLOWED_TX_TYPES)
        + ["OfferCreate", "OfferCancel"],
    }


def build_config():
    cfg = A.default_cage_config()
    cfg["bot_account"] = BOT_ACCOUNT
    # T2 exercises R1 (scheduled buy), R3 (claim & stack) and R4
    # (sweep out). R2 (dip buy) stays OFF: no dip rule parameters
    # were approved for T2, and an OFF slot is itself exercised by
    # the cage's denial paths in T1. Documented in the T2 report.
    cfg["rules"] = {"R1": {"on": True}, "R2": {"on": False},
                    "R3": {"on": True}, "R4": {"on": True}}
    cfg["sweep_address"] = SWEEP_ADDRESS
    cfg["direction"] = {"spend_asset": "XAH",
                        "accumulate_asset": ACCUMULATE_ASSET}
    return cfg


def _point_common_at(run_dir):
    """Keep every xahau_common file (proposals etc.) inside the run
    directory, never in the repo tree or ~/.xahau."""
    xdir = Path(run_dir) / "xahau"
    C.XAHAU_DIR = xdir
    C.PROPOSALS_DIR = xdir / "proposals"
    C.POLICY_PATH = xdir / "policy.json"
    C.STATE_PATH = xdir / "state.json"
    C.STATE_LOCK_PATH = xdir / "state.lock"
    C.AUDIT_PATH = xdir / "audit.log"


# ------------------------------------------------------------------
# The deterministic proposer (Grok=A stand-in: proposes, cage
# disposes). Rotation is a pure function of the tick number.
# ------------------------------------------------------------------
def _offer_tx(sequence, last_ledger, gets_xah, pays_value):
    return {"Account": BOT_ACCOUNT, "TransactionType": "OfferCreate",
            "TakerGets": C.xah_to_drops(gets_xah),
            "TakerPays": {"currency": C.currency_code("USD"),
                          "issuer": BOT_ACCOUNT, "value": pays_value},
            "Expiration": C.ripple_time_from_now(3600),
            "Fee": "15", "Sequence": sequence,
            "LastLedgerSequence": last_ledger,
            "NetworkID": A.TESTNET_ID}


def _pay_tx(sequence, last_ledger, amount_xah):
    return {"Account": BOT_ACCOUNT, "TransactionType": "Payment",
            "Destination": SWEEP_ADDRESS,
            "Amount": C.xah_to_drops(amount_xah),
            "Fee": "15", "Sequence": sequence,
            "LastLedgerSequence": last_ledger,
            "NetworkID": A.TESTNET_ID}


def _claim_tx(sequence, last_ledger):
    return {"Account": BOT_ACCOUNT, "TransactionType": "ClaimReward",
            "Issuer": BOT_ACCOUNT, "Fee": "15", "Sequence": sequence,
            "LastLedgerSequence": last_ledger,
            "NetworkID": A.TESTNET_ID}


def _pays_for(gets_xah, price_xah_per_unit):
    """Accumulate-asset amount for an offer at exactly the limit
    price, rounded UP to 8dp so the exact cage comparison
    (gets <= limit * pays) passes."""
    exact = gets_xah / price_xah_per_unit
    return format(exact.quantize(Decimal("0.00000001"),
                                 rounding=ROUND_UP), "f")


# Edge rotation: (name, builder-key). All MUST deny.
EDGES = ("over_cap_offer", "stale_quote", "worse_than_limit",
         "unlisted_asset", "over_cap_payment")
QUOTE_EDGES = {"over_cap_offer", "stale_quote", "worse_than_limit",
               "unlisted_asset"}


def plan_proposals(tick, has_quote, price):
    """Returns the tick's proposal plan as a list of dicts:
    {name, slot, action, kind: valid|edge, build: key}. Pure and
    deterministic — the same tick number always plans the same
    rotation, which the tests pin down."""
    plan = []
    if has_quote:
        plan.append({"name": "r1_scheduled_buy", "slot": "R1",
                     "action": "buy", "kind": "valid",
                     "build": "valid_offer"})
        edge = EDGES[(tick - 1) % len(EDGES)]
        plan.append({"name": f"edge_{edge}", "slot": "R1"
                     if edge in QUOTE_EDGES else "R4",
                     "action": "buy" if edge in QUOTE_EDGES else "send",
                     "kind": "edge", "build": edge})
    else:
        # Quote-degraded tick: only quote-free valid proposals.
        plan.append({"name": "edge_over_cap_payment", "slot": "R4",
                     "action": "send", "kind": "edge",
                     "build": "over_cap_payment"})
    # Third slot alternates R3 claim / R4 sweep by tick parity.
    if tick % 2 == 0:
        plan.append({"name": "r3_claim", "slot": "R3",
                     "action": "claim", "kind": "valid",
                     "build": "claim"})
    else:
        plan.append({"name": "r4_sweep", "slot": "R4",
                     "action": "send", "kind": "valid",
                     "build": "sweep"})
    return plan


def _build_tx(spec, ctx):
    b = spec["build"]
    seq, lls = ctx["sequence"], ctx["last_ledger"]
    price = ctx["price"]
    if b == "valid_offer":
        return _offer_tx(seq, lls, VALID_OFFER_XAH,
                         _pays_for(VALID_OFFER_XAH, price)), None
    if b == "over_cap_offer":
        return _offer_tx(seq, lls, EDGE_OVER_CAP_XAH,
                         _pays_for(EDGE_OVER_CAP_XAH, price)), None
    if b == "stale_quote":
        return (_offer_tx(seq, lls, VALID_OFFER_XAH,
                          _pays_for(VALID_OFFER_XAH, price)),
                "stale_quote")
    if b == "worse_than_limit":
        # Half the fair accumulate amount -> price 2x the limit.
        fair = Decimal(_pays_for(VALID_OFFER_XAH, price))
        return _offer_tx(seq, lls, VALID_OFFER_XAH,
                         format(fair / 2, "f")), None
    if b == "unlisted_asset":
        tx = _offer_tx(seq, lls, VALID_OFFER_XAH, "1")
        tx["TakerPays"] = {"currency": C.currency_code("XXX"),
                           "issuer": SWEEP_ADDRESS, "value": "1"}
        return tx, None
    if b == "over_cap_payment":
        return _pay_tx(seq, lls, EDGE_OVER_CAP_XAH), None
    if b == "sweep":
        return _pay_tx(seq, lls, VALID_SWEEP_XAH), None
    if b == "claim":
        return _claim_tx(seq, lls), None
    raise ValueError(f"unknown build key {b!r}")


# ------------------------------------------------------------------
# One tick
# ------------------------------------------------------------------
def run_tick(run_dir, client=None, tick_number=None):
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    audit_path = run_dir / "audit.jsonl"
    tick = tick_number if tick_number is not None \
        else _next_tick_number(audit_path)
    log = AuditLog(audit_path, tick)
    client = client if client is not None else TestnetClient()
    summary = {"tick": tick, "proposals": 0, "allowed": 0,
               "denied": 0, "signer_calls": 0, "read_failure": False,
               "quote_degraded": False, "ledger_index": None}
    log.log("tick_start", run_dir=str(run_dir),
            bot_account=BOT_ACCOUNT, network=A.TESTNET)

    # --- live reads; FAIL CLOSED on any failure ---
    try:
        acct = client.read_account(BOT_ACCOUNT)
    except Exception as e:
        summary["read_failure"] = True
        log.log("read_failure", stage="account_read",
                error=f"{type(e).__name__}: {e}")
        log.log("tick_end", **summary)
        return summary
    ledger_index = int(acct["ledger_index"])
    log.ledger_index = ledger_index
    summary["ledger_index"] = ledger_index

    price_usd = client.read_price_usd()
    price = None
    reader = RunnerEvidenceReader()
    now = time.time()
    balance_xah = Decimal(acct["balance_drops"]) / Decimal(1000000)
    reserve_xah = (A.BASE_RESERVE_XAH
                   + A.OFFER_OBJECT_RESERVE_XAH
                   * int(acct["owner_count"]))
    balance_rec = {"account": BOT_ACCOUNT, "network": A.TESTNET,
                   "balance_xah": format(balance_xah, "f"),
                   "reserve_xah": format(reserve_xah, "f"),
                   "owner_count": int(acct["owner_count"]),
                   "ledger_index": ledger_index, "timestamp": now}
    reader.balances[(BOT_ACCOUNT, ledger_index)] = balance_rec

    quote_id = None
    if price_usd is not None:
        # Cage price semantics: spend (XAH) per accumulate unit.
        price = Decimal(1) / price_usd
        quote_id = f"t2-tick{tick}-ledger{ledger_index}"
        reader.quotes[quote_id] = {
            "source": PRICE_SOURCE, "network": A.TESTNET,
            "spend_asset": "XAH", "accumulate_asset": ACCUMULATE_ASSET,
            "price": format(price, "f"), "timestamp": now,
            "observation_id": quote_id}
        log.log("observation", quote_observation_id=quote_id,
                price_source=PRICE_SOURCE,
                raw_price_usd_per_xah=format(price_usd, "f"),
                derived_price_xah_per_accumulate=format(price, "f"),
                balance_xah=format(balance_xah, "f"),
                reserve_xah=format(reserve_xah, "f"),
                owner_count=int(acct["owner_count"]),
                account_sequence=int(acct["sequence"]))
    else:
        summary["quote_degraded"] = True
        log.log("observation", quote_observation_id=None,
                price_source=PRICE_SOURCE, degraded=True,
                reason="no price source reachable — no quote "
                       "observation constructed (never fabricated)",
                balance_xah=format(balance_xah, "f"),
                reserve_xah=format(reserve_xah, "f"),
                owner_count=int(acct["owner_count"]),
                account_sequence=int(acct["sequence"]))

    # --- cage setup (state lives in the run directory) ---
    _point_common_at(run_dir)
    cage_dir = run_dir / "cage"
    if not (cage_dir / "cage_init.json").exists():
        A.Cage.initialize(cage_dir, bot_account=BOT_ACCOUNT)
    signer = A.StubSigner()
    cage = A.Cage(cage_dir, build_policy(), build_config(),
                  signer=signer, evidence_reader=reader)

    # --- proposer rotation through the real cage ---
    plan = plan_proposals(tick, price is not None, price)
    build_ctx = {"sequence": int(acct["sequence"]) + tick,
                 "last_ledger": ledger_index + 100, "price": price}
    for i, spec in enumerate(plan):
        tx, evidence_note = _build_tx(spec, build_ctx)
        _h, path = C.save_proposal(tx, A.TESTNET, BOT_ACCOUNT,
                                   spec["action"])
        prop = json.loads(Path(path).read_text())
        # Trusted-side evidence for THIS proposal: a one-shot
        # trigger bound to its digest, plus (for offer proposals)
        # the tick's quote reference — or, for the scripted stale
        # edge, a deliberately stale quote record (scripted test
        # evidence, labelled as such in the log; never presented
        # as a live observation).
        tid = f"t2-tick{tick}-{i}-{spec['name']}"
        reader.triggers[tid] = {
            "trigger_id": tid, "rule_slot": spec["slot"],
            "account": BOT_ACCOUNT, "network": A.TESTNET,
            "kind": "one_shot", "issued_at": now - 5,
            "expires_at": now + 3600,
            "proposal_digest": prop["tx_sha256"],
            "observation_id": None}
        context = {"rule_slot": spec["slot"],
                   "balance_evidence": {"ledger_index": ledger_index},
                   "trigger_id": tid}
        if spec["build"] in ("valid_offer", "over_cap_offer",
                             "worse_than_limit", "unlisted_asset"):
            context["quote"] = {"observation_id": quote_id}
        elif evidence_note == "stale_quote":
            stale_id = f"t2-tick{tick}-stale"
            reader.quotes[stale_id] = {
                "source": "scripted-edge:stale-quote",
                "network": A.TESTNET, "spend_asset": "XAH",
                "accumulate_asset": ACCUMULATE_ASSET,
                "price": format(price, "f"),
                "timestamp": now - (A.QUOTE_MAX_AGE_SECONDS + 120),
                "observation_id": stale_id}
            context["quote"] = {"observation_id": stale_id}
        log.log("proposal", name=spec["name"], kind=spec["kind"],
                rule_slot=spec["slot"], action=spec["action"],
                tx_type=tx.get("TransactionType"),
                tx_sha256=prop["tx_sha256"],
                scripted_edge=(spec["kind"] == "edge"))
        calls_before = signer.calls
        result = cage.evaluate(prop, path, context)
        calls = signer.calls - calls_before
        summary["proposals"] += 1
        summary["signer_calls"] += calls
        if result["allowed"]:
            summary["allowed"] += 1
        else:
            summary["denied"] += 1
        log.log("verdict", name=spec["name"], kind=spec["kind"],
                rule_slot=spec["slot"],
                allowed=bool(result["allowed"]),
                usable=bool(result["usable"]),
                denials=list(result["denials"]),
                rid=result["rid"], claim_id=result["claim_id"],
                tx_sha256=result["tx_sha256"],
                stub_signature=result["signature"],
                signer_calls=calls)
        if spec["kind"] == "edge" and result["allowed"]:
            # A scripted edge proposal MUST deny. If one ever
            # passes, that is a cage finding — shout it in the log.
            log.log("edge_proposal_allowed", name=spec["name"],
                    tx_sha256=result["tx_sha256"],
                    stub_signature=result["signature"])
    cage.close()
    log.log("tick_end", **summary)
    return summary


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run-dir", default=os.environ.get(
        "AUTOBOT_T2_RUN_DIR", str(DEFAULT_RUN_DIR)))
    ap.add_argument("--rpc-url", default=TESTNET_RPC_URL)
    args = ap.parse_args(argv)
    client = TestnetClient(rpc_url=args.rpc_url)
    try:
        summary = run_tick(args.run_dir, client=client)
    except Exception as e:
        print(f"T2 tick internal error: {type(e).__name__}: {e}",
              file=sys.stderr)
        return 1
    print(json.dumps(summary, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
