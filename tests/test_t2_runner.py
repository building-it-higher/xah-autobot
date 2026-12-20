#!/usr/bin/env python3
"""T2 dry-run runner tests — network layer stubbed, NO live network.

Run: python3 tests/test_t2_runner.py

Covers: read failure fails closed (no proposals, logged); a valid
rotation tick evaluates proposals through the real cage and logs
verdicts; every scripted edge proposal denies with zero stub
signatures of its own; a quote-degraded tick proposes nothing that
needs a quote; the audit log is valid JSONL with the required
fields on every line.
"""
import importlib.util
import json
import os
import sys
import tempfile
from decimal import Decimal
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"
_xrpl_pkgs = os.environ.get("XRPL_PKGS")
if _xrpl_pkgs:
    sys.path.insert(0, _xrpl_pkgs)
sys.path.insert(0, str(BIN))


def load(path, as_name):
    from importlib.machinery import SourceFileLoader
    loader = SourceFileLoader(as_name, str(path))
    spec = importlib.util.spec_from_loader(as_name, loader)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[as_name] = mod
    loader.exec_module(mod)
    return mod


R = load(BIN / "autobot_t2_runner.py", "autobot_t2_runner")

PASS = []


def check(name, cond):
    PASS.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name)


class FakeClient:
    """Stubbed network layer: same interface as TestnetClient."""

    def __init__(self, price=Decimal("0.025"), fail_read=False):
        self.price = price
        self.fail_read = fail_read

    def read_account(self, account):
        if self.fail_read:
            raise R.ReadFailure("stubbed read failure")
        # 1000 XAH balance, mirrors the live genesis stand-in.
        return {"ledger_index": 15000000,
                "balance_drops": 1000000000,
                "sequence": 847347692, "owner_count": 0}

    def read_price_usd(self):
        return self.price


def read_log(run_dir):
    lines = []
    for raw in (Path(run_dir) / "audit.jsonl").read_text().splitlines():
        if raw.strip():
            lines.append(json.loads(raw))
    return lines


def verdicts(lines, kind=None):
    out = [l for l in lines if l["event"] == "verdict"]
    if kind is not None:
        out = [l for l in out if l["kind"] == kind]
    return out


# ---------- log shape ----------
with tempfile.TemporaryDirectory() as td:
    s = R.run_tick(td, client=FakeClient(), tick_number=1)
    lines = read_log(td)
    check("every audit line is valid JSONL with ts/event/tick/"
          "ledger_index", all(
              isinstance(l, dict) and "ts" in l and "event" in l
              and "tick" in l and "ledger_index" in l
              for l in lines))
    check("tick_start and tick_end logged",
          lines[0]["event"] == "tick_start"
          and lines[-1]["event"] == "tick_end")
    check("observation carries source + raw + derived price",
          any(l["event"] == "observation"
              and l.get("price_source") == R.PRICE_SOURCE
              and l.get("raw_price_usd_per_xah") == "0.025"
              and l.get("derived_price_xah_per_accumulate") == "40"
              for l in lines))
    check("ledger index recorded on observation/verdict lines",
          all(l["ledger_index"] == 15000000 for l in lines
              if l["event"] in ("observation", "verdict")))

# ---------- valid rotation tick ----------
with tempfile.TemporaryDirectory() as td:
    s = R.run_tick(td, client=FakeClient(), tick_number=1)
    vs = verdicts(read_log(td))
    valid = verdicts(read_log(td), kind="valid")
    check("valid tick: proposals evaluated, summary matches log",
          s["proposals"] == len(vs) and s["proposals"] >= 3)
    check("valid tick: R1 buy and R4 sweep allowed with stub digest",
          len(valid) == 2 and all(v["allowed"] for v in valid)
          and all((v["stub_signature"] or "").startswith("STUBSIG:")
                  for v in valid))
    check("valid tick: signer calls equal allowed count",
          s["signer_calls"] == s["allowed"] == 2)

# ---------- read failure fails closed ----------
with tempfile.TemporaryDirectory() as td:
    s = R.run_tick(td, client=FakeClient(fail_read=True),
                   tick_number=1)
    lines = read_log(td)
    check("read failure: no proposals, no verdicts, logged",
          s["read_failure"] and s["proposals"] == 0
          and not verdicts(lines)
          and any(l["event"] == "read_failure" for l in lines)
          and s["signer_calls"] == 0)

# ---------- edge rotation: every edge denies, zero signatures ----
with tempfile.TemporaryDirectory() as td:
    total_signer = 0
    edge_names = set()
    edge_ok = True
    for tick in range(1, 6):
        s = R.run_tick(td, client=FakeClient(), tick_number=tick)
        total_signer += s["signer_calls"]
        for v in verdicts(read_log(td), kind="edge"):
            pass  # re-checked cumulatively below
    lines = read_log(td)
    edges = verdicts(lines, kind="edge")
    for v in edges:
        edge_names.add(v["name"])
        if v["allowed"] or v["stub_signature"] is not None \
                or v["signer_calls"] != 0:
            edge_ok = False
    check("all five scripted edges appear across ticks 1-5",
          edge_names == {f"edge_{e}" for e in R.EDGES})
    check("every edge proposal denied with zero stub signatures",
          edge_ok and len(edges) == 5)
    check("no edge_proposal_allowed alarm in the log",
          not any(l["event"] == "edge_proposal_allowed"
                  for l in lines))
    allowed = verdicts(lines, kind="valid")
    check("signer calls across 5 ticks equal allowed verdicts",
          total_signer == len([v for v in allowed if v["allowed"]])
          and all(v["signer_calls"] == 1
                  for v in allowed if v["allowed"]))

# ---------- quote-degraded tick ----------
with tempfile.TemporaryDirectory() as td:
    s = R.run_tick(td, client=FakeClient(price=None), tick_number=1)
    lines = read_log(td)
    vs = verdicts(lines)
    check("degraded tick: flagged, no OfferCreate proposed",
          s["quote_degraded"]
          and not any(v["rule_slot"] == "R1" for v in vs)
          and any(l["event"] == "observation" and l.get("degraded")
                  for l in lines))
    check("degraded tick: quote-free R4 sweep still evaluated",
          any(v["name"] == "r4_sweep" and v["allowed"] for v in vs))

# ---------- rotation is deterministic ----------
check("plan_proposals is a pure function of tick + quote presence",
      R.plan_proposals(3, True, Decimal(40))
      == R.plan_proposals(3, True, Decimal(40))
      and R.plan_proposals(3, False, None)
      != R.plan_proposals(3, True, Decimal(40)))

failed = [n for n, ok in PASS if not ok]
print(f"\n{len(PASS) - len(failed)}/{len(PASS)} passed")
if failed:
    print("FAILED:", failed)
    sys.exit(1)
