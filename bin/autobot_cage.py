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
  Issued amounts must be ledger-representable before comparison
  (superseded by the fix-round-3 wire-format rule below). Spend
  accounting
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

Fix-round-3 design points (SOL REVISE on 8b6d0d7; F7 was closed and
is not reopened):
- F1: triggers are validity-windowed and bound on the trusted side
  — one-shot triggers bind the exact proposal digest and are
  consumed by a successful claim; recurring triggers bind the
  specific evidence observation for the decision. The transaction
  is deep-copied into a private snapshot immediately after envelope
  verification; every check, the claim, and the signer input use
  the snapshot only, the signer receives its own copy, and its
  returned token must equal "STUBSIG:" + the snapshot digest — a
  mismatch is an uncertain outcome (claim retained unresolved).
- F2: claims record their owner (pid + per-instance owner token).
  `claimed`/`active` claims whose owner token is not the live
  instance's are abandoned and operator-reconcilable; claims owned
  by the live instance stay fenced. The claim journal's first
  durable write carries a cage-generated intent id + the tx digest;
  recovery at each write boundary is idempotent: claim landed ->
  clear journal (never release a live claim's reservation);
  reservation bound but no claim -> adopt it as an unresolved
  claim; neither -> clear safely. fsync of files AND directories
  raises on error; after the inherited tracker reserves, the cage
  fsyncs the tracker state file itself — a sync failure is a
  persistence failure.
- F3: Alfred's ruling on SOL's either/or, taken under Mike's green
  light: SYNCHRONIZE the handoff — do NOT adopt the
  irrevocable-permit reading. The cage lock is held continuously
  from the final kill re-check + `active` transition through the
  signer invocation and result verification, so a kill recorded
  before the call prevents it and a kill attempted during the call
  takes effect only after it completes. engage_kill reports success
  only on evidence (a write route actually persisted); total write
  failure raises and records kill_failed, never kill_engaged.
- F4: a pending offer's owner-reserve commitment is released only
  on reflection EVIDENCE: the trusted balance record carries the
  account root's owner_count, and reflection requires a later
  ledger index whose owner_count covers the claim's recorded
  owner_count_at_decision plus its offer objects — or resolution
  of the claim. Index order alone proves nothing.
- F5: issued amounts are validated against the wire format on the
  UNROUNDED value (mantissa in [10^15, 10^16-1], exponent in
  [-96, 80], via exact as_tuple manipulation — no normalize()).
- F6: limit-table entries that normalize to the same canonical
  asset collide to the MINIMUM value per field, in either table,
  regardless of order.

Fix-round-4 design points (SOL REVISE on 1bf803b; F5, F6, F7 were
closed and are not reopened):
- F1: one-shot consumption is RE-CHECKED under the claim lock and
  committed in the SAME durable write as the claim — the claims
  document carries consumed_triggers, so claim and consumption
  are one transaction and can never diverge. The journal intent
  records trigger_id + trigger kind, and journal adoption commits
  consumption with the adopted claim (an intent cleared because
  no reservation ever happened consumes nothing). Recurring
  triggers have their bound observation RESOLVED and verified
  through the trusted reader for every transaction type, not
  only OfferCreate (freshness + network/book binding here;
  OfferCreate adds its price checks on top).
- F2: a DURABLE OWNERSHIP FENCE replaces token comparison. Each
  instance holds an exclusive flock on owner-<token>.lock for its
  whole lifetime; reconciliation of a claimed/active claim must
  prove the owner's flock is free (see _owner_is_dead for the
  exact rule, including the pid signal). The journal intent now
  snapshots the tracker reservation ids that pre-date it
  (pre_existing_rids): recovery identifies the intent's
  reservation by exact set difference — one new rid adopts, zero
  clears, more blocks — and the claim-landed branch clears only
  when claim id, reservation id, and the reservation's actual
  existence in the tracker all agree. Kill abort and cleanup use
  the same claim-id/rid/status/owner checks, and recovery and
  release writes get the same fsync discipline as the claim path.
- F3: the KILL marker fallback route is now a DURABLE write (temp
  file + file fsync + atomic rename + directory fsync);
  engage_kill reports engaged from the marker route only when
  that durable write completed.
- F4: aggregate owner_count crediting is REMOVED — an
  owner-count increase alone releases nothing. A claim's reserve
  commitment releases only on per-claim proof: (i) a trusted
  outcome record bound to the exact claim id + tx digest with a
  terminal result that cannot create the offer, linked to the
  claim by record_outcome; or (ii) a trusted offer record
  identifying the claimed offer itself (claim id + digest +
  account + offer sequence) at a ledger index the current
  balance view has reached.

Fix-round-5 design points (SOL REVISE on 51ec768; F3, F5, F6, F7
were closed and are not reopened):
- F1: the proposal CONTEXT is snapshotted (deep copy, frozen) at
  the start of evaluation, exactly like the transaction: every
  reference is read from the snapshot only, and NO evaluation
  code path reads the caller's original context object after the
  snapshot. The trigger record and quote record VALIDATED during
  resolution are carried through the claim in local state — the
  claim consumes the trigger id FROM THE VALIDATED RECORD, and
  the OfferCreate price check prices against THE QUOTE RECORD
  ALREADY VALIDATED (for a recurring trigger, the very record
  its bound observation resolved to), never a reference re-read
  from caller context.
- F2: close() FENCES the instance. A closing/closed state plus an
  in-flight work counter (guarded by a condition) make every
  public work entry point (evaluate, record_outcome,
  reconcile_claim, reconcile_journal) refuse new work once close
  begins; close() sets closing, DRAINS in-flight work to zero,
  and only then releases the ownership flock. (engage_kill is
  deliberately NOT work-gated: the emergency stop must remain
  available on a closing instance, and evaluation paths call it
  internally.) reconcile_claim now REQUIRES a caller-supplied
  expected_status that must EQUAL the claim's current status
  exactly — set-membership acceptance is removed. Journal
  recovery matches claims BY THE INTENT'S CLAIM_ID (claim ids
  are intent-born: the journal intent carries the claim id it
  will become): an earlier claim for the same digest with a
  DIFFERENT claim id (a released prior attempt) is not the
  current intent's claim — recovery ignores it and proceeds on
  the intent's own reservation evidence; a different-id claim in
  a live status still blocks (fail closed).
- F4: the approved offer identity is persisted on the claim at
  claim time (expected_offer_sequence, from the snapshot tx's
  Sequence). Offer evidence releases a commitment ONLY when the
  trusted record matches claim id + digest + bot account + the
  EXACT stored sequence, at a positive ledger index no later
  than the balance view's, on the configured testnet network.
  record_outcome reads the outcome verifier EXACTLY ONCE and
  uses that single snapshot for the binding check, the release
  decision, and the streak/kill verdict. The reserve release and
  the processed-outcome receipt are ONE atomic write: processed
  outcome ids live in the SAME claims document as the release
  record, written in a single claims-document transaction BEFORE
  the streak/state update — no ordering marks an outcome
  processed without its release persisted, and a retry after a
  failed second write applies the release exactly once. The
  persisted release record is validated FIELD BY FIELD on load;
  a malformed record is a state problem (load refuses), never
  release evidence, and the floor re-checks it strictly.

Fix-round-6 design points (SOL REVISE on a3dbe08; F4 is the only
open finding — F1, F2, F3, F5, F6, F7 were closed and are not
reopened):
- F4 outcome ordering: record_outcome is now a RECOVERABLE
  OUTCOME TRANSACTION. Before either commit it durably writes an
  outcome intent (outcome_journal.json) carrying the full
  verified outcome snapshot — outcome_id, claim_id, tx digest,
  terminal result, success flag, the release decision, and the
  ABSOLUTE post-outcome values streak_after / kill_after /
  kill_reason_after, so replay is idempotent. It then applies the
  claims-document write (release + receipt) and the state write
  (streak/kill + the outcome id recorded in the state's
  applied_outcomes set), and clears the intent. RECOVERY BEFORE
  AUTHORIZATION: at cage load and as the first step of every
  evaluation (under the lock, before any check that can
  authorize), a pending intent is completed from its snapshot —
  whichever writes are not yet reflected are applied, the intent
  is cleared, and the outcome is applied EXACTLY ONCE (re-running
  recovery is a no-op). Evaluation never proceeds past that step
  with a pending unrecovered outcome: a third validated failure
  interrupted between the two commits can no longer leave the
  next evaluation seeing two failures with released headroom.
- F4 stored proof binding: the persisted release record now
  carries claim_id and tx_sha256 (written from the claim it
  belongs to), and processed_outcomes entries are RECEIPT
  RECORDS — outcome_id + claim_id + tx_sha256 + result — not bare
  ids. A release counts ONLY when (a) the record validates field
  by field, (b) its claim_id equals the containing claim's id and
  its tx_sha256 equals the claim's digest (the claims loader
  refuses a mismatch as a state problem), and (c) a receipt
  exists for its outcome_id whose claim_id + digest + result
  match the same claim (enforced in the floor). An unreceipted
  release, or one carried onto another claim, releases nothing.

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
import threading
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
    """Wire-format validation for issued amounts (F5, fix round 3):
    the UNROUNDED value must be expressible as mantissa x 10^exponent
    with an integer mantissa in [10^15, 10^16 - 1] (or the value is
    exactly zero) and an exponent in [-96, 80] — the Xahau/XRPL IOU
    wire bounds (documented nonzero minimum 1000000000000000e-96).
    The coefficient/exponent are taken from Decimal.as_tuple() on
    the exact input: NO normalize() and NO context arithmetic runs
    before validation, and trailing zeros are stripped by exact
    tuple manipulation, so a value needing >16 significant digits is
    invalid even if rounding would bring it into range."""
    if d is None or not d.is_finite() or d < 0:
        return False
    if d == 0:
        return True
    _sign, digits, exp = d.as_tuple()
    digits = list(digits)
    while digits and digits[-1] == 0:
        digits.pop()
        exp += 1
    if not digits:
        return True  # was zero with a large exponent
    if len(digits) > 16:
        return False
    n = len(digits)
    mantissa = int("".join(str(x) for x in digits)) * 10 ** (16 - n)
    exponent = exp - (16 - n)
    return 10 ** 15 <= mantissa <= 10 ** 16 - 1 and \
        -96 <= exponent <= 80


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


def _is_digest(value):
    """A transaction digest: a 64-char hex string."""
    return isinstance(value, str) and len(value) == 64 and \
        all(c in "0123456789abcdefABCDEF" for c in value)


def _valid_release_record(rec):
    """Field-by-field validation of a persisted reserve-release
    record (F4, fix rounds 5-6): exactly the shape record_outcome
    writes — kind 'outcome', a non-empty outcome_id string, a
    terminal no-offer result from the allowed set, AND (fix round
    6) the claim binding the round-5 record lacked: claim_id (a
    non-empty string) and tx_sha256 (a 64-hex digest), written
    from the claim the release belongs to. Anything else is NOT
    release evidence: the claims loader refuses it as a state
    problem and the floor treats it as not released. Shape alone
    is still not sufficient — the loader also requires the
    binding to agree with the containing claim, and the floor
    requires a matching processed-outcome receipt."""
    return isinstance(rec, dict) \
        and rec.get("kind") == "outcome" \
        and isinstance(rec.get("outcome_id"), str) \
        and bool(rec.get("outcome_id")) \
        and rec.get("result") in ("validated_failure", "cancelled",
                                  "rejected") \
        and isinstance(rec.get("claim_id"), str) \
        and bool(rec.get("claim_id")) \
        and _is_digest(rec.get("tx_sha256"))


def _valid_receipt_record(rec):
    """Field-by-field validation of a processed-outcome RECEIPT
    record (F4, fix round 6): outcome_id (non-empty string),
    claim_id (non-empty string or None for an unbound outcome),
    tx_sha256 (64-hex digest or None), and result (one of the
    outcome result strings). Receipts are records, not bare ids,
    so a release can be matched to the exact claim + outcome that
    produced it."""
    if not isinstance(rec, dict):
        return False
    if not isinstance(rec.get("outcome_id"), str) or \
            not rec.get("outcome_id"):
        return False
    cid = rec.get("claim_id")
    if cid is not None and (not isinstance(cid, str) or not cid):
        return False
    dig = rec.get("tx_sha256")
    if dig is not None and not _is_digest(dig):
        return False
    if rec.get("result") not in (
            "success", "failure", "validated_failure", "cancelled",
            "rejected"):
        return False
    return True


def _receipt_records(raw):
    """Normalize a processed_outcomes list to receipt RECORDS
    (F4, fix round 6). Legacy bare-id strings (written by fix
    round 5) normalize to a receipt carrying only the outcome_id
    — such a receipt can never satisfy the floor's claim/digest
    match, so a legacy release without a bound receipt releases
    nothing (fail closed). Non-list input yields []."""
    out = []
    if not isinstance(raw, list):
        return out
    for entry in raw:
        if isinstance(entry, str):
            out.append({"outcome_id": entry, "claim_id": None,
                        "tx_sha256": None, "result": None})
        elif isinstance(entry, dict):
            out.append(entry)
    return out


def _find_receipt(receipts, outcome_id):
    """The receipt record for an outcome id, or None."""
    for rec in _receipt_records(receipts):
        if rec.get("outcome_id") == outcome_id:
            return rec
    return None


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
      get_balance(account, ledger_index),
      get_quote(observation_id), and get_offer(claim_id) methods
      returning record dicts (or None). Records are resolved
      OUTSIDE the proposal path.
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
        # F2: per-instance owner identity. Claims made by this
        # instance carry this token + pid.
        self._instance_token = uuid.uuid4().hex
        # F2 (fix round 5): close() fencing. _closing/_closed plus
        # an in-flight work counter guarded by a condition: once
        # close begins, public work entry points refuse new work,
        # and close() drains in-flight work to zero BEFORE it
        # releases the ownership flock below.
        self._closing = False
        self._closed = False
        self._inflight = 0
        self._work_cond = threading.Condition()
        # F2 (fix round 4): DURABLE OWNERSHIP FENCE. This instance
        # holds an exclusive flock on owner-<token>.lock for its
        # whole lifetime (released by close() or by the OS on
        # process death). A different instance token alone is NOT
        # proof of death — reconciliation of claimed/active claims
        # must prove the owner's flock is free (_owner_is_dead).
        self.owner_path = self.data_dir / \
            f"owner-{self._instance_token}.lock"
        self._owner_fd = open(self.owner_path, "a+")
        fcntl.flock(self._owner_fd, fcntl.LOCK_EX)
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
        self.outcome_journal_path = self.data_dir / \
            "outcome_journal.json"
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
        # F4 (fix round 6): RECOVERY BEFORE AUTHORIZATION, at
        # load — a pending outcome intent (an outcome transaction
        # interrupted between its commits) is completed from its
        # snapshot before this instance can authorize anything.
        # A failure here is NOT swallowed into a usable cage:
        # evaluation re-attempts the same recovery as its first
        # step and blocks while it cannot complete.
        try:
            if self._outcome_intent_pending() is not None:
                with self._locked():
                    self._recover_outcome_locked()
        except Exception:
            pass

    # ---------- F2 (fix round 5): close fencing + work drain ----------

    def _enter_work(self):
        """Register one unit of in-flight work. Returns False when
        the instance is closing/closed — new work is refused — so
        close() can drain in-flight work before releasing the
        ownership fence."""
        with self._work_cond:
            if self._closing or self._closed:
                return False
            self._inflight += 1
            return True

    def _exit_work(self):
        with self._work_cond:
            self._inflight -= 1
            self._work_cond.notify_all()

    def close(self):
        """Fence this instance and release its ownership fence
        (F2). Fix round 5: close() first sets the closing state —
        from that moment every public work entry point refuses
        new work — then DRAINS: it waits until the in-flight work
        counter reaches zero, and only then releases the
        ownership flock. A closing instance therefore never
        exposes an in-progress claim to another instance's
        reconciliation during an unlocked interval, and a closed
        instance can never evaluate or create claims under its
        (now unlocked) token. Process death releases the flock
        via the OS even without close(); close() is the
        deterministic in-process form."""
        cond = getattr(self, "_work_cond", None)
        if cond is not None:
            with cond:
                if self._closed:
                    return
                self._closing = True
                while self._inflight > 0:
                    cond.wait()
                self._closed = True
        fd = getattr(self, "_owner_fd", None)
        if fd is not None:
            self._owner_fd = None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                fd.close()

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
                  "quote": "get_quote", "offer": "get_offer"}[kind]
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

    def _owner_is_dead(self, owner_token, owner_pid):
        """Prove a claim's owner is gone (F2, fix round 4). The
        FLOCK is decisive: a live Cage instance holds the flock on
        owner-<token>.lock from construction until close()/death,
        so if a fresh open can take that flock non-blocking, no
        live instance owns the token. The exact rule:
        - flock held -> owner ALIVE, refuse (this covers the
          pid-alive + flock-held case: both signals agree);
        - flock free -> owner DEAD, proceed. The recorded pid is
          checked as a corroborating signal only: pid alive + flock
          free means pid reuse or a same-process sibling — never a
          live owner of THIS token, because a live owner would be
          holding the flock — so the flock governs;
        - no recorded owner token -> death can never be proven
          (fail closed)."""
        if not isinstance(owner_token, str) or not owner_token:
            return False
        pid_alive = False
        if _is_int(owner_pid) and owner_pid > 0:
            try:
                os.kill(owner_pid, 0)
                pid_alive = True
            except PermissionError:
                pid_alive = True
            except OSError:
                pid_alive = False
        path = self.data_dir / f"owner-{owner_token}.lock"
        try:
            fd = open(path, "a+")
        except OSError:
            return False
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                return False  # flock held: owner alive
            fcntl.flock(fd, fcntl.LOCK_UN)
            return True  # flock free: owner dead (pid signal noted)
        finally:
            fd.close()

    def _verified_outcome_record(self, outcome_id):
        """Resolve the RAW verdict through the trusted outcome
        verifier (bool, string, or dict), or None when there is no
        verifier or it cannot resolve the id."""
        v = self.outcome_verifier
        if v is None:
            return None
        try:
            if callable(v):
                return v(outcome_id)
            if hasattr(v, "get_outcome"):
                return v.get_outcome(outcome_id)
        except Exception:
            return None
        return None

    @staticmethod
    def _outcome_from_record(verdict):
        """Map ONE raw verifier record to True (success), False
        (failure), or None (unverifiable). Dict verdicts (fix
        round 4) map their 'result': success -> True; failure /
        validated_failure / cancelled / rejected -> False."""
        if isinstance(verdict, bool):
            return verdict
        if isinstance(verdict, str) and verdict.lower() in (
                "success", "failure"):
            return verdict.lower() == "success"
        if isinstance(verdict, dict):
            result = verdict.get("result")
            if isinstance(result, str):
                r = result.lower()
                if r == "success":
                    return True
                if r in ("failure", "validated_failure", "cancelled",
                         "rejected"):
                    return False
        return None

    def _verified_outcome(self, outcome_id):
        """Resolve a validated outcome through the trusted outcome
        verifier. Returns True (success), False (failure), or None
        (unverifiable — caller-supplied verdicts are never read)."""
        return self._outcome_from_record(
            self._verified_outcome_record(outcome_id))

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
                    if canon is None or not _is_dictlike(lim):
                        continue
                    # F6 (fix round 3): entries whose spellings
                    # normalize to the SAME canonical asset collide
                    # — resolve the collision to the MINIMUM
                    # (strictest) value per field, deterministically,
                    # regardless of table order. Last-wins would let
                    # a tighter limit silently disappear.
                    cur = table.setdefault(canon, {})
                    for field in ("per_tx", "per_day"):
                        v = _dec(lim.get(field))
                        if v is not None and \
                                (field not in cur or v < cur[field]):
                            cur[field] = v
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
        """fsync a directory. Sync errors are FAILURES (F2, fix
        round 3): a durability step that did not happen must surface
        as failed persistence, never be suppressed."""
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @classmethod
    def _fsync_path(cls, path):
        """fsync a file AND its containing directory, raising on any
        error (F2): used to make writes by the inherited tracker
        (whose writer does not sync) durable cage-side."""
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        cls._fsync_dir(Path(path).parent)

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

    @classmethod
    def _durable_marker_write(cls, path, obj):
        """Durable small-file write (F3, fix round 4): temp file in
        the same directory, file fsync, atomic rename, directory
        fsync — the same discipline as _atomic_write_json, used
        for the KILL marker so an `engaged` report from the marker
        route never rests on an unsynced plain write."""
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
                {"schema_version": SCHEMA_VERSION, "claims": {},
                 "consumed_triggers": [], "processed_outcomes": []})
            cls._atomic_write_json(
                d / "cage_state.json",
                {"schema_version": SCHEMA_VERSION, "failure_streak": 0,
                 "killed": False, "kill_reason": None, "outcomes": [],
                 "applied_outcomes": [], "consumed_triggers": [],
                 "outcome_seq": 0})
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
        applied = st.get("applied_outcomes")
        if applied is not None and (
                not isinstance(applied, list)
                or not all(isinstance(o, str) for o in applied)):
            return None, "cage state applied_outcomes is malformed " \
                         "— refusing"
        consumed = st.get("consumed_triggers")
        if consumed is not None and (
                not isinstance(consumed, list)
                or not all(isinstance(t, str) for t in consumed)):
            return None, "cage state consumed_triggers is malformed " \
                         "— refusing"
        # outcome_seq (F4, fix round 8): the count of outcomes
        # applied to this state — the ordering clock for outcome
        # replay. A state written before fix round 8 has no field;
        # normalize it to 0 (no sequenced outcomes) rather than
        # refusing. A present-but-malformed value refuses.
        seq = st.get("outcome_seq")
        if seq is None:
            st["outcome_seq"] = 0
        elif not _is_int(seq) or seq < 0:
            return None, "cage state outcome_seq is not a " \
                         "non-negative integer — refusing"
        return st, None

    def _load_claims_doc(self):
        """Strict claims-DOCUMENT load: the claims plus the
        consumed one-shot trigger ids, which live in the SAME
        document (F1, fix round 4) so a claim and its trigger
        consumption are committed in one durable write and can
        never diverge. Returns (doc, error)."""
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
        consumed = doc.get("consumed_triggers")
        if consumed is not None and (
                not isinstance(consumed, list)
                or not all(isinstance(t, str) for t in consumed)):
            return None, "claims file consumed_triggers is " \
                         "malformed — refusing"
        processed = doc.get("processed_outcomes")
        if processed is not None and (
                not isinstance(processed, list)
                or not all(isinstance(o, str)
                           or _valid_receipt_record(o)
                           for o in processed)):
            return None, "claims file processed_outcomes is " \
                         "malformed — refusing"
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
            # Fix-round-3 optional fields: validated when present.
            oc = claim.get("owner_count_at_decision")
            if oc is not None and (not _is_int(oc) or oc < 0):
                return None, "claims file claim has a malformed " \
                             "owner count — refusing"
            oo = claim.get("offer_objects")
            if oo is not None and (not _is_int(oo) or oo < 0):
                return None, "claims file claim has a malformed " \
                             "offer object count — refusing"
            # F4 (fix round 5): the approved offer identity
            # persisted at claim time, validated when present.
            eos = claim.get("expected_offer_sequence")
            if eos is not None and (not _is_int(eos) or eos < 0):
                return None, "claims file claim has a malformed " \
                             "expected offer sequence — refusing"
            opid = claim.get("owner_pid")
            if opid is not None and not _is_int(opid):
                return None, "claims file claim has a malformed " \
                             "owner pid — refusing"
            for opt in ("handoff_token", "signature", "rule_slot",
                        "owner_token", "trigger_id"):
                if claim.get(opt) is not None and \
                        not isinstance(claim.get(opt), str):
                    return None, f"claims file claim has a malformed " \
                                 f"{opt} — refusing"
            # F4 (fix round 5): the persisted release record is
            # validated FIELD BY FIELD — a malformed record is a
            # state problem (this load refuses), never release
            # evidence the floor could act on.
            if claim.get("reserve_released_by") is not None and \
                    not _valid_release_record(
                        claim.get("reserve_released_by")):
                return None, "claims file claim has a malformed " \
                             "reserve release record — refusing"
            # F4 (fix round 6): the release record's binding must
            # AGREE with the claim that carries it — its claim_id
            # must equal the containing claim's id and its
            # tx_sha256 must equal the claim's digest key. A
            # release carried onto another claim is a state
            # problem (this load refuses), never release evidence.
            rel = claim.get("reserve_released_by")
            if rel is not None and (
                    rel.get("claim_id") != claim.get("claim_id")
                    or rel.get("tx_sha256") != digest):
                return None, "claims file claim has a reserve " \
                             "release record bound to a different " \
                             "claim — refusing"
        return doc, None

    def _load_claims(self):
        """Strict claims-store load. Returns (claims_dict, error)."""
        doc, err = self._load_claims_doc()
        if err:
            return None, err
        return doc["claims"], None

    def _save_claims(self, claims, consumed=None, processed=None):
        """Persist the claims document. consumed_triggers lives in
        the SAME document (F1, fix round 4): a claim and its
        one-shot trigger consumption are one durable write.
        processed_outcomes lives here too (F4, fix round 5): a
        claim's reserve release and the receipt marking its
        outcome processed are one durable write. Fix round 6:
        processed entries are receipt RECORDS (see
        _valid_receipt_record); preserved entries are normalized
        to records on every write. When a list is None, the
        on-disk list is preserved (callers hold the cage lock, so
        the read-modify-write is safe)."""
        if consumed is None or processed is None:
            doc, err = self._load_claims_doc()
            if consumed is None:
                consumed = []
                if not err and isinstance(
                        doc.get("consumed_triggers"), list):
                    consumed = list(doc["consumed_triggers"])
            if processed is None:
                processed = []
                if not err and isinstance(
                        doc.get("processed_outcomes"), list):
                    processed = _receipt_records(
                        doc["processed_outcomes"])
        self._atomic_write_json(
            self.claims_path,
            {"schema_version": SCHEMA_VERSION, "claims": claims,
             "consumed_triggers": list(consumed),
             "processed_outcomes": list(processed)})

    def _consumed_triggers(self):
        """Consumed one-shot trigger ids (F1, fix round 4): the
        authoritative record is the claims document (written with
        the claim); the legacy cage-state list (fix round 3) is
        honored as a union for state written by older code."""
        out = set()
        doc, err = self._load_claims_doc()
        if not err and isinstance(doc.get("consumed_triggers"),
                                  list):
            out.update(doc["consumed_triggers"])
        st, serr = self._load_cage_state()
        if not serr and isinstance(st.get("consumed_triggers"),
                                   list):
            out.update(st["consumed_triggers"])
        return out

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
        under the cage lock in one durable state write. F3 (fix
        round 3): a kill is reported engaged ONLY on evidence — at
        least one write route (KILL file or state flag) must have
        actually persisted. If both fail, this raises OSError and
        records kill_failed; it never emits kill_engaged."""
        persisted = False
        marker = {"reason": reason, "ts": int(time.time())}
        try:
            with self._locked():
                st, err = self._load_cage_state()
                try:
                    # F3 (fix round 4): the marker route is a
                    # DURABLE write (fsync + rename + dir fsync);
                    # only its completion counts as evidence.
                    self._durable_marker_write(self.kill_path, marker)
                    persisted = True
                except OSError:
                    pass  # the state flag route may still engage it
                if st is not None:
                    st["killed"] = True
                    st["kill_reason"] = reason
                    try:
                        self._atomic_write_json(self.state_path, st)
                        persisted = True
                    except OSError:
                        pass
        except OSError:
            try:
                self._durable_marker_write(self.kill_path, marker)
                persisted = True
            except OSError:
                pass
        if not persisted:
            self._audit({"event": "kill_failed", "reason": reason})
            raise OSError(
                "kill switch could not be persisted by any route "
                "— kill NOT engaged (F3)")
        self._audit({"event": "kill_engaged", "reason": reason})
        return True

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

    # ---------- outcome journal (F4, fix round 6) ----------

    def _outcome_intent_pending(self):
        """A leftover outcome intent means an outcome transaction
        was interrupted between its commits. Returns the intent
        dict or None. Malformed intent content also blocks (fail
        closed), mirroring the claim journal."""
        try:
            raw = self.outcome_journal_path.read_text()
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
        return {"status": "intent", "error": "malformed outcome "
                                             "journal"}

    def _outcome_journal_write(self, intent):
        self._atomic_write_json(self.outcome_journal_path, intent)

    def _outcome_journal_clear(self):
        try:
            self.outcome_journal_path.unlink()
        except FileNotFoundError:
            pass
        self._fsync_dir(self.data_dir)

    @staticmethod
    def _valid_outcome_intent(intent):
        """Field-by-field validation of an outcome intent (F4,
        fix round 6): the full verified outcome snapshot —
        outcome_id, claim_id + tx_sha256 (both None for an
        unbound outcome), terminal result string, success flag,
        release decision, and the ABSOLUTE post-outcome values
        streak_after (non-negative int), kill_after (bool), and
        kill_reason_after (string or None). Absolute values make
        replay idempotent. Fix round 8 adds base_seq (a
        non-negative int): the state's outcome_seq at journal
        time — the count of outcomes applied BEFORE this one —
        which orders this intent against the state it replays
        over. An intent without a valid base_seq is refused
        (fail closed)."""
        if not isinstance(intent, dict) or \
                intent.get("status") != "intent" or \
                intent.get("kind") != "outcome":
            return False
        if not isinstance(intent.get("outcome_id"), str) or \
                not intent.get("outcome_id"):
            return False
        cid = intent.get("claim_id")
        if cid is not None and (not isinstance(cid, str) or not cid):
            return False
        dig = intent.get("tx_sha256")
        if dig is not None and not _is_digest(dig):
            return False
        if (cid is None) != (dig is None):
            return False
        if intent.get("result") not in (
                "success", "failure", "validated_failure",
                "cancelled", "rejected"):
            return False
        if not _is_bool(intent.get("success")) or \
                not _is_bool(intent.get("release")) or \
                not _is_bool(intent.get("kill_after")):
            return False
        if not _is_int(intent.get("streak_after")) or \
                intent["streak_after"] < 0:
            return False
        if not _is_int(intent.get("base_seq")) or \
                intent["base_seq"] < 0:
            return False
        reason = intent.get("kill_reason_after")
        if reason is not None and not isinstance(reason, str):
            return False
        return True

    def _apply_outcome_intent_locked(self, intent, replay=False):
        """Apply ONE outcome intent (caller holds the cage lock):
        whichever of the claims-document write (release +
        receipt) and the state write (streak/kill + applied set)
        is not yet reflected is applied from the snapshot, then
        the intent is cleared. Returns ("applied", state) or
        ("blocked", None). Idempotent: when both writes are
        already reflected, only the clear happens — the outcome
        is applied EXACTLY ONCE.

        The immediate apply inside record_outcome (replay=False)
        uses the intent's absolute post-outcome values: the
        intent was computed from the state loaded under this
        same lock hold, so nothing newer exists. RECOVERY
        (replay=True) treats the two state effects differently
        (F4, fix rounds 7-8):
        - KILL is monotonic (fix round 7): replay never clears
          a kill engaged after the intent was journaled, and
          never replaces its reason.
        - The STREAK is ordered by outcome_seq (fix round 8):
          the state carries outcome_seq, the count of outcomes
          applied, and each intent carries base_seq, the
          outcome_seq at journal time. When the state's
          outcome_seq still equals the intent's base_seq, no
          newer outcome has been applied since journaling, so
          the intent's streak_after applies ABSOLUTELY — in
          particular a journaled SUCCESS resets the streak to
          0, exactly as its immediate apply would have (round 7
          took max() here and permanently lost an interrupted
          success's reset). When outcome_seq has moved past
          base_seq, a genuinely newer outcome is the latest
          word on the streak: a stale success reset is NOT
          applied, a failure keeps the round-7 max rule, and
          the ordering anomaly is written to the audit log.
        Either way the outcome is marked applied and outcome_seq
        increments exactly once, in the same state write."""
        if not self._valid_outcome_intent(intent):
            return "blocked", None
        oid = intent["outcome_id"]
        # --- claims side (bound outcomes only) ---
        if intent["claim_id"] is not None:
            doc, err = self._load_claims_doc()
            if err:
                return "blocked", None
            claim = doc["claims"].get(intent["tx_sha256"])
            if claim is None or \
                    claim.get("claim_id") != intent["claim_id"]:
                return "blocked", None
            receipts = _receipt_records(doc.get("processed_outcomes"))
            if _find_receipt(receipts, oid) is None:
                if intent["release"] and \
                        not _valid_release_record(
                            claim.get("reserve_released_by")):
                    claim["reserve_released_by"] = {
                        "kind": "outcome", "outcome_id": oid,
                        "result": intent["result"],
                        "claim_id": intent["claim_id"],
                        "tx_sha256": intent["tx_sha256"]}
                receipts.append({
                    "outcome_id": oid,
                    "claim_id": intent["claim_id"],
                    "tx_sha256": intent["tx_sha256"],
                    "result": intent["result"]})
                cur = doc.get("consumed_triggers")
                self._save_claims(
                    doc["claims"],
                    consumed=list(cur) if isinstance(cur, list)
                    else [],
                    processed=receipts)
        # --- state side ---
        st, err = self._load_cage_state()
        if err:
            return "blocked", None
        applied = set(st.get("outcomes") or [])
        applied.update(st.get("applied_outcomes") or [])
        if oid not in applied:
            cur_seq = st.get("outcome_seq")
            cur_seq = cur_seq if _is_int(cur_seq) else 0
            if replay:
                # F4 (fix round 7): recovery replay is MONOTONIC
                # for the KILL flag. The intent's kill values
                # describe journal time; a kill engaged AFTER the
                # intent was journaled (e.g. a manual kill
                # persisted through the state-file fallback while
                # this intent sat pending) is NEWER than the
                # intent and must survive replay verbatim — flag
                # and reason. This merge is independent of the
                # streak merge below (fix round 8).
                if st.get("killed"):
                    pass  # a later kill + its reason survive
                elif intent["kill_after"]:
                    st["killed"] = True
                    st["kill_reason"] = intent["kill_reason_after"]
                else:
                    st["killed"] = False
                    st["kill_reason"] = intent["kill_reason_after"]
                # F4 (fix round 8): the STREAK merge is ordered
                # by outcome_seq. base_seq is the outcome_seq at
                # journal time; equality means no newer outcome
                # has been applied since, so streak_after applies
                # ABSOLUTELY — a journaled success resets the
                # streak to 0 (the T1 rule counts CONSECUTIVE
                # failures; round 7's max() kept the old streak
                # here and lost the reset for good). A moved-on
                # sequence means a genuinely newer outcome owns
                # the streak: a stale success reset is skipped, a
                # failure keeps the max rule, and the anomaly is
                # audited, never silent.
                if cur_seq == intent["base_seq"]:
                    st["failure_streak"] = intent["streak_after"]
                else:
                    self._audit({
                        "event":
                            "outcome_replay_ordering_anomaly",
                        "outcome_id": oid,
                        "intent_base_seq": intent["base_seq"],
                        "state_outcome_seq": cur_seq,
                        "success": bool(intent["success"])})
                    if not intent["success"]:
                        cur_streak = st.get("failure_streak")
                        cur_streak = cur_streak \
                            if _is_int(cur_streak) else 0
                        st["failure_streak"] = max(
                            cur_streak, intent["streak_after"])
            else:
                st["failure_streak"] = intent["streak_after"]
                st["killed"] = intent["kill_after"]
                st["kill_reason"] = intent["kill_reason_after"]
            # Exactly one sequence increment per applied outcome,
            # on the immediate and replay paths alike; the
            # sequence never regresses.
            st["outcome_seq"] = cur_seq + 1
            st["outcomes"].append(oid)
            cur_applied = st.get("applied_outcomes")
            cur_applied = list(cur_applied) \
                if isinstance(cur_applied, list) else []
            cur_applied.append(oid)
            st["applied_outcomes"] = cur_applied
            self._atomic_write_json(self.state_path, st)
        if st.get("killed") and not intent["success"]:
            try:
                self._durable_marker_write(
                    self.kill_path,
                    {"reason": st.get("kill_reason"),
                     "ts": int(time.time())})
            except OSError:
                pass
        self._outcome_journal_clear()
        return "applied", st

    def _recover_outcome_locked(self):
        """Complete a pending outcome intent, if any (caller
        holds the cage lock). Returns "none", "recovered", or
        "blocked". This is the recovery-before-authorization
        step (F4, fix round 6): it runs at cage load and as the
        first step of every evaluation, before any check that
        can authorize."""
        intent = self._outcome_intent_pending()
        if intent is None:
            return "none"
        status, _st = self._apply_outcome_intent_locked(
            intent, replay=True)
        return "recovered" if status == "applied" else "blocked"

    def record_outcome(self, outcome_id):
        """Record a validated outcome (public entry point, F2 fix
        round 5 work-gated: a closing/closed instance refuses)."""
        if not self._enter_work():
            raise ValueError("cage instance is closed — refusing "
                             "new work (F2)")
        try:
            return self._record_outcome_inner(outcome_id)
        finally:
            self._exit_work()

    def _record_outcome_inner(self, outcome_id):
        """Record a validated outcome. The verdict comes ONLY from
        the construction-time trusted outcome verifier (F3) — a
        caller-supplied verdict is never accepted. Serialized under
        the cage lock; repeat outcome_ids are deduplicated; a
        failure increments the streak and, at the trip threshold,
        sets killed in the SAME durable update. A dict verdict
        bound to a claim (claim_id + tx_sha256) with a terminal
        no-offer result also releases that claim's reserve
        commitment (F4).

        Fix round 5: the verifier is read EXACTLY ONCE — the
        single record snapshot drives the binding check, the
        release decision, and the streak/kill verdict (the prior
        code read it twice and could act on two different
        responses). For a claim-bound outcome, the reserve
        release and the processed-outcome receipt are ONE atomic
        write: the release is persisted on the claim and the
        outcome receipt is appended to the claims document's
        processed_outcomes in a single claims-document
        transaction, BEFORE the streak/state update.

        Fix round 6: that two-commit sequence is now a
        RECOVERABLE OUTCOME TRANSACTION. The release record
        carries claim_id + tx_sha256, and receipts are records
        (outcome_id + claim_id + tx_sha256 + result), not bare
        ids. Before either commit, an outcome intent carrying
        the full snapshot (including the ABSOLUTE post-outcome
        streak/kill values) is durably written; the two commits
        are then applied through the same code path recovery
        uses, and the intent is cleared. A stop anywhere leaves
        a pending intent that recovery completes BEFORE any
        later evaluation can authorize — the release can no
        longer be visible with the kill switch not yet in
        effect.

        Fix round 8: outcomes are explicitly ORDERED. The state
        carries outcome_seq (outcomes applied); each intent
        records base_seq (the outcome_seq at journal time, read
        from the state loaded under this same lock hold — after
        the recovery step above, so any earlier intent has
        already been completed and sequenced). Replay uses the
        pair to decide the streak: equal sequences apply
        streak_after absolutely (a recovered success resets the
        streak, as the consecutive-failure rule requires);
        a moved-on sequence keeps the newer outcome's streak.
        The kill merge stays round 7's monotonic rule,
        independent of the counter. Returns the resulting cage
        state; raises
        ValueError when the outcome is unverifiable, its claim
        binding mismatches, or state is unusable."""
        if not isinstance(outcome_id, str) or not outcome_id:
            raise ValueError("record_outcome requires an outcome_id "
                             "(tx identity) — refusing")
        record = self._verified_outcome_record(outcome_id)
        success = self._outcome_from_record(record)
        if success is None:
            raise ValueError(
                "outcome is not verifiable by the trusted outcome "
                "verifier — refusing (F3)")
        err = self._check_initialized()
        if err:
            raise ValueError(err)
        bound = isinstance(record, dict) and (
            "claim_id" in record or "tx_sha256" in record)
        with self._locked():
            # F4 (fix round 6): complete any interrupted outcome
            # transaction BEFORE this one proceeds — the same
            # recovery-before-authorization rule evaluation
            # follows.
            if self._recover_outcome_locked() == "blocked":
                raise ValueError(
                    "a pending outcome transaction cannot be "
                    "recovered — refusing (F4)")
            st, err = self._load_cage_state()
            if err:
                raise ValueError(err)
            claims_doc = None
            claim = None
            receipts = []
            cid = dig = None
            if bound:
                # F4: the binding is verified against the claims
                # store BEFORE anything is recorded; a mismatch
                # records nothing.
                claims_doc, cerr = self._load_claims_doc()
                if cerr:
                    raise ValueError(cerr)
                cid = record.get("claim_id")
                dig = record.get("tx_sha256")
                claim = claims_doc["claims"].get(dig) \
                    if isinstance(dig, str) else None
                if claim is None or not isinstance(cid, str) or \
                        claim["claim_id"] != cid:
                    raise ValueError(
                        "outcome claim binding does not match a "
                        "cage claim — refusing (F4)")
                receipts = _receipt_records(
                    claims_doc.get("processed_outcomes"))
            applied = set(st.get("outcomes") or [])
            applied.update(st.get("applied_outcomes") or [])
            counted = outcome_id in applied
            receipted = _find_receipt(receipts, outcome_id) \
                is not None
            if counted and (not bound or receipted):
                return dict(st)  # duplicate outcome: counted once (F3)
            # --- build the outcome intent (F4, fix round 6) ---
            # A terminal result that cannot create the offer
            # (validated_failure / cancelled / rejected) releases
            # THAT claim's reserve commitment. A success never
            # releases via this path (a created offer is released
            # by offer evidence).
            result = record.get("result") \
                if isinstance(record, dict) else None
            result = result.lower() if isinstance(result, str) \
                else ""
            if result not in ("validated_failure", "cancelled",
                              "rejected", "success", "failure"):
                result = "success" if success else "failure"
            release = bool(
                bound and not receipted
                and result in ("validated_failure", "cancelled",
                               "rejected")
                and _dec(claim["offer_reserve_increase"]) > 0
                and not _valid_release_record(
                    claim.get("reserve_released_by")))
            if counted:
                # State side already applied (a retry after the
                # claims commit was interrupted): replay must not
                # move the streak or kill flag again.
                streak_after = int(st["failure_streak"])
                kill_after = bool(st["killed"])
                kill_reason_after = st.get("kill_reason")
            elif success:
                streak_after = 0
                kill_after = bool(st["killed"])
                kill_reason_after = st.get("kill_reason")
            else:
                streak_after = int(st["failure_streak"]) + 1
                trip = int(self.config["auto_trip_failure_streak"])
                kill_after = streak_after >= trip or \
                    bool(st["killed"])
                kill_reason_after = (
                    f"validated-failure streak {streak_after} "
                    f">= {trip}") if streak_after >= trip else \
                    st.get("kill_reason")
            intent = {
                "status": "intent", "kind": "outcome",
                "outcome_id": outcome_id,
                "claim_id": cid if bound else None,
                "tx_sha256": dig if bound else None,
                "result": result, "success": bool(success),
                "release": release,
                "base_seq": int(st.get("outcome_seq") or 0),
                "streak_after": streak_after,
                "kill_after": kill_after,
                "kill_reason_after": kill_reason_after}
            self._outcome_journal_write(intent)
            status, st = self._apply_outcome_intent_locked(intent)
            if status != "applied":
                raise ValueError(
                    "outcome transaction could not be applied "
                    "— the intent remains journaled for recovery "
                    "(F4)")
        self._audit({"event": "outcome",
                     "outcome": "success" if success else "failure",
                     "outcome_id": outcome_id,
                     "failure_streak": st["failure_streak"],
                     "killed": st["killed"]})
        return dict(st)

    # ---------- reconciliation / journal recovery (F2) ----------

    def reconcile_claim(self, digest, action, proof=None, rid=None,
                        claim_id=None, expected_status=None):
        """Operator reconciliation (public entry point, F2 fix
        round 5 work-gated: a closing/closed instance refuses)."""
        if not self._enter_work():
            return False
        try:
            return self._reconcile_claim_inner(
                digest, action, proof=proof, rid=rid,
                claim_id=claim_id, expected_status=expected_status)
        finally:
            self._exit_work()

    def _reconcile_claim_inner(self, digest, action, proof=None,
                               rid=None, claim_id=None,
                               expected_status=None):
        """Operator reconciliation of an UNRESOLVED claim (F2), or
        of a `claimed`/`active` claim whose owner is PROVABLY dead
        (fix round 4): a different instance token is not proof of
        death — the owner's ownership flock must be free
        (_owner_is_dead), which fences the claim across BOTH
        unlocked intervals of a live owner's operation (before the
        handoff and after the signer returns), not just while the
        owner holds the cage lock. A claim owned by THIS instance
        in `claimed`/`active` refuses — its signer handoff is live
        or imminent. Authority comes only from the construction-
        time operator verifier (a boolean proof denies); the call
        must bind the exact claim id AND reservation id. Fix round
        5: the caller must also supply expected_status, and the
        claim's current status must EQUAL it exactly — membership
        in a set of recoverable statuses is NOT accepted. action
        is 'complete' or 'release'. Returns True when updated."""
        if action not in ("complete", "release"):
            return False
        if not self._operator_ok(proof):
            return False
        if not isinstance(rid, str) or not rid or \
                not isinstance(claim_id, str) or not claim_id:
            return False
        if expected_status not in ("unresolved", "claimed",
                                   "active"):
            return False
        with self._locked():
            claims, err = self._load_claims()
            if err or digest not in claims:
                return False
            claim = claims[digest]
            if claim["status"] != expected_status:
                return False  # exact status equality (F2, round 5)
            if claim["status"] == "unresolved":
                pass  # the standing reconciliation path
            elif claim["status"] in ("claimed", "active"):
                if claim.get("owner_token") == self._instance_token:
                    return False  # owned by THIS live instance: fenced
                # F2 (fix round 4): the owner must be PROVABLY
                # dead — its ownership flock free. A live second
                # instance is refused even at the owner's unlocked
                # boundaries.
                if not self._owner_is_dead(claim.get("owner_token"),
                                           claim.get("owner_pid")):
                    return False  # owner alive or death unprovable
            else:
                return False  # settled claims refuse
            if claim["rid"] != rid or claim["claim_id"] != claim_id:
                return False
            if action == "release":
                try:
                    self._release_reservation_entries(
                        claim["rid"], digest)
                except OSError:
                    return False  # persistence failure: no release
                claim["status"] = "released"
            else:
                claim["status"] = "completed"
            claim["handoff_token"] = None
            self._save_claims(claims)
        self._audit({"event": "claim_reconciled", "tx_sha256": digest,
                     "action": action})
        return True

    def _release_reservation_entries(self, rid, digest):
        """Remove a reservation's tracker entries. The inherited
        release_reservation only removes entries NOT yet bound to a
        tx hash; the cage binds the digest at claim time, so bound
        entries are removed by digest as well (fix round 3). After
        the inherited removals the cage fsyncs the tracker state
        file + directory itself (F2, fix round 4): a sync error
        raises as a persistence failure."""
        self.tracker.release_reservation(rid)
        if isinstance(digest, str) and digest:
            self.tracker.release_tx(digest)
        self._fsync_path(self.data_dir / "state.json")

    def _recover_journal_locked(self, auto):
        """Idempotent recovery of a leftover claim journal at each
        write boundary (F2). Caller holds the cage lock. Returns
        'none', 'cleared', 'adopted', or 'blocked':

        - a claim already exists for the journal's digest: the
          claim write landed and only journal cleanup was
          interrupted. Fix round 4: the journal is cleared ONLY
          when journal and claim agree exactly — same claim id,
          same reservation id (when the journal carries one) — AND
          the reservation actually exists in the tracker. Digest
          presence alone never clears. The reservation is NEVER
          released here (its claim is still live) -> 'cleared',
          else 'blocked'.
          Fix round 5: claims are matched BY THE INTENT'S
          CLAIM_ID (claim ids are intent-born). A claim for the
          same digest with a DIFFERENT claim id is an earlier
          attempt, not this intent's claim: if it is `released`,
          recovery ignores it entirely (never blocks on it, never
          touches it) and proceeds on the intent's own
          reservation evidence below; if it is in a live status,
          the state is ambiguous -> 'blocked' (fail closed).
        - no claim: identify the reservation the intent made. If
          the journal carries the tracker rid, that exact rid must
          be pending, else 'blocked'. Otherwise, when the journal
          carries its pre_existing_rids snapshot (fix round 4),
          take the set difference of pending rids against the
          snapshot, excluding rids owned by existing claims:
          exactly one new rid -> it is this intent's reservation;
          zero -> the reservation never happened -> 'cleared';
          more than one -> 'blocked', never guess. Legacy journals
          (no snapshot) fall back to a digest-bound match. An
          identified reservation is ADOPTED as an `unresolved`
          claim bound to that rid, with the intent's one-shot
          trigger consumption committed in the same claims write
          (F1) -> 'adopted'.
        - anything unidentifiable (including, for automatic
          recovery, a legacy journal with no intent id): 'blocked'.

        Automatic recovery (auto=True, from evaluate) only trusts
        journals in the current format (carrying an intent id);
        the operator path (auto=False) may also clear legacy
        journals once the same claim/reservation checks pass."""
        journal = self._journal_pending()
        if journal is None:
            return "none"
        if auto and not (isinstance(journal.get("intent_id"), str)
                         and journal["intent_id"]):
            return "blocked"
        digest = journal.get("tx_sha256")
        doc, err = self._load_claims_doc()
        if err:
            return "blocked"
        claims = doc["claims"]
        entries, lerr = self._validate_spend_ledger()
        if lerr:
            return "blocked"
        jrid = journal.get("rid")
        if isinstance(digest, str) and digest in claims:
            claim = claims[digest]
            jcid = journal.get("claim_id")
            if isinstance(jcid, str) and jcid and \
                    jcid == claim["claim_id"]:
                # THIS intent's claim landed — the exact identity
                # checks apply in full (claim id, reservation id,
                # and the reservation's actual existence).
                if isinstance(jrid, str) and jrid and \
                        jrid != claim["rid"]:
                    return "blocked"
                if not any(e["rid"] == claim["rid"]
                           for e in entries):
                    return "blocked"
                self._journal_clear()
                return "cleared"
            if claim["status"] != "released":
                # A DIFFERENT attempt's claim for this digest in a
                # live status: not this intent's claim, and not
                # safely ignorable — fail closed.
                return "blocked"
            # An earlier RELEASED attempt for the same digest
            # (F2, fix round 5): not the current intent's claim.
            # Ignore it — do not block on it, do not touch it —
            # and proceed on the intent's own evidence below.
        if not (isinstance(digest, str) and len(digest) == 64):
            return "blocked"
        match_rid = None
        if isinstance(jrid, str) and jrid:
            # The journal names its reservation: only that exact
            # rid is acceptable, and it must still be pending.
            if any(e["rid"] == jrid and e.get("status") == "pending"
                   for e in entries):
                match_rid = jrid
            else:
                return "blocked"
        elif isinstance(journal.get("pre_existing_rids"), list):
            pre = {r for r in journal["pre_existing_rids"]
                   if isinstance(r, str)}
            claim_rids = {c["rid"] for c in claims.values()}
            current = {e["rid"] for e in entries
                       if e.get("status") == "pending"}
            candidates = current - pre - claim_rids
            if len(candidates) > 1:
                return "blocked"
            if len(candidates) == 1:
                match_rid = next(iter(candidates))
        else:
            for e in entries:
                if e.get("status") == "pending" and \
                        e.get("tx_hash") == digest:
                    match_rid = e["rid"]
                    break
        if match_rid is None:
            self._journal_clear()
            return "cleared"
        # Adopt: bind the reservation to the digest in the tracker
        # (with the cage-side fsync discipline), then create the
        # unresolved claim — committing the intent's one-shot
        # trigger consumption in the SAME claims write, so claim
        # and consumption can never disagree (F1).
        try:
            self.tracker.bind_reservation(
                match_rid, digest, journal.get("last_ledger"))
            self._fsync_path(self.data_dir / "state.json")
        except Exception:
            return "blocked"
        ts = journal.get("ts")
        claims[digest] = {
            "status": "unresolved",
            "claim_id": journal.get("claim_id") or uuid.uuid4().hex,
            "rid": match_rid,
            "ts": ts if _is_time(ts) else int(time.time()),
            "rule_slot": journal.get("rule_slot"),
            "spends": journal.get("spends")
            if isinstance(journal.get("spends"), dict) else {},
            "offer_reserve_increase":
                journal.get("offer_reserve_increase", "0"),
            "balance_ledger_index": journal.get("balance_ledger_index"),
            "owner_count_at_decision":
                journal.get("owner_count_at_decision"),
            "offer_objects": journal.get("offer_objects", 0),
            "expected_offer_sequence":
                journal.get("expected_offer_sequence"),
            "owner_token": journal.get("owner_token"),
            "owner_pid": journal.get("owner_pid"),
            "trigger_id": journal.get("trigger_id"),
            "handoff_token": None, "signature": None}
        consumed = None
        if journal.get("trigger_kind") == "one_shot" and \
                isinstance(journal.get("trigger_id"), str) and \
                journal["trigger_id"]:
            cur = doc.get("consumed_triggers")
            consumed = list(cur) if isinstance(cur, list) else []
            if journal["trigger_id"] not in consumed:
                consumed.append(journal["trigger_id"])
        self._save_claims(claims, consumed=consumed)
        self._journal_clear()
        return "adopted"

    def reconcile_journal(self, proof=None):
        """Operator resolution of a leftover claim journal (F2):
        runs the same idempotent recovery as the automatic path
        (adopt-or-clear, never releasing a live claim's reservation)
        and may also clear legacy journals. Requires verifier-
        authenticated operator authority. Work-gated (F2, fix
        round 5): a closing/closed instance refuses."""
        if not self._enter_work():
            return False
        try:
            return self._reconcile_journal_inner(proof=proof)
        finally:
            self._exit_work()

    def _reconcile_journal_inner(self, proof=None):
        if not self._operator_ok(proof):
            return False
        with self._locked():
            if self._journal_pending() is None:
                return False
            outcome = self._recover_journal_locked(auto=False)
            if outcome not in ("cleared", "adopted"):
                return False
        self._audit({"event": "journal_reconciled", "outcome": outcome})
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
                        claim["status"] != from_status or \
                        claim.get("owner_token") != \
                        self._instance_token:
                    return False
                self._release_reservation_entries(rid, digest)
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

    @staticmethod
    def _empty_result():
        return {"allowed": False, "usable": False, "denials": [],
                "rid": None, "claim_id": None, "signature": None,
                "tx_sha256": None, "rule_slot": None, "warnings": [],
                "audit_final_recorded": False,
                "audit_authorized_recorded": False,
                "completion_recorded": False,
                "claim_completion_recorded": False,
                "completion_audit_recorded": False,
                "retained_for_reconciliation": False}

    def evaluate(self, prop, prop_path, context=None):
        """Run all cage checks; sign at most once, only on a full
        pass (public entry point, F2 fix round 5 work-gated: a
        closing/closed instance refuses new work with an explicit
        closed denial)."""
        if not self._enter_work():
            result = self._empty_result()
            if _is_dictlike(context):
                slot = context.get("rule_slot")
                result["rule_slot"] = slot \
                    if isinstance(slot, str) else None
                if isinstance(prop, dict) and \
                        isinstance(prop.get("tx_sha256"), str):
                    result["tx_sha256"] = prop["tx_sha256"]
            result["denials"].append(
                "cage instance is closed — refusing new work (F2)")
            result["audit_final_recorded"] = self._audit({
                "event": "evaluate_final",
                "rule_slot": result["rule_slot"],
                "tx_sha256": result["tx_sha256"],
                "verdict": "deny", "usable": False,
                "denials": list(result["denials"]),
                "rid": None, "warnings": []})
            return result
        try:
            return self._evaluate_impl(prop, prop_path, context)
        finally:
            self._exit_work()

    def _evaluate_impl(self, prop, prop_path, context=None):
        """The evaluation body (see evaluate). Returns a result
        dict and NEVER raises for malformed inputs — bad shapes
        come back as denials. Result fields report each completion
        stage separately (F7): claim_completion_recorded,
        completion_audit_recorded, audit_final_recorded; `usable`
        is True only when a recorded terminal completion exists
        and the token may be handed off."""
        result = self._empty_result()
        # F1 (fix round 5): PRIVATE CONTEXT SNAPSHOT, taken before
        # anything is read from the context — the same discipline
        # as the transaction snapshot. Every reference (rule slot,
        # trigger_id, observation_id, ledger_index) is read from
        # this frozen copy only; NO code path in the evaluation
        # reads the caller's original context object again, so a
        # caller mutating its context mid-evaluation cannot swap
        # the trigger or the quote the claim acts on.
        snap = _freeze(copy.deepcopy(context)) \
            if isinstance(context, dict) else context
        if _is_dictlike(snap):
            slot = snap.get("rule_slot")
            result["rule_slot"] = slot if isinstance(slot, str) else None
            if isinstance(prop, dict) and \
                    isinstance(prop.get("tx_sha256"), str):
                result["tx_sha256"] = prop["tx_sha256"]
        try:
            self._evaluate_inner(prop, prop_path, snap, result)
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
        if not _is_dictlike(context):
            denials.append("context is not a dict — refusing")
            return
        if isinstance(context, dict):
            # Defensive: a plain dict reaching here directly (not
            # via evaluate) gets the same private snapshot (F1,
            # fix round 5). From here on, `context` IS the frozen
            # snapshot — the caller's object is never read again.
            context = _freeze(copy.deepcopy(context))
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
        # F4 (fix round 6): RECOVERY BEFORE AUTHORIZATION — a
        # pending outcome intent (an outcome transaction
        # interrupted between its claims and state commits) is
        # completed from its snapshot as the FIRST step of the
        # evaluation, under the lock, before any check that can
        # authorize. The next evaluation can therefore never see
        # a released reserve with the outcome's streak/kill
        # effect not yet in force. A successful recovery does not
        # itself deny: the recovered state (e.g. an engaged kill
        # switch) is what the checks below act on.
        if self._outcome_intent_pending() is not None:
            with self._locked():
                orecovery = self._recover_outcome_locked()
            if orecovery == "blocked":
                denials.append(
                    "an interrupted outcome transaction cannot "
                    "be recovered — blocked pending operator "
                    "reconciliation (F4)")
                return
        # F2 (fix round 3): a leftover claim journal is recovered
        # idempotently at this write boundary — adopted into an
        # unresolved claim (denied here, operator-reconcilable),
        # cleared when the reservation never happened or its claim
        # already landed, and blocked when unidentifiable.
        if self._journal_pending() is not None:
            with self._locked():
                recovery = self._recover_journal_locked(auto=True)
            if recovery == "blocked":
                denials.append(
                    "a partial claim transaction is journaled and "
                    "cannot be identified — blocked pending operator "
                    "reconciliation (F2)")
                return
            if recovery == "adopted":
                denials.append(
                    "an interrupted claim transaction was recovered "
                    "into an unresolved claim — operator "
                    "reconciliation required (F2)")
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
                    not _is_dictlike(ref)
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
            verified_tx = C.verify_proposal(prop, Path(prop_path))
        except Exception as e:  # ProposalError / KeyError / etc.
            denials.append(f"envelope verification failed: {e}")
            return
        # F1 (fix round 3): PRIVATE PROPOSAL SNAPSHOT. The verifier
        # returns the caller's own mutable dict; the cage deep-copies
        # it immediately and from here on checks, claims, digests,
        # and signs ONLY the snapshot. The signer later receives its
        # own copy of the snapshot, and its returned token must equal
        # the snapshot digest — the bytes signed are the bytes the
        # cage approved.
        tx = copy.deepcopy(verified_tx)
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
        # Fix round 5: resolution also returns the quote record it
        # validated for a recurring trigger's bound observation;
        # that VERY record is carried into the offer checks below
        # — the price path never re-reads a reference.
        trigger, validated_quote = self._resolve_trigger(
            context, result, now)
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
        # F4 (fix round 6): the claims DOCUMENT is loaded so the
        # floor also sees the processed-outcome receipts a
        # persisted release must match.
        claims_doc_e, cerr = self._load_claims_doc()
        claims = None
        processed_receipts = None
        if cerr:
            denials.append(cerr)
        else:
            claims = claims_doc_e["claims"]
            processed_receipts = claims_doc_e.get(
                "processed_outcomes")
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
            denials += self._offer_checks(tx, context, now,
                                          validated_quote)

        # --- 11. balance floor, for EVERY tx (F4) ---
        if balance_ev is not None and entries is not None \
                and spends is not None and claims is not None:
            denials += self._floor_denials(
                tx, spends, balance_ev, entries, claims,
                processed_receipts)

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
            # F4 (fix round 6): an outcome intent that landed
            # during this evaluation is completed here too,
            # before any state is re-validated under the lock.
            if self._outcome_intent_pending() is not None and \
                    self._recover_outcome_locked() == "blocked":
                denials.append(
                    "an interrupted outcome transaction cannot "
                    "be recovered — blocked pending operator "
                    "reconciliation (F4)")
                return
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
                recovery = self._recover_journal_locked(auto=True)
                if recovery != "cleared":
                    denials.append(
                        "a partial claim transaction is journaled and "
                        f"recovery is {recovery} — blocked (F2)")
                    return
            claims_doc_l, cerr = self._load_claims_doc()
            if cerr:
                denials.append(cerr)
                return
            claims = claims_doc_l["claims"]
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
            denials += self._floor_denials(
                tx, spends, balance_ev, entries2, claims,
                claims_doc_l.get("processed_outcomes"))
            if denials:
                return
            # F1 (fix round 4): one-shot consumption is RE-CHECKED
            # under the claim lock. An overlapping evaluation that
            # passed the unlocked check in _resolve_trigger still
            # denies here if another attempt has since consumed the
            # trigger — even if that attempt's claim was later
            # released (e.g. after a pre-result signer failure).
            # The consumption list computed here is committed in
            # the SAME claims-document write as the claim below.
            # F1 (fix round 5): the trigger id comes FROM THE
            # VALIDATED TRIGGER RECORD carried through the
            # evaluation — never re-read from the caller's context
            # (which is a frozen snapshot besides) — so the claim
            # consumes exactly the trigger that authorized it.
            trigger_id = trigger.get("trigger_id") \
                if trigger is not None else None
            one_shot = trigger is not None and \
                trigger.get("kind") == "one_shot"
            consumed_list = None
            if one_shot:
                claims_doc, derr = self._load_claims_doc()
                if derr:
                    denials.append(derr)
                    return
                cur = []
                if isinstance(claims_doc.get("consumed_triggers"),
                              list):
                    cur = list(claims_doc["consumed_triggers"])
                if isinstance(state2.get("consumed_triggers"),
                              list):
                    for t in state2["consumed_triggers"]:
                        if t not in cur:
                            cur.append(t)
                if trigger_id in cur:
                    denials.append(
                        "one-shot trigger was already consumed by "
                        "an overlapping evaluation — refusing (F1)")
                    return
                consumed_list = cur + [trigger_id]
            # journal intent FIRST (durable), then reservation, then
            # the claim — one transaction (F2). Fix round 3: the
            # FIRST durable write already carries a cage-generated
            # intent id AND the tx digest, so an interruption at ANY
            # later boundary leaves a journal that can identify (or
            # adopt) the reservation by digest. Fix round 4: the
            # intent also carries the trigger id + kind (recovery
            # keeps claim/consumption agreement, F1) and a snapshot
            # of the reservation ids that pre-date it
            # (pre_existing_rids), so recovery can identify the
            # reservation this intent made by exact set difference
            # even though the tracker row carries neither the
            # intent id nor (yet) the digest (F2).
            intent_id = uuid.uuid4().hex
            intent = {
                "status": "intent", "intent_id": intent_id,
                "tx_sha256": digest, "claim_id": claim_id,
                "rid": None, "rule_slot": slot,
                "trigger_id": trigger_id,
                "trigger_kind": trigger.get("kind")
                if trigger is not None else None,
                "pre_existing_rids": sorted(
                    {e["rid"] for e in entries2
                     if e.get("status") == "pending"}),
                "last_ledger": tx.get("LastLedgerSequence"),
                "spends": {k: str(v) for k, v in spends.items()},
                "offer_reserve_increase": str(offer_inc),
                "balance_ledger_index": balance_ev["ledger_index"],
                "owner_count_at_decision": balance_ev["owner_count"],
                "offer_objects": 1 if ttype == "OfferCreate" else 0,
                "expected_offer_sequence":
                    tx.get("Sequence") if ttype == "OfferCreate"
                    else None,
                "owner_token": self._instance_token,
                "owner_pid": os.getpid(),
                "ts": now}
            try:
                self._journal_write(intent)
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
                # Bind intent -> tracker rid, in the journal AND in
                # the tracker itself (entries carry the tx digest),
                # then make the tracker's unsynced writes durable
                # cage-side: a sync failure here is a PERSISTENCE
                # failure — the journal is retained and the claim is
                # recoverable, never silently spendable (F2).
                intent["rid"] = rid
                self._journal_write(intent)
                self.tracker.bind_reservation(
                    rid, digest, tx.get("LastLedgerSequence"))
                self._fsync_path(self.data_dir / "state.json")
                claims[digest] = {
                    "status": "claimed", "claim_id": claim_id,
                    "rid": rid, "ts": now, "rule_slot": slot,
                    "spends": {k: str(v) for k, v in spends.items()},
                    "offer_reserve_increase": str(offer_inc),
                    "balance_ledger_index": balance_ev["ledger_index"],
                    "owner_count_at_decision":
                        balance_ev["owner_count"],
                    "offer_objects":
                        1 if ttype == "OfferCreate" else 0,
                    "expected_offer_sequence":
                        tx.get("Sequence") if ttype == "OfferCreate"
                        else None,
                    "owner_token": self._instance_token,
                    "owner_pid": os.getpid(),
                    "trigger_id": trigger_id,
                    "handoff_token": None, "signature": None}
                # F1 (fix round 4): a one-shot trigger's consumption
                # is committed in the SAME durable write as the
                # claim — the claims document carries both, so claim
                # and consumption can never diverge across a crash.
                self._save_claims(claims, consumed=consumed_list)
                self._journal_clear()
            except Exception as e:
                # The journal (with intent id, digest, and rid)
                # survives as the recovery record; the evaluation is
                # blocked, never spendable.
                denials.append(
                    f"claim transaction could not complete ({e}) — "
                    f"journal retained for recovery/reconciliation")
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

        # === synchronized signer handoff (F3, fix round 3 —
        # Alfred's ruling under Mike's green light: SYNCHRONIZE,
        # not the irrevocable-permit reading) ===
        # The cage lock is held CONTINUOUSLY from the final kill
        # re-check + `active` transition THROUGH the signer
        # invocation and verification of its result. A kill recorded
        # at any point before the signer call prevents it; a kill
        # attempted while the signer runs cannot take effect (its
        # own lock acquisition waits) until the call completes.
        handoff_token = None
        signature = None
        with self._locked():
            # F4 (fix round 7): the pending-outcome gate covers
            # the signer handoff itself. Recovery at evaluation
            # start and in the claim section is not enough: this
            # evaluation released the lock after its claim step,
            # and an outcome recorder could journal an intent in
            # that interval and fail before its kill-state write.
            # A pending intent is therefore recovered HERE, in
            # the final signer lock, and the kill state is
            # re-read from the recovered state before the stub is
            # invoked. If recovery cannot complete, the handoff
            # DENIES — zero signer calls, and the claim is
            # RETAINED (not released): the evaluation may be
            # retried once the outcome transaction can complete.
            if self._outcome_intent_pending() is not None:
                try:
                    handoff_recovery = \
                        self._recover_outcome_locked()
                except Exception:
                    handoff_recovery = "blocked"
                if handoff_recovery == "blocked":
                    result["retained_for_reconciliation"] = True
                    denials.append(
                        "a pending outcome transaction could not "
                        "be recovered — refusing signer handoff "
                        "(F4)")
                    return
            killed_now, kerr = self._kill_engaged()
            if kerr:
                denials.append(kerr)
            elif killed_now:
                denials.append(
                    "kill switch engaged before signer handoff "
                    "— refusing (F3)")
            if not denials and C.tx_sha256(tx) != digest:
                # F1: the snapshot itself must still hash to the
                # claimed digest at the moment of handoff.
                denials.append(
                    "proposal snapshot no longer matches the claimed "
                    "digest — refusing (F1)")
            if denials:
                # Still inside the lock: release inline — but ONLY
                # the attempt that is still the aborting one (F2,
                # fix round 4): exact claim id + reservation id +
                # status + owner token must all match this
                # evaluation's claim, never a release by digest
                # alone.
                claims, cerr = self._load_claims()
                if not cerr and digest in claims:
                    c = claims[digest]
                    if c["claim_id"] == claim_id and \
                            c["rid"] == rid and \
                            c["status"] == "claimed" and \
                            c.get("owner_token") == \
                            self._instance_token:
                        try:
                            self._release_reservation_entries(
                                rid, digest)
                            c["status"] = "released"
                            self._save_claims(claims)
                        except OSError:
                            result["retained_for_reconciliation"] \
                                = True
                    else:
                        result["retained_for_reconciliation"] = True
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
            # The signer receives its OWN copy of the snapshot, so
            # nothing it does can alter the approved bytes.
            try:
                signature = self.signer.sign(copy.deepcopy(tx))
            except PreResultFailure as e:
                # SOL's ruling: ONLY a dedicated pre-result signal
                # releases the reservation/claim.
                claims, cerr = self._load_claims()
                released = False
                if not cerr and digest in claims and \
                        claims[digest]["claim_id"] == claim_id and \
                        claims[digest]["rid"] == rid and \
                        claims[digest]["status"] == "active" and \
                        claims[digest].get("owner_token") == \
                        self._instance_token:
                    try:
                        self._release_reservation_entries(rid, digest)
                        claims[digest]["status"] = "released"
                        claims[digest]["handoff_token"] = None
                        self._save_claims(claims)
                        released = True
                    except OSError:
                        released = False
                result["rid"] = None
                if not released:
                    result["retained_for_reconciliation"] = True
                    self._transition_claim(
                        digest, claim_id, rid, "active", "unresolved")
                denials.append(
                    f"signer failed before producing a result ({e}) "
                    f"— reservation "
                    f"{'released' if released else 'retained'}")
                return
            except Exception as e:
                # Uncertain outcome: retain as unresolved (SOL's
                # ruling), transitioned inline under the lock.
                self._transition_claim(
                    digest, claim_id, rid, "active", "unresolved")
                result["retained_for_reconciliation"] = True
                denials.append(
                    f"signer raised an ambiguous error ({e}) — claim "
                    f"retained as unresolved for reconciliation")
                return
            # F1: the stub result is BOUND to the approved snapshot
            # digest. A token over any other bytes is not a result
            # for this authorization — the outcome is uncertain.
            if signature != "STUBSIG:" + digest:
                self._transition_claim(
                    digest, claim_id, rid, "active", "unresolved")
                result["retained_for_reconciliation"] = True
                denials.append(
                    "signer result does not match the approved "
                    "snapshot digest — outcome uncertain, claim "
                    "retained as unresolved (F1)")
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
            if _is_dictlike(ref) and field in ref:
                return ref[field]
            if key == field and isinstance(ref, (str, int)) \
                    and not isinstance(ref, bool):
                return ref
        return None

    def _resolve_trigger(self, context, result, now):
        """Establish the rule trigger from the trusted reader (F1).
        Fix round 3: validity and scope are checked on the trusted
        side — the record must carry a validity window
        (issued_at/expires_at, checked against the trusted clock)
        and a binding: kind 'one_shot' binds the exact proposal
        digest (and is consumed by a successful claim); kind
        'recurring' binds the specific evidence observation for
        this decision. A record lacking these fields denies.
        Fix round 4: a recurring trigger's bound observation is
        resolved and verified for every transaction type, and
        one-shot consumption is read from the claims document
        (where it is committed with the claim) and re-checked
        under the claim lock. Denials are appended to result;
        returns (record, validated_quote) — the record is None on
        any failure. Fix round 5: for a recurring trigger, the
        quote record validated here is RETURNED and carried
        through the evaluation, so the OfferCreate price check
        prices against this very record, never a reference
        re-read later."""
        denials = result["denials"]
        tid = context.get("trigger_id")
        if not isinstance(tid, str) or not tid:
            denials.append("no trusted rule trigger reference in "
                           "context — refusing (F1)")
            return None, None
        rec = self._reader_fetch("trigger", tid)
        if rec is None:
            denials.append("rule trigger is not resolvable by the "
                           "trusted evidence reader — refusing (F1)")
            return None, None
        if rec.get("trigger_id") != tid:
            denials.append("trigger record id does not match the "
                           "reference — refusing (F1)")
            return None, None
        if not isinstance(rec.get("rule_slot"), str) or \
                not rec["rule_slot"]:
            denials.append("trigger record has no rule slot "
                           "— refusing (F1)")
            return None, None
        if rec.get("account") != self.config.get("bot_account"):
            denials.append("trigger record account does not match "
                           "the configured bot account — refusing (F1)")
            return None, None
        if rec.get("network") != TESTNET:
            denials.append("trigger record network is not "
                           "xahau-testnet — refusing (F1)")
            return None, None
        issued, expires = rec.get("issued_at"), rec.get("expires_at")
        if not _is_time(issued) or not _is_time(expires):
            denials.append("trigger record lacks a validity window "
                           "(issued_at/expires_at) — refusing (F1)")
            return None, None
        if float(issued) > now:
            denials.append("trigger is not yet valid — refusing (F1)")
            return None, None
        if float(expires) <= now:
            denials.append("trigger is expired — refusing (F1)")
            return None, None
        kind = rec.get("kind")
        validated_quote = None
        if kind == "one_shot":
            bound = rec.get("proposal_digest")
            if not isinstance(bound, str) or \
                    bound != result["tx_sha256"]:
                denials.append(
                    "one-shot trigger is not bound to this proposal "
                    "digest — refusing (F1)")
                return None, None
            st, serr = self._load_cage_state()
            if serr:
                denials.append(serr)
                return None, None
            if tid in self._consumed_triggers():
                denials.append(
                    "one-shot trigger has already been consumed "
                    "— refusing (F1)")
                return None, None
        elif kind == "recurring":
            bound_obs = rec.get("observation_id")
            obs = self._ref_value(context, ("quote", "quote_ref",
                                            "observation_id"),
                                  "observation_id")
            if not isinstance(bound_obs, str) or not bound_obs or \
                    bound_obs != obs:
                denials.append(
                    "recurring trigger is not bound to this "
                    "decision's evidence observation — refusing (F1)")
                return None, None
            # F1 (fix round 4): the bound observation is RESOLVED
            # and verified through the trusted reader for EVERY
            # recurring use, not only OfferCreate — identity,
            # source, network, configured book, and freshness
            # against the trusted clock. Fix round 5: the resolved
            # record is carried out (validated_quote) — the
            # OfferCreate price checks run on THIS record.
            validated_quote, qdenials = \
                self._resolve_quote_record(bound_obs, now)
            if qdenials:
                denials += qdenials
                return None, None
        else:
            denials.append(
                f"trigger record kind {kind!r} is not a recognized "
                f"binding kind — refusing (F1)")
            return None, None
        return rec, validated_quote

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
        # F4 (fix round 4): owner_count is accepted and recorded
        # on claims as metadata, but it is NEVER used to release a
        # reserve commitment — aggregate counts do not identify an
        # offer (fix round 3's reflection rule is removed). It is
        # optional; when present it must be well-formed.
        owner_count = rec.get("owner_count")
        if owner_count is not None and (
                not _is_int(owner_count) or owner_count < 0):
            return None, "balance record owner_count is not a " \
                         "non-negative integer — refusing (F4)"
        return {"balance": balance, "reserve": reserve,
                "ledger_index": idx, "owner_count": owner_count}, None

    def _resolve_quote_record(self, oid, now):
        """Resolve + base-validate a quote record through the
        trusted reader (F1): identity, source, network, the
        configured book, and freshness against the trusted clock.
        Returns (record, denials); the record is None when any
        base check fails. Price semantics stay with the caller
        (OfferCreate only) — this base validation is what a
        recurring trigger's bound observation gets for EVERY
        transaction type (fix round 4)."""
        denials = []
        if not isinstance(oid, str) or not oid:
            return None, ["no quote reference — refusing (F1)"]
        quote = self._reader_fetch("quote", oid)
        if quote is None:
            return None, ["quote record is not resolvable by the "
                          "trusted evidence reader — refusing (F1)"]
        if quote.get("observation_id") != oid:
            denials.append("quote record id does not match the "
                           "reference — refusing (F1)")
        if not isinstance(quote.get("source"), str) or \
                not quote["source"]:
            denials.append("quote record has no source "
                           "— refusing (F1)")
        if quote.get("network") != TESTNET:
            denials.append("quote record network is not "
                           "xahau-testnet — refusing (F1)")
        direction = self.config.get("direction") or {}
        if quote.get("spend_asset") != direction.get("spend_asset") \
                or quote.get("accumulate_asset") != \
                direction.get("accumulate_asset"):
            denials.append("quote record asset pair does not match "
                           "the configured book — refusing (F1)")
        qts = quote.get("timestamp")
        if not _is_time(qts):
            denials.append("quote record timestamp is not a finite "
                           "number — refusing (F5)")
            return None, denials
        max_age = int(self.config["quote_max_age_seconds"])
        age = now - float(qts)
        if age < 0 or age > max_age:
            denials.append(
                f"quote record is stale ({int(age)}s old, max "
                f"{max_age}s) — refusing")
            return None, denials
        if denials:
            return None, denials
        return quote, denials

    # ---------- venue rule (check 10, F1/F5) ----------

    def _offer_checks(self, tx, context, now, validated_quote=None):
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
        # reference — never taken from the proposal caller. Fix
        # round 5: when trigger resolution already validated a
        # quote record (a recurring trigger's bound observation),
        # THAT record is priced against — the reference is not
        # re-read and the record is not re-resolved. Otherwise
        # the reference comes from the frozen context snapshot
        # and is resolved once, here.
        if validated_quote is not None:
            quote = validated_quote
        else:
            oid = self._ref_value(context, ("quote", "quote_ref",
                                            "observation_id"),
                                  "observation_id")
            if not isinstance(oid, str) or not oid:
                denials.append("no quote reference in context "
                               "— refusing (F1)")
                return denials
            quote, qdenials = self._resolve_quote_record(oid, now)
            denials += qdenials
            if quote is None:
                return denials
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
        # (timestamp + freshness were validated by
        # _resolve_quote_record above)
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

    def _reserve_released(self, claim, digest, balance_ev,
                          processed=None):
        """Per-claim reserve release evidence (F4, fix round 4).
        Aggregate owner_count crediting is REMOVED: an owner-count
        increase alone releases NOTHING, and one claim's evidence
        never credits another claim. A claim's commitment is
        released only by proof bound to THAT claim:
        (i) a trusted outcome record bound to the exact claim id +
        tx digest with a terminal result that cannot create the
        offer (validated_failure / cancelled / rejected), linked
        to the claim by record_outcome and persisted on it as
        reserve_released_by; or
        (ii) a trusted offer record identifying the claimed offer
        itself — claim id + tx digest + bot account + the offer's
        ledger sequence — at a ledger index the current balance
        view has reached: the offer exists, so its reserve is part
        of the reserve the view already reports, and the potential
        increase is not added again for this claim (only this
        claim).

        Fix round 5: the persisted release record is validated
        FIELD BY FIELD here too (a malformed record is not
        evidence), and the offer record must match the APPROVED
        offer identity persisted on the claim at claim time —
        its sequence must EQUAL the claim's
        expected_offer_sequence (any nonnegative sequence no
        longer passes), its ledger index must be POSITIVE and no
        later than the balance view's, and its network must be
        the configured testnet network.

        Fix round 6: path (i) additionally requires the release
        record's binding to AGREE with this claim (claim_id equal
        to the claim's id, tx_sha256 equal to its digest) AND a
        processed-outcome RECEIPT for its outcome_id whose
        claim_id + digest + result match the same claim. A
        well-formed release with no matching receipt, or one
        carried onto another claim, releases NOTHING here (the
        claims loader also refuses the carried-over case)."""
        rel = claim.get("reserve_released_by")
        if _valid_release_record(rel) and \
                rel.get("claim_id") == claim.get("claim_id") and \
                rel.get("tx_sha256") == digest:
            receipt = _find_receipt(processed, rel.get("outcome_id"))
            if receipt is not None and \
                    receipt.get("claim_id") == claim.get("claim_id") \
                    and receipt.get("tx_sha256") == digest \
                    and receipt.get("result") == rel.get("result"):
                return True
        claim_id = claim.get("claim_id")
        if not isinstance(claim_id, str) or not claim_id:
            return False
        rec = self._reader_fetch("offer", claim_id)
        if rec is None:
            return False
        if rec.get("claim_id") != claim_id:
            return False
        if rec.get("tx_sha256") != digest:
            return False
        if rec.get("account") != self.config.get("bot_account"):
            return False
        if rec.get("network") != TESTNET:
            return False
        expected = claim.get("expected_offer_sequence")
        seq = rec.get("sequence")
        if not _is_int(expected) or not _is_int(seq) or \
                seq != expected:
            return False
        oli = rec.get("ledger_index")
        if not _is_int(oli) or oli <= 0 or \
                oli > balance_ev["ledger_index"]:
            return False
        return True

    # ---------- balance floor (check 11, F4) ----------

    def _floor_denials(self, tx, spends, balance_ev, entries, claims,
                       processed=None):
        """Balance floor for EVERY tx (F4): the fee counts, pending
        spend commitments count, and the owner-reserve increases of
        ALL outstanding claims (this tx's own included) count until
        PER-CLAIM evidence releases them (fix round 4,
        _reserve_released): a trusted outcome bound to the claim
        with a terminal no-offer result, or trusted ledger evidence
        identifying the claimed offer itself. A newer ledger index
        or an aggregate owner_count increase alone NEVER drops a
        commitment. This holds while a claim is active or
        unresolved exactly as when it is claimed or completed."""
        if spends is None:
            return ["spends unavailable for balance check — refusing"]
        debit = spends.get("XAH", Decimal(0))
        committed = self._pending_xah_commitments(entries)
        prior_reserves = Decimal(0)
        for digest, claim in claims.items():
            if claim["status"] in ("claimed", "active", "unresolved",
                                   "completed"):
                inc = _dec(claim["offer_reserve_increase"])
                if inc == 0:
                    continue
                if self._reserve_released(claim, digest, balance_ev,
                                          processed):
                    continue
                prior_reserves += inc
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
