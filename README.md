# XAH Autobot

A no-human-in-the-loop $XAH accumulator that runs only inside a cage.

An external proposer suggests trades (Grok = A: the proposer proposes,
the cage disposes — no model sits inside the safety boundary). The cage
is deterministic code that enforces the rules before anything can be
signed: per-transaction and rolling-24h caps, an asset/destination
allowlist, a recorded limit price and an expiry of ≤24h on every offer,
and a kill switch that trips on three consecutive validated failures.
Anything outside the cage is refused before signing. The signer shipped
in this repo is a **stub**: it returns a digest of the transaction it
*would* have signed, and signs nothing.

> ⚠️ **Stub signer only — read this before wiring anything up.**
> This code cannot sign or submit a transaction. There is no real
> signer, no seed handling, and no submission path in this repo, by
> design. Do not wire a real signer into it and point it at funds you
> care about. The cage is testnet-stage evidence — audited, but not a
> production trading system.

## Status

| Phase | State |
|---|---|
| T0 — source regression | ✓ Inherited suites green, 282/282 |
| T1 — the cage | **SOL-CLEARED** at `e822837`. Findings F1–F7 all closed across eight fix rounds; the clearance covers the stub-only testnet cage. |
| T2 — dry-run | **Complete** (2026-12-22). 7.01 days, 175 hourly ticks, live xahau-testnet reads, stub signer. 516 proposals: 99 allowed, 417 denied. 0 kill engagements. |
| T3 — live testnet signing | Not built |
| Mainnet | **No.** No mainnet signer, no DAO treasury connection — and neither is a default next step. A treasury mandate would need its own DAO proposal and legal review. |

### T2 results (dry run, 2026-12-15 → 2026-12-22)

| | |
|---|---|
| Ticks | 175 (hourly, 7.01 days) |
| Proposals | 516 — 99 allowed, 417 denied |
| Signer calls | 99 stub signatures — exactly one per allowed proposal, zero on denials |
| Kill engagements | 0 |
| Read-failure ticks | 3, never consecutive |

Denials (740 entries across 417 denied verdicts; a verdict can carry
more than one): rolling-24h cap 402 · per-tx cap 136 · price worse
than limit 132 · stale quote 35 · direction mismatch 34 · duplicate 1.

The rolling-cap dominance is a dry-run artifact: in T2 nothing is
submitted, so reservations never release and no honest outcomes
exist — the daily cap fills early in each window and stays full. A
live-outcome phase would show a different mix. What T2 proves is
cage discipline under a week of live testnet reads; it does not
evaluate the proposer (a deterministic rule-slot stand-in).

## The Autobot layer

- `bin/autobot_cage.py` — the cage: caps, allowlist, kill switch,
  claim/reservation journal, crash-safe outcome recovery. Stub signer
  only.
- `bin/autobot_t2_runner.py` — the T2 dry-run loop: testnet reads in,
  proposals through the cage, every verdict logged.
- `tests/test_cage.py`, `tests/test_t2_runner.py` — the cage and
  runner suites.

---

## The base layer

Everything below is the **Xahau Agent Skill** — the propose-only skill
this fork builds on. Its safety model is the opposite end of the same
idea: there, a human taps approve on every transaction. The Autobot
replaces the tap with the cage above, and inherits the skill's policy
engine, hash-bound proposal envelopes, and spend tracking.
`SKILL.md`, `PLAN.md`, and `QUICKSTART.md` describe this base layer.

# Xahau Agent Skill

Let your AI agent move XAH and use Xahau apps — with you approving every
transaction on your phone.

This skill lets an AI agent (Muse, Codex, Grok — any agent with a
terminal) interact with the **Xahau network**: send payments, manage
trustlines, mint URITokens, claim the monthly XAH reward, and check out
on xMerch storefronts. It was built so a non-technical owner can hand
their agent a wallet task and stay in control.

*Formerly `xahau-muse-skill` — renamed in v0.2.0 because the skill is
agent-agnostic, not Muse-only. The old repo address redirects here,
and the installer upgrades v0.1 installs in place.*

## The safety model

Nothing moves until you tap approve on your phone in the Xaman app —
the skill can only propose transactions, never sign them. Your spending
policy (which network, how much per transaction, which destinations) is
enforced by the software before any sign request is created, and an
empty destination list means no payments at all. Every proposal is
sealed with a cryptographic hash, so anything changed after you review
it is rejected automatically.

There is **no seed and no private key anywhere in this skill, ever.**

## Install

macOS / Linux:

```bash
git clone https://github.com/terramike/xahau-agent-skill
cd xahau-agent-skill
./install.sh
```

The installer checks Python, installs what's needed (using a private
environment when your system requires it), puts `xahau`,
`xahau-payload`, and `xmerch` on your PATH, and runs the test suite as
a self-check. Re-running it is always safe.

Windows (PowerShell) — three manual steps:

```powershell
git clone https://github.com/terramike/xahau-agent-skill
cd xahau-agent-skill
pip install -r requirements.txt
python bin/xahau --help   # sanity check
```

Then use `python bin/xahau`, `python bin/xahau-payload`, `python bin/xmerch`
in place of the bare commands below.

## Your first payment (testnet — free, safe)

```bash
xahau setup --address rYOURADDRESS --network xahau-testnet
xahau init-policy
```

Open `~/.xahau/policy.json` and add a second address you control to
`destination_allowlist` (testnet starts locked: empty = no payments).
Fund both addresses at the [testnet faucet](https://test.xahauexplorer.com/faucet)
(a second account in Xaman works fine — payments to yourself are
rejected by the ledger as redundant), then:

```bash
export XAMAN_API_KEY=… XAMAN_API_SECRET=…   # your own Xaman dev-console app
xahau send --to rSECONDADDRESS --amount 0.1 --ccy XAH   # review the proposal!
xahau-payload send --hash <proposal-hash>              # approve the tap in Xaman
```

Read the proposal carefully before the tap — that review is the whole
point. Full walkthrough: [`QUICKSTART.md`](QUICKSTART.md).

## What it can do

- **Payments** (`xahau send`) and multi-asset **Remit**
- **Trustlines**, **URIToken** mint/buy/burn, monthly **ClaimReward**
  (XAH genesis reward **and IOU reward programmes**)
- **Known assets** (`xahau assets`): send/trustline resolve verified
  issuers by currency — seeded with EURGH (GateHub Euro)
- **PriceOracle reads** (`xahau oracle`): pairs, prices, providers
- **PWALoader pages** (`xahau pwa-publish` / `xahau pwa`): publish a
  ≤4 KB HTML page on your account — AppLoader-only `AccountSet`, and
  the policy schema rejects every other account-setting field
- **Burn2Mint Import** (Xahau-side; the XRPL burn stays manual)
- **Hook awareness**: inspect installed Hooks, refuse blind sends into
  Hook-guarded destinations, diagnose `tecHOOK_REJECTED`
- **xMerch**: browse public storefronts, pay via official checkout

## What it won't do

- Never asks for, receives, or stores a wallet seed.
- Never installs or modifies Hooks on your account (Hook *awareness*
  only — inspection, gating, diagnostics).
- xMerch vendor order/fulfillment APIs are not included.
- Mainnet is a deliberate opt-in: `network_lock` stays `xahau-testnet`
  until you change it yourself.

## Docs

- [`QUICKSTART.md`](QUICKSTART.md) — one page, first payment
- [`SKILL.md`](SKILL.md) — the full operator manual
- [`PLAN.md`](PLAN.md) — design decisions and build history

## Proven on mainnet

v0.1.0 completed a clean end-to-end mainnet payment through Xaman:
propose → payload → phone tap → validated `tesSUCCESS`
([`9BB40E4F…00CF`](https://xahauexplorer.com/tx/9BB40E4FB19A01CC01089671224506E875582B3DF6B586147B4612B5538C00CF),
0.1 XAH, fee 0.015 XAH, ledger 26055772).

## License

MIT — see [LICENSE](LICENSE).
