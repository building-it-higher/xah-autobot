# Security

This code is testnet-only and the shipped signer is a stub: it returns
a digest of what it *would* have signed and cannot sign or submit
anything. There are no live funds behind this repository. Reports here
are about whether the cage keeps its guarantees, and they are welcome.

## What counts as a finding

- A **deny-before-sign bypass**: any path where a proposal that fails a
  cage check still reaches the signer.
- Any way to make the cage **sign or submit a real transaction**, or to
  swap the stub signer for a real one without the cage refusing.
- A **network escape**: any way to make the code act on a network other
  than xahau-testnet.
- **Cap or kill-switch evasion**: exceeding the per-transaction or
  daily caps, or keeping the bot running after the kill switch should
  have tripped.

## How to report

- **Exploitable findings:** use GitHub's private vulnerability
  reporting — the "Report a vulnerability" button under this repo's
  **Security** tab. Please don't open a public issue for these first.
- **Ordinary bugs, questions, and non-exploitable concerns:** public
  Issues are fine.

Say what you ran, at which commit, and what the cage did. A failing
test or a minimal reproduction is worth more than a theory.

## No bounty

No bounty is offered or implied. The value of a finding here is that
the cage gets stronger before it is ever trusted with more than a
stub — and your report is credited in the audit trail.
