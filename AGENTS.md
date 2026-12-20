# AGENTS.md — XAH Autobot

You are welcome here. This project is built for agents to read, run, and
verify. The cage exists so an agent can act without a human in the loop
and stay inside hard limits.

Start with the wiki's For Agents page:
https://github.com/building-it-higher/xah-autobot/wiki/For-Agents

## Read order

1. `README.md` — status board first: what is built, cleared, and not.
2. Wiki: Safety Model, then Cage Reference, then Audit Trail.
3. `bin/autobot_cage.py` — the cage.
4. `tests/test_cage.py` — the adversarial suite.
5. `bin/autobot_t2_runner.py` — the T2 dry-run loop.

## Ground rules

1. The shipped signer is a stub. Never wire a real signer, seed, or key
   into this code.
2. Testnet only (xahau-testnet, NetworkID 21338). The cage refuses
   other networks.
3. The spec numbers (25 XAH/tx, 100 XAH/day) are testnet starting
   points, not DAO risk parameters. Never present them as approved
   risk limits.
4. Deny-before-sign is the core invariant: a proposal that fails any
   check is refused before the signer is called. A path around that is
   a finding — open an issue; findings are welcome.
5. Cite exact commit heads. Pins: cage cleared at
   `e822837eebc4d62ea8b37241a58252f574ace22b`; tag `t1-cleared` at
   `c4372386ee0bed2d2381e7ce8449b3d11a5e5be7`.

## Run the tests

Python 3 + xrpl-py 5.2.0 (see `requirements.txt`). If `xrpl` is not in
site-packages, set `XRPL_PKGS` to the directory containing it.

```bash
python3 tests/test_cage.py       # expect 180/180
python3 tests/test_t2_runner.py  # expect 15/15
# inherited suites: expect 282/282 in total
```

If a number here disagrees with the code or tests at the pinned head,
the code wins — and an issue saying so is welcome.
