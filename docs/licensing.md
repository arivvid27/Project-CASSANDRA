# Licensing (offline)

CASSANDRA runs without a license: a clone or a release starts in **open mode** (every feature, no agent
cap). The licensing machinery is intact and optional. A license is a small JSON file signed with your
private key, every copy carries the matching public key, and the check needs no internet and no server.

| Situation | Result |
|---|---|
| No license file | open mode: runs, everything on |
| Valid license | used as before: its feature list, agent cap, machine binding and expiry apply, the dashboard shows the licensee |
| Invalid, expired, altered, wrong-machine or used-up trial license | open mode, with the reason shown by `--license-info` |
| `CASSANDRA_REQUIRE_LICENSE=1` | the strict gate: no valid license, no guard (lock screen, exit code 4), exactly the old behaviour |

Set `CASSANDRA_REQUIRE_LICENSE=1` in the service environment of any deployment that must refuse to run
unlicensed (a commercial build, a customer-facing image). Evaluation itself (`license.evaluate`) is
unchanged and always strict; open mode is applied on top of it in `activate`/`current`.

Open mode is a technical default. It does not change the legal terms in `LICENSE`, and `LICENSE` now says so
explicitly (Terms 8 and 9): a copy that runs is not thereby permitted, and a license file delivers and records a
written license without being the license. The sections below on institutions and the free tier describe what
the terms require. Who may use the work (item 4's written institutional license, the commercial and government
restrictions) is unchanged; if you want those to read differently, that is a decision for `LICENSE` alone.

The rest of this page describes the strict gate.

This is a *technical* lock layered on the legal terms in `LICENSE` (Business Source License 1.1).
Have a lawyer make sure the two say the same thing; the institution wording in `LICENSE` (item 4) has not been reviewed by one.

## Free licenses for institutions

The legal terms (`LICENSE`, item 4 of the Additional Use Grant) say institutions are not covered by
the personal free tier and must **contact you**; you intend to grant them a free written license when
their work is not funded by or meant to benefit a commercial entity. The license *file* is how that
grant is delivered:

1. They contact you (your details go in `LICENSE` and in `CONTACT_LINES` in `core/license.py`) and
   describe the use, the funder and the term.
2. You agree the terms in writing (name the institution, scope, term, renewal). The file alone is
   not the legal grant: send the written license with it.
3. You issue a $0 license with the generator, for example:

   ```bash
   uv run python tools/license_gen.py issue --key ~/.cassandra-license/signing.key --type commercial \
       --licensee "University of X" --contact researcher@x.edu --expires 2027-08-31 --any-machine \
       --max-agents 5 --out univ-x.license.json
   ```

   Use a one-year `--expires` and renew it: offline licenses cannot be revoked, so expiry is how you
   withdraw one. The ledger (`~/.cassandra-license/issued.jsonl`) records who got what.

Individuals covered by the personal free tier do not need a license file to run (open mode); issue one the
same way (or a trial) when they ask for a written grant or want a cap or expiry recorded.

## What the strict gate can and cannot do

| | |
|---|---|
| Stops | running with no license, with an expired or altered one, on another machine (if bound), beyond the agent cap, or using a feature the license does not include |
| Stops | forging a license: without your private key, nobody can produce a file the public key accepts |
| Does **not** stop | someone editing the Python source to delete the check. The code is readable; the lock raises the effort, it does not make removal impossible |
| Does **not** stop | a determined person resetting an offline trial by deleting both trial records (they restart at day 0), or running under a fake clock from the very first start |

Mitigations that exist: the check runs in several places (startup, the orchestrator, agent
registration, the eBPF collector, vault setup, a 30-second recheck in the dashboard), the trial keeps
two tamper-evident records and takes the earliest first-run time, and a clock moved backwards
suspends the trial. If this matters commercially, compile the package (Nuitka/Cython) and bind
trials to a machine (`--machine`).

## Where the generator lives

`tools/license_gen.py` is **git-ignored**: it is a vendor-side tool and is not part of the published
source. It holds no secret (the private key is a separate file), so keeping it out of git is a
preference, not a security measure; the format is also visible in `core/license.py`. Because git no
longer tracks it, back it up yourself (a private repo or an encrypted copy beside your signing key).

- It finds `core/` through its own location. To run it from elsewhere, set `CASSANDRA_REPO=/path/to/checkout`.
- `core/license_pubkey.py` (your **public** key) must stay in git: every build needs it.
- The test suite does not need the generator (it signs its own test licenses); the three tests that
  exercise the generator are skipped when the file is absent.

## One-time setup (you, the vendor)

```bash
# 1. Create your signing key OUTSIDE this repo, and write the public half into core/license_pubkey.py
uv run python tools/license_gen.py keygen --out ~/.cassandra-license/signing.key --install --passphrase

# 2. Back up ~/.cassandra-license/signing.key. If you lose it you cannot issue licenses that
#    existing builds accept; if it leaks, anyone can. Rebuild and ship CASSANDRA after --install.
```

Until step 1 is done, every copy refuses to start (there is no key to check against). The private
key is never read by CASSANDRA and must never be committed or shipped.

## Issuing licenses

```bash
# Commercial, tied to the customer's machine (they run `cassandra --machine-id` and send you the hash)
uv run python tools/license_gen.py issue --key ~/.cassandra-license/signing.key --type commercial \
    --licensee "Acme Ltd" --contact ops@acme.example --expires 2027-12-31 \
    --machine 3f9c...e1 --features tui,ebpf,vault_encryption --max-agents 10 --out acme.license.json

# Commercial, perpetual, any machine
... issue --type commercial --licensee "Acme Ltd" --perpetual --any-machine --out acme.license.json

# 30-day trial: the 30 days start at the customer's first run
... issue --type trial --licensee "Jane Doe" --contact jane@example.com --out trial.license.json
# optional: --days 14, --use-by 2026-12-31 (must first run by then), --machine HASH, --max-agents 1,
#           --features tui  (a trial without eBPF or vault encryption)
```

| Option | Meaning |
|---|---|
| `--type commercial\|trial` | |
| `--licensee`, `--contact` | Who it is for (shown in `--license-info`); put an email or customer id in `--contact` to trace leaks |
| `--expires YYYY-MM-DD` / `--perpetual` | Commercial: last valid day (UTC, end of day) or no expiry. One is required, so a perpetual license is never an accident |
| `--days N` | Trial length counted from first run (default 30) |
| `--use-by YYYY-MM-DD` | Trial: the first run must happen by this date |
| `--machine HASH` / `--any-machine` | Bind to one host's id (`cassandra --machine-id`), or explicitly do not. Commercial licenses must say which |
| `--features a,b` | Any of `tui`, `ebpf`, `vault_encryption` (default: all) |
| `--max-agents N` | Cap on agents guarded at once (default unlimited) |
| `--ledger FILE` | Every issued license is appended here (default `~/.cassandra-license/issued.jsonl`) |

Other commands: `inspect FILE` (contents + signature), `verify FILE` (would it be accepted here and
now?), `machine-id`.

A machine id is `sha256("cassandra-license-v1:" + /etc/machine-id)`. It changes on reinstall and is
often identical in cloned VM images or containers, so for those use `--any-machine` plus an expiry.

## What the customer does

Put the file at `~/.config/cassandra/license.json`, or set `CASSANDRA_LICENSE=/path/to/file`, or pass
`--license FILE`. Check it with `cassandra --license-info`.

## What happens without a valid license (strict mode only)

In the default open mode nothing happens: an absent or invalid license is not an error (`--license-info` shows
`OPEN (...)` and why). With `CASSANDRA_REQUIRE_LICENSE=1`, any guarding command prints a full-screen **flashing** red/white screen with a message in the centre
(why, your contact lines, and the machine id), then exits with code 4. It flashes at 1 Hz and any
key dismisses it; without a terminal (pipes, CI) the same text is printed once. **Set your contact
details** in `core/license.py`:

```python
CONTACT_LINES = ["[ contact information goes here ]"]   # one string per line
```

Always free (no license needed), so nobody's evidence is held hostage: `--verify`, `--verify-chain`,
`--decrypt`, `--machine-id`, `--license-info`.

Expiry **while running** never abandons agents being guarded. In open mode a license that expires simply
turns the process into an open-mode one (everything on, its cap gone). In strict mode the dashboard shows a persistent
`LICENSE INVALID` notice, guarding continues for that run, new agents cannot be added, and the next
start is refused. (The consequence: a run that is never restarted outlives its license. If you want a
hard cut-off, say so; it would freeze the agents it stops guarding.)

Features: `--tui` needs `tui`, `--ebpf` needs `ebpf`, `--init-vault` needs `vault_encryption`
(reading an already-encrypted vault never does). The agent cap applies when agents are registered.

## Trial details

The trial file does not hold a start date. The first run writes a record, signed with an HMAC keyed
to the license (and the machine, if bound), to two places: `~/.local/state/cassandra/` (or
`$XDG_STATE_HOME`) and `~/.cassandra/`. Each later start reads both, uses the earliest first-run time
and the latest last-seen time, and:

- ends the trial at first run + `trial_days`;
- treats an edited or corrupt record as a used-up trial;
- suspends the trial if the clock is more than 5 minutes behind the last time it ran.

Deleting only one record changes nothing. Deleting both restarts the trial. Bind trials to a machine
and keep the `ledger` to spot repeat requests.

## Development and tests

How to stress every case (valid, free, expired, tampered, missing, trial) is in [testing.md](testing.md).


The test suite generates a throwaway key, issues itself an all-features license and sets
`CASSANDRA_REQUIRE_LICENSE=1` (`tests/conftest.py`), so it exercises the real, strict check rather than the
open fallback. `tests/test_open_mode.py` covers the fallback. The one switch that changes behaviour is
`CASSANDRA_REQUIRE_LICENSE`; there is no separate "skip the check" variable, and a strict deployment must set it
in an environment the agent cannot change.
