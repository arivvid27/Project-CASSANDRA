#!/usr/bin/env python3
"""Load test for the kernel telemetry path: many busy agents, the real helper, the real collector.

Run as root (or with the helper's capabilities) from the repo root, after ``make -C ebpf``:

    sudo .venv/bin/python scripts/loadtest_ebpf.py --agents 100 --duration 20

Each agent is a Python process looping over file reads, file writes, short-lived children and connects.
It reports what the guard saw: events per second through the Python reader, how late they arrived (kernel
timestamp to ingest), what the kernel dropped or rate-limited (per agent, with the worst agents named),
and how fast the agents themselves ran. It changes nothing on the machine apart from files in a temp dir.
"""
from __future__ import annotations

import argparse
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from telemetry.ebpf import EbpfCollector  # noqa: E402

WORKER = r"""
import os, socket, subprocess, sys, time
d, secs, kids, rate, uniq = sys.argv[1], float(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), sys.argv[5] == "1"
os.makedirs(d, exist_ok=True)
src = os.path.join(d, "in.txt"); open(src, "w").write("x" * 64)
time.sleep(1.0)  # the guard attaches during this second
end = time.monotonic() + secs
ops = 0
while time.monotonic() < end:
    for _ in range(200):
        if uniq:  # a new file every time: nothing for the kernel to coalesce
            p = os.path.join(d, f"u{ops}.txt")
            with open(p, "w") as f:
                f.write("y")
            open(p).read()
            os.unlink(p)
            ops += 3
        else:
            open(src).read()
            with open(os.path.join(d, f"o{ops % 20}.txt"), "w") as f:
                f.write("y")
            ops += 2
    if kids and ops % 2000 == 0:
        for _ in range(kids):
            subprocess.run(["/bin/true"])
        try:
            s = socket.socket(); s.settimeout(0.05); s.connect(("127.0.0.1", 9)); s.close()
        except OSError:
            pass
    if rate:
        time.sleep(200 * 2 / rate)  # pace the agent to about `rate` operations per second
print(ops)
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agents", type=int, default=50)
    ap.add_argument("--duration", type=float, default=15.0)
    ap.add_argument("--children", type=int, default=2, help="short-lived child processes per burst")
    ap.add_argument("--agent-rate", type=float, default=0.0, help="pace each agent to about this many ops/s (0: flat out)")
    ap.add_argument("--unique", action="store_true", help="every operation touches a new file (defeats coalescing: the hard case)")
    ap.add_argument("--rate", type=int, default=None, help="bulk events/s per agent (default: the helper's)")
    ap.add_argument("--loader", default=None, help="helper command (default: ebpf/build/cassandra-ebpf)")
    a = ap.parse_args()

    loader = a.loader.split() if a.loader else [str(Path(__file__).resolve().parent.parent / "ebpf/build/cassandra-ebpf")]
    c = EbpfCollector(command=loader)
    lags: list[float] = []
    counts = {"events": 0}

    def sample(_root: int, ev: dict) -> None:
        counts["events"] += 1
        if counts["events"] % 50 == 0 and "ts" in ev:  # sample the lag, the clocks are both CLOCK_MONOTONIC
            lags.append((time.monotonic_ns() - int(ev["ts"])) / 1e6)

    c.listeners.append(sample)
    try:
        c.start()
    except Exception as exc:  # noqa: BLE001
        print(f"cannot start the helper: {exc}", file=sys.stderr)
        return 2
    if a.rate is not None:
        c.set_rate(a.rate)

    tmp = tempfile.mkdtemp(prefix="cass-load-")
    procs = []
    t0 = time.monotonic()
    for i in range(a.agents):
        p = subprocess.Popen([sys.executable, "-c", WORKER, os.path.join(tmp, f"a{i}"), str(a.duration), str(a.children), str(a.agent_rate), "1" if a.unique else "0"],
                             stdout=subprocess.PIPE, text=True)
        procs.append(p)
        c.track(p.pid)
    ops = []
    for p in procs:
        out, _ = p.communicate(timeout=a.duration + 120)
        ops.append(int(out.strip() or 0))
    wall = time.monotonic() - t0 - 1.0
    time.sleep(2.5)  # let the helper's last stats and loss lines arrive
    stats, loss = c.stats(), c.loss()
    c.stop()

    full = sum(f for f, _ in loss.values())
    limited = sum(l for _, l in loss.values())
    worst = sorted(loss.items(), key=lambda kv: -(kv[1][0] + kv[1][1]))[:3]
    print(f"agents {a.agents}, {a.duration:.0f}s, children/burst {a.children}")
    print(f"agent work done        {sum(ops):>12,} ops  ({sum(ops)/max(wall, 1e-9):,.0f} ops/s total, {statistics.mean(ops)/max(wall, 1e-9):,.0f}/agent)")
    print(f"events read by Python  {counts['events']:>12,}  ({counts['events']/max(wall, 1e-9):,.0f}/s)")
    print(f"kernel emitted/dropped {stats.get('emitted', 0):>12,} / {stats.get('dropped', 0):,}   filtered {stats.get('filtered', 0):,}  coalesced {stats.get('coalesced', 0):,}")
    print(f"lost: ring buffer full {full:>12,}   rate limited {limited:,}")
    if lags:
        lags.sort()
        print(f"delivery lag (ms)      p50 {lags[len(lags)//2]:.1f}   p99 {lags[int(len(lags)*0.99)]:.1f}   max {lags[-1]:.1f}")
    for root, (f, l) in worst:
        if f or l:
            print(f"  agent {root}: ringfull {f:,} limited {l:,}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
