#!/usr/bin/env python3
"""Online evaluation + performance experiment B (PLAN.md, Evaluation / Performance).

Replays the held-out test scenarios (ml/test_runs.json) under four conditions:
  no_attack   main_none, mode 0, attacker slots silenced
  no_defence  main_none, mode 0, attacks running
  dt          main_dt,   mode 2 (enforce)
  rf          main_rf,   mode 2 (enforce)
Benign-only test runs are replayed under no_defence, dt and rf (false-block check on an
uncongested network). Each run also gets the 1 Hz probe client and resource sampler.

  sudo $(which python3) eval/run_eval.py [--duration 180] [--conditions no_attack,dt]
Output: eval/runs/<condition>/run_XXX/ (same layout as runs/, plus probe and resources).
"""
import argparse
import copy
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "traffic"))
sys.path.insert(0, os.path.join(ROOT, "perf"))
import orchestrate  # noqa: E402
from sample_resources import ProbeHook, ResourceSampler  # noqa: E402

CONDITIONS = {
    "no_attack": ("main_none", 0),
    "no_defence": ("main_none", 0),
    "dt": ("main_dt", 2),
    "rf": ("main_rf", 2),
}


def silence_attackers(scn):
    s = copy.deepcopy(scn)
    for h in s["hosts"].values():
        if h["role"] != "benign":
            h.clear()
            h["role"] = "idle"
    return s


def one(cond, run_id, duration, outroot):
    """Runs in a child process (fresh Mininet each time)."""
    prog, mode = CONDITIONS[cond]
    scn = orchestrate.draw_scenario(run_id)
    if cond == "no_attack":
        scn = silence_attackers(scn)
    out = os.path.join(outroot, cond, f"run_{run_id:03d}")
    os.makedirs(out, exist_ok=True)
    probe_host = next(n for n, h in scn["hosts"].items() if h["role"] == "benign")
    hooks = [ResourceSampler(), ProbeHook(probe_host, duration, sys.executable)]
    info = orchestrate.run_scenario(scn, os.path.join(ROOT, "build", f"{prog}.json"), mode,
                                    duration, out, hooks=hooks)
    info["condition"] = cond
    info["probe_host"] = probe_host
    with open(os.path.join(out, "switch.json"), "w") as f:
        json.dump(info, f, indent=1)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=int, default=180)
    ap.add_argument("--conditions", default=",".join(CONDITIONS))
    ap.add_argument("--runs", default=None, help="override test runs, e.g. 3,9,14")
    ap.add_argument("--outdir", default=os.path.join(HERE, "runs"))
    ap.add_argument("--skip-existing", action="store_true")
    ap.add_argument("--attempts", type=int, default=3, help="tries per run when the VM freezes")
    ap.add_argument("--child", nargs=2, metavar=("COND", "RUN"), help=argparse.SUPPRESS)
    a = ap.parse_args()

    if a.child:
        info = one(a.child[0], int(a.child[1]), a.duration, a.outdir)
        print(json.dumps({k: info.get(k) for k in ("run_id", "condition", "switch_loss_pct",
                                                   "max_stall_s", "digests")}))
        return
    if a.runs:
        runs = orchestrate.parse_range(a.runs)
    else:
        with open(os.path.join(ROOT, "ml", "test_runs.json")) as f:
            runs = json.load(f)["test_runs"]
    conds = a.conditions.split(",")
    for run_id in runs:
        benign_only = all(h["role"] == "benign"
                          for h in orchestrate.draw_scenario(run_id)["hosts"].values())
        for cond in conds:
            if benign_only and cond == "no_attack":
                continue
            out = os.path.join(a.outdir, cond, f"run_{run_id:03d}")
            if a.skip_existing and os.path.exists(os.path.join(out, "switch.json")):
                continue
            for attempt in range(1, a.attempts + 1):
                t0 = time.time()
                p = subprocess.run([sys.executable, os.path.abspath(__file__), "--child", cond,
                                    str(run_id), "--duration", str(a.duration),
                                    "--outdir", a.outdir], capture_output=True, text=True)
                last = (p.stdout.strip().splitlines() or [""])[-1]
                print(f"[{time.strftime('%H:%M:%S')}] {cond:10s} run {run_id:03d} rc={p.returncode} "
                      f"{time.time() - t0:.0f}s {last}", flush=True)
                if p.returncode != 0:
                    os.makedirs(out, exist_ok=True)
                    with open(os.path.join(out, "error.txt"), "w") as f:
                        f.write(p.stdout + "\n" + p.stderr)
                    break
                with open(os.path.join(out, "switch.json")) as f:
                    stall = json.load(f).get("max_stall_s", 0.0)
                if stall <= orchestrate.STALL_LIMIT_S:
                    break
                keep = os.path.join(a.outdir, "_stalled", f"{cond}_run_{run_id:03d}_try{attempt}")
                os.makedirs(os.path.dirname(keep), exist_ok=True)
                shutil.rmtree(keep, ignore_errors=True)
                shutil.move(out, keep)
                print(f"    VM stall {stall:.1f}s: moved to {keep}"
                      + ("; retrying" if attempt < a.attempts else "; giving up"), flush=True)

if __name__ == "__main__":
    main()
