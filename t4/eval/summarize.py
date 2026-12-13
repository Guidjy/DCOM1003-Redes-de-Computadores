#!/usr/bin/env python3
"""Summarise the online evaluation runs (eval/runs/<condition>/run_XXX/).

Writes eval/results/:
  online_per_run.csv      one row per (condition, run): benign success / goodput / latency,
                          probe response times, false blocks, detection, resources
  online_by_condition.csv the same aggregated per condition (attack runs and benign-only
                          runs separately), with 95% confidence intervals across runs
  online_detection.csv    per attacker window: time to detection, share of packets dropped

  python3 eval/summarize.py
"""
import glob
import json
import os
import sys

import numpy as np
import pandas as pd
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RUNS = os.path.join(HERE, "runs")
sys.path.insert(0, os.path.join(ROOT, "traffic"))
import orchestrate  # noqa: E402  (draw_scenario: the original attack mix of a run id)
OUT = os.path.join(HERE, "results")
TICK_S = 1.024 / 1000            # win_age_ms unit in seconds


def ci95(x):
    x = np.asarray([v for v in x if pd.notna(v)], dtype=float)
    return 1.96 * x.std(ddof=1) / np.sqrt(len(x)) if len(x) > 1 else 0.0


def benign_logs(d, scn, t_start, duration):
    rows = []
    for name, h in scn["hosts"].items():
        if h["role"] != "benign":
            continue
        p = os.path.join(d, "logs", f"{name}_benign.csv")
        if os.path.exists(p) and os.path.getsize(p) > 0:
            df = pd.read_csv(p)
            df["host"] = name
            rows.append(df)
    if not rows:
        return {}
    b = pd.concat(rows)
    ok = b[b.ok == 1]
    return {"benign_requests": len(b), "benign_success": b.ok.mean(),
            "benign_goodput_kBps": ok.bytes.sum() / duration / 1000,
            "benign_p50_s": b.latency_s.quantile(0.5), "benign_p95_s": b.latency_s.quantile(0.95),
            "benign_ok_p95_s": ok.latency_s.quantile(0.95) if len(ok) else np.nan}


def probe(d, host):
    p = os.path.join(d, "logs", f"probe_{host}.csv")
    if not os.path.exists(p):
        return {}
    pr = pd.read_csv(p)
    ok = pr[pr.ok == 1]
    out = {"probe_n": len(pr), "probe_fail": 1 - pr.ok.mean()}
    for col in ("connect_s", "ttfb_s", "total_s"):
        for q in (50, 95, 99):
            out[f"probe_{col[:-2]}_p{q}"] = ok[col].quantile(q / 100) if len(ok) else np.nan
    out["probe_jitter_std_s"] = ok.total_s.std() if len(ok) > 1 else np.nan
    out["probe_jitter_p95_p50_s"] = (ok.total_s.quantile(.95) - ok.total_s.quantile(.5)) \
        if len(ok) else np.nan
    return out


def events(d, scn, probe_host=""):
    p = os.path.join(d, "events.csv")
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return {}, []
    e = pd.read_csv(p)
    blocks = e[e.event == "block"]
    ends = e[e.event == "window_end"]
    # observed windows: every closed window (window_end) plus each host's last, open window
    wins = set(zip(ends.host_idx, ends.win_id))
    for h, g in ends.groupby("host_idx"):
        wins.add((h, g.win_id.max() + 1))
    wins |= set(zip(blocks.host_idx, blocks.win_id))
    role = {int(n[1:]): h["role"] for n, h in scn["hosts"].items()}
    benign_wins = {w for w in wins if role.get(w[0]) == "benign"}
    blocked = set(zip(blocks.host_idx, blocks.win_id))
    out = {"benign_windows": len(benign_wins),
           "benign_false_blocks": len(benign_wins & blocked),
           "benign_false_block_rate": len(benign_wins & blocked) / len(benign_wins)
           if benign_wins else np.nan}
    # the probe host's traffic (benign user + a new connection every second) has no
    # counterpart in the training data, so report the other benign hosts separately too
    ph = int(probe_host[1:]) if probe_host else -1
    other = {w for w in benign_wins if w[0] != ph}
    out["probe_host_false_blocks"] = len({w for w in benign_wins if w[0] == ph} & blocked)
    out["benign_false_block_rate_excl_probe"] = len(other & blocked) / len(other) \
        if other else np.nan
    det = []
    att = ends[ends.role == "attacker"]
    for (h, w), g in att.groupby(["host_idx", "win_id"]):
        r = g.iloc[0]
        b = blocks[(blocks.host_idx == h) & (blocks.win_id == w)]
        det.append({"host_idx": h, "win_id": w, "attack_type": r.attack_type,
                    "intensity": r.intensity, "level": r.level, "c2s_pkts": r.c2s_pkts,
                    "dropped": r.dropped,
                    "blocked_share": r.dropped / r.c2s_pkts if r.c2s_pkts else np.nan,
                    "detected": int(len(b) > 0),
                    "ttd_s": b.win_age_ms.iloc[0] * TICK_S if len(b) else np.nan,
                    "ttd_pkts": b.c2s_pkts.iloc[0] if len(b) else np.nan,
                    "first_window": int(w == att[att.host_idx == h].win_id.min())})
    return out, det


def resources(d, srv_bw):
    p = os.path.join(d, "resources.csv")
    if not os.path.exists(p):
        return {}
    r = pd.read_csv(p)
    if len(r) < 3:
        return {}
    dt = r.ts.diff()
    util = (r.tc_bytes.diff() * 8 / dt / 1e6 / srv_bw).clip(lower=0)
    return {"switch_cpu_pct": r.switch_cpu_pct.mean(), "switch_rss_mb": r.switch_rss_mb.max(),
            "gunicorn_cpu_pct": r.gunicorn_cpu_pct.mean(), "srv_syn_recv": r.srv_syn_recv.mean(),
            "srv_estab": r.srv_estab.mean(), "srv_link_util": util.mean(),
            "srv_link_drops_per_s": (r.tc_drops.iloc[-1] - r.tc_drops.iloc[0]) /
            (r.ts.iloc[-1] - r.ts.iloc[0])}


def main():
    os.makedirs(OUT, exist_ok=True)
    rows, dets = [], []
    for d in sorted(glob.glob(os.path.join(RUNS, "*", "run_*"))):
        sp = os.path.join(d, "switch.json")
        if not os.path.exists(sp):
            continue
        info = json.load(open(sp))
        scn = yaml.safe_load(open(os.path.join(d, "scenario.yaml")))
        cond = info.get("condition", os.path.basename(os.path.dirname(d)))
        orig_attacks = sorted(h["role"] for h in orchestrate.draw_scenario(info["run_id"])["hosts"].values()
                              if h["role"] != "benign")
        row = {"condition": cond, "run_id": info["run_id"], "attacks": "+".join(orig_attacks) or "benign_only",
               "benign_only_run": int(not orig_attacks), "switch_loss_pct": info.get("switch_loss_pct"),
               "max_stall_s": info.get("max_stall_s")}
        row.update(benign_logs(d, scn, info["t_start"], info["duration"]))
        row.update(probe(d, info.get("probe_host", "")))
        ev, det = events(d, scn, info.get("probe_host", ""))
        row.update(ev)
        row.update(resources(d, info.get("srv_bw", 5)))
        q = info.get("registers", {}).get("qmax_by_sec_nonzero", {})
        row["switch_qdepth_max"] = max(q.values()) if q else 0
        rows.append(row)
        for x in det:
            dets.append({"condition": cond, "run_id": info["run_id"], **x})
    if not rows:
        print("no eval runs found")
        return
    per = pd.DataFrame(rows)
    per.to_csv(os.path.join(OUT, "online_per_run.csv"), index=False)
    metrics = [c for c in per.columns if c not in ("condition", "run_id", "attacks", "benign_only_run")]
    agg = []
    for (cond, bo), g in per.groupby(["condition", "benign_only_run"]):
        r = {"condition": cond, "runs": "benign_only" if bo else "attack", "n": len(g)}
        for m in metrics:
            r[m] = g[m].mean()
            r[m + "_ci95"] = ci95(g[m])
        agg.append(r)
    agg = pd.DataFrame(agg)
    order = {"no_attack": 0, "no_defence": 1, "dt": 2, "rf": 3}
    agg = agg.sort_values(["runs", "condition"], key=lambda s: s.map(order) if s.name == "condition" else s)
    agg.to_csv(os.path.join(OUT, "online_by_condition.csv"), index=False)
    if dets:
        det = pd.DataFrame(dets)
        det.to_csv(os.path.join(OUT, "online_detection.csv"), index=False)
        det_def = det[det.condition.isin(["dt", "rf"])]
        if len(det_def):
            print(det_def.groupby(["condition", "attack_type"]).agg(
                windows=("detected", "size"), detected=("detected", "mean"),
                ttd_median_s=("ttd_s", "median"), blocked_share=("blocked_share", "mean")).round(3))
    cols = ["condition", "runs", "n", "benign_success", "benign_p95_s", "benign_goodput_kBps",
            "probe_total_p95", "probe_fail", "benign_false_block_rate", "switch_cpu_pct"]
    print(agg[[c for c in cols if c in agg.columns]].round(3).to_string(index=False))


if __name__ == "__main__":
    main()
