#!/usr/bin/env python3
"""Writes eval/plots.ipynb (charts from PLAN.md's Evaluation and Performance sections).
Run after eval/summarize.py and perf/throughput.py:
  python3 eval/build_plots.py && jupyter nbconvert --to notebook --execute --inplace eval/plots.ipynb
"""
import os

import nbformat as nbf

HERE = os.path.dirname(os.path.abspath(__file__))
cells = []


def md(s):
    cells.append(nbf.v4.new_markdown_cell(s.strip()))


def code(s):
    cells.append(nbf.v4.new_code_cell(s.strip()))


md("""
# Evaluation and performance charts
Inputs: `eval/results/*.csv` (from `eval/summarize.py`, `perf/throughput.py`,
`perf/capacity.py` and `ml/train.ipynb`) and the raw run directories in `eval/runs/`.
Every figure is also saved to `eval/results/fig_*.png`.
""")
code("""
import glob, json, os, sys
import numpy as np, pandas as pd, yaml
import matplotlib.pyplot as plt
ROOT = os.path.abspath("..") if os.path.basename(os.getcwd()) == "eval" else os.getcwd()
R = os.path.join(ROOT, "eval", "results")
COND = ["no_attack", "no_defence", "dt", "rf"]
LABEL = {"no_attack": "no attack", "no_defence": "attack, no defence", "dt": "attack, decision tree", "rf": "attack, random forest"}
COLOR = {"no_attack": "#4c9f70", "no_defence": "#c44e52", "dt": "#4c72b0", "rf": "#8172b2"}
def save(name): plt.savefig(os.path.join(R, f"fig_{name}.png"), dpi=110, bbox_inches="tight")
per = pd.read_csv(os.path.join(R, "online_per_run.csv"))
agg = pd.read_csv(os.path.join(R, "online_by_condition.csv"))
display(agg[["condition", "runs", "n", "benign_success", "benign_p95_s", "benign_goodput_kBps",
             "probe_total_p95", "probe_fail", "benign_false_block_rate", "switch_cpu_pct"]].round(3))
""")

md("## Benign experience per scenario (attack runs)\nEach test run mixes three attack types, so the groups are runs, labelled by their attack mix.")
code("""
att = per[per.benign_only_run == 0].copy()
att["label"] = att.run_id.map(lambda r: f"run {r}") + "\\n" + att.attacks.str.replace("+", "\\n")
runs = sorted(att.run_id.unique()); w = 0.2
fig, axes = plt.subplots(2, 1, figsize=(max(10, 1.6 * len(runs)), 8), sharex=True)
for k, c in enumerate(COND):
    g = att[att.condition == c].set_index("run_id").reindex(runs)
    x = np.arange(len(runs)) + (k - 1.5) * w
    axes[0].bar(x, g.benign_p95_s, w, label=LABEL[c], color=COLOR[c])
    axes[1].bar(x, 100 * g.benign_success, w, label=LABEL[c], color=COLOR[c])
axes[0].set_ylabel("benign p95 latency (s)"); axes[1].set_ylabel("benign requests OK (%)")
labels = att.drop_duplicates("run_id").set_index("run_id").reindex(runs).label
axes[1].set_xticks(np.arange(len(runs))); axes[1].set_xticklabels(labels, fontsize=7)
axes[0].legend(ncol=4, fontsize=8); save("benign_by_run"); plt.show()
""")

md("## Response time over one run with an HTTP flood\nProbe client (curl once per second). Dotted lines: the HTTP-flood attacker's window boundaries (from window-end digests).")
code("""
cand = per[(per.benign_only_run == 0) & per.attacks.str.contains("http_flood")].run_id.unique()
if len(cand):
    rid = int(sorted(cand)[0])
    fig, ax = plt.subplots(figsize=(12, 4))
    for c in COND:
        d = os.path.join(ROOT, "eval", "runs", c, f"run_{rid:03d}")
        if not os.path.exists(os.path.join(d, "switch.json")): continue
        info = json.load(open(os.path.join(d, "switch.json")))
        pr = pd.read_csv(os.path.join(d, "logs", f"probe_{info['probe_host']}.csv"))
        t = pr.ts - info["t_start"]
        y = np.where(pr.ok == 1, pr.total_s, 5.0)
        ax.plot(t, y, label=LABEL[c], color=COLOR[c], lw=1)
        if c == "dt":   # window boundaries of the HTTP-flood host (wall time the digest arrived)
            scn = yaml.safe_load(open(os.path.join(d, "scenario.yaml")))
            h = [int(n[1:]) for n, v in scn["hosts"].items() if v["role"] == "http_flood"][0]
            ev = pd.read_csv(os.path.join(d, "events.csv"))
            for ts in ev[(ev.event == "window_end") & (ev.host_idx == h)].rx_wall:
                ax.axvline(ts - info["t_start"], ls=":", c="gray", lw=0.8)
    ax.set_xlabel("time since start (s)"); ax.set_ylabel("probe response time (s), failures at 5 s")
    ax.set_title(f"run {rid}"); ax.legend(fontsize=8); save("timeseries_http_flood"); plt.show()
""")

md("## Detection: recall against intensity (offline test set and online)")
code("""
pl = pd.read_csv(os.path.join(R, "test_recall_by_level.csv"))
fig, axes = plt.subplots(1, 2, figsize=(13, 4), sharey=True)
for m, ax in zip(["dt", "rf"], axes):
    for at, g in pl.groupby("attack_type"):
        ax.plot(g.level, g[m], marker="o", label=at)
    ax.set_title(f"{m.upper()} (offline, held-out runs)"); ax.set_xlabel("intensity level (0 aggressive ... 3 slowest)")
    ax.set_xticks([0, 1, 2, 3])
axes[0].set_ylabel("attack windows detected"); axes[1].legend(fontsize=8); save("recall_vs_intensity"); plt.show()
det_p = os.path.join(R, "online_detection.csv")
if os.path.exists(det_p):
    det = pd.read_csv(det_p); det = det[det.condition.isin(["dt", "rf"])]
    t = det.groupby(["condition", "attack_type"]).agg(windows=("detected", "size"), detected=("detected", "mean"),
          ttd_median_s=("ttd_s", "median"), ttd_p90_s=("ttd_s", lambda s: s.quantile(.9)),
          ttd_median_pkts=("ttd_pkts", "median"), attack_pkts_dropped=("blocked_share", "mean")).round(3)
    display(t)
""")

md("## Model size against accuracy (hyperparameter sweeps)")
code("""
dt_cv, rf_cv = pd.read_csv(os.path.join(R, "cv_dt.csv")), pd.read_csv(os.path.join(R, "cv_rf.csv"))
fig, ax = plt.subplots(figsize=(7, 4))
ax.scatter(dt_cv.conditions, dt_cv.f1, s=16, label="decision tree"); ax.scatter(rf_cv.conditions, rf_cv.f1, s=16, marker="x", label="random forest")
meta = json.load(open(os.path.join(ROOT, "ml", "models", "meta.json")))
for k, mk in [("dt", "o"), ("rf", "X")]:
    ax.scatter([meta[k]["conditions"]], [meta[k]["test_snap_f1"]], s=120, marker=mk, edgecolor="k", facecolor="none")
ax.set_xscale("log"); ax.set_xlabel("conditions in generated P4"); ax.set_ylabel("F1 (CV; ringed = chosen, test)")
ax.legend(); save("f1_vs_size"); plt.show()
""")

md("## Experiment A: what the model costs the switch")
code("""
pa_p = os.path.join(R, "perf_a.csv")
if os.path.exists(pa_p):
    pa = pd.read_csv(pa_p).set_index("variant").sort_index()
    cols = [c for c in ["max_pps_mean", "max_pps_ci95", "iperf_mbps_mean", "iperf_mbps_ci95", "l50_proc_mean_us", "l50_proc_p99_us",
                        "l50_proc_jitter_pdv_us", "l50_owd_jitter_rfc3550_us", "l50_cpu_pct", "l50_rss_mb", "register_bytes",
                        "bmv2_conditionals", "json_bytes", "compile_s"] if c in pa.columns]
    display(pa[cols])
    fig, ax = plt.subplots(1, 2, figsize=(13, 4))
    for v in pa.index:
        loads = [l for l in (10, 50, 90) if f"l{l}_proc_mean_us" in pa.columns]
        ax[0].errorbar(loads, [pa.loc[v, f"l{l}_proc_mean_us"] for l in loads],
                       yerr=[pa.loc[v, f"l{l}_proc_mean_us_ci95"] for l in loads], marker="o", capsize=3, label=v)
        ax[1].plot(loads, [pa.loc[v, f"l{l}_proc_p99_us"] for l in loads], marker="o", label=v)
    ax[0].set_ylabel("mean processing delay (us)"); ax[1].set_ylabel("p99 processing delay (us)")
    for a in ax: a.set_xlabel("offered load (% of P0's max packet rate)"); a.legend()
    save("delay_vs_load"); plt.show()
""")

md("## Experiment B: response time and failures under attack")
code("""
att = per[per.benign_only_run == 0]
fig, axes = plt.subplots(1, 3, figsize=(15, 4))
for k, (m, lab) in enumerate([("probe_total_p95", "probe p95 response time (s)"), ("probe_fail", "probe failure rate"),
                               ("switch_cpu_pct", "switch CPU (%)")]):
    g = att.groupby("condition")[m]
    mean = g.mean().reindex(COND); err = 1.96 * g.std().reindex(COND) / np.sqrt(g.size().reindex(COND))
    axes[k].bar(range(4), mean, yerr=err, color=[COLOR[c] for c in COND], capsize=4)
    axes[k].set_xticks(range(4)); axes[k].set_xticklabels([LABEL[c].replace(", ", "\\n") for c in COND], fontsize=8)
    axes[k].set_ylabel(lab)
save("experiment_b"); plt.show()
cols = ["probe_connect_p50", "probe_connect_p95", "probe_ttfb_p50", "probe_ttfb_p95", "probe_total_p50", "probe_total_p95",
        "probe_total_p99", "probe_fail", "probe_jitter_std_s", "probe_jitter_p95_p50_s", "gunicorn_cpu_pct",
        "srv_syn_recv", "srv_estab", "srv_link_util", "srv_link_drops_per_s", "switch_qdepth_max", "switch_rss_mb"]
display(agg[agg.runs == "attack"].set_index("condition")[[c for c in cols if c in agg.columns]].round(3).T)
""")

nb = nbf.v4.new_notebook()
nb["cells"] = cells
nb["metadata"]["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
nbf.write(nb, os.path.join(HERE, "plots.ipynb"))
print("wrote eval/plots.ipynb with", len(cells), "cells")
