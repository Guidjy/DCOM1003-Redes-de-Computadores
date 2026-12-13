"""One summary figure per experiment -> results/fig_summary_{a,b}.{png,svg}."""
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

R = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
INK, MUTED, GRID = "#0b0b0b", "#52514e", "#e4e3df"
GREY, DARK, GREEN, BLUE, ORANGE = "#a8a69e", "#52514e", "#1baf7a", "#2a78d6", "#eb6834"
plt.rcParams.update({"font.size": 10, "text.color": INK, "axes.labelcolor": MUTED, "axes.titlesize": 10.5,
                     "xtick.color": MUTED, "ytick.color": MUTED, "axes.edgecolor": GRID})


def tidy(a, title):
    a.set_title(title)
    a.spines[["top", "right", "left"]].set_visible(False)
    a.grid(axis="y", color=GRID, lw=0.8); a.set_axisbelow(True); a.tick_params(length=0, which="both")


def save(fig, name):
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(R, f"fig_summary_{name}.{ext}"), dpi=130)
    plt.close(fig)


# ------------------------------------------------------------ experiment A
pa = pd.read_csv(os.path.join(R, "perf_a.csv")).set_index("variant")
V = [("P0", "P0 forward only", DARK, "-"), ("P1", "P1 features, no model", GREEN, "-"),
     ("P2", "P2 decision tree", BLUE, "-"), ("P3", "P3 random forest", ORANGE, "-"),
     ("P2e", "P2e tree, every packet", BLUE, "--"), ("P3e", "P3e forest, every packet", ORANGE, "--")]
names = [v[0] for v in V]
fig, ax = plt.subplots(2, 3, figsize=(15, 8.5), layout="constrained")
for a, col, title, fmt in [(ax[0, 0], "max_pps", "Max packet rate with < 1% loss (packets/s)", "{:,.0f}"),
                           (ax[0, 1], "iperf_mbps", "iperf TCP throughput (Mbit/s)", "{:.0f}")]:
    for i, (v, _, c, ls) in enumerate(V):
        y, e = pa.loc[v, col + "_mean"], pa.loc[v, col + "_ci95"]
        a.bar(i, y, 0.7, color=c, alpha=0.6 if ls == "--" else 1, yerr=e, capsize=3, ecolor=INK)
        a.annotate(fmt.format(y), (i, y), (4, 2), textcoords="offset points", ha="left", va="bottom", fontsize=9)
    a.set_xticks(range(len(V)), names); a.margins(y=0.12); tidy(a, title)
y = [pa.loc[v, "bmv2_conditionals"] for v in names]
b = ax[0, 2].bar(range(len(V)), y, 0.7, color=[v[2] for v in V])
for bar, v in zip(b, V):
    bar.set_alpha(0.6 if v[3] == "--" else 1)
ax[0, 2].bar_label(b, padding=2, fontsize=9); ax[0, 2].set_xticks(range(len(V)), names); ax[0, 2].margins(y=0.12)
tidy(ax[0, 2], "Program size (BMv2 conditionals)")

loads = np.array([10, 50, 90])
for a, col, title, ci in [(ax[1, 0], "proc_mean_us", "Mean processing delay (µs, log scale; 95% CI)", True),
                          (ax[1, 1], "proc_p99_us", "p99 processing delay (µs, log scale; 95% CI)", True),
                          (ax[1, 2], "loss_pct", "Packet loss (%; 95% CI)", True)]:
    for i, (v, label, c, ls) in enumerate(V):
        y = np.array([pa.loc[v, f"l{l}_{col}"] for l in loads])
        e = np.array([pa.loc[v, f"l{l}_{col}_ci95"] for l in loads])
        low = np.minimum(e, y * (0.9 if "proc" in col else 1))
        a.errorbar(loads + (i - 2.5) * 1.6, y, yerr=[low, e], color=c, ls=ls, marker="o", ms=5, lw=2,
                   capsize=2, elinewidth=0.8, label=label)
    if "proc" in col:
        a.set_yscale("log")
        a.yaxis.set_major_formatter(matplotlib.ticker.FuncFormatter(lambda v, _: f"{v:,.0f}"))
    a.set_xticks(loads, [f"{l}%" for l in loads]); a.set_xlabel("offered load (% of P0's max rate)")
    tidy(a, title)
fig.legend(*ax[1, 0].get_legend_handles_labels(), loc="outside lower center", ncol=6, frameon=False)
fig.suptitle("Experiment A: what the detector costs the switch (BMv2 in a VM, no attack)", fontsize=14)
save(fig, "a")

# ------------------------------------------------------------ experiment B
by = pd.read_csv(os.path.join(R, "online_by_condition.csv")).set_index(["condition", "runs"])
det = pd.read_csv(os.path.join(R, "online_detection.csv"))
C = [("no_attack", "No\nattack", GREY), ("no_defence", "Attack,\nno defence", DARK),
     ("dt", "Attack,\ntree", BLUE), ("rf", "Attack,\nforest", ORANGE)]
fig, ax = plt.subplots(2, 3, figsize=(15, 8.5), layout="constrained")
for a, col, title, k, fmt in [(ax[0, 0], "benign_success", "Benign requests that succeed (%)\nhigher is better", 100, "{:.0f}%"),
                              (ax[0, 1], "benign_p95_s", "Benign p95 latency (s)\nlower is better", 1, "{:.2f}"),
                              (ax[0, 2], "probe_total_p95", "Probe p95 response time (s)\nlower is better", 1, "{:.2f}")]:
    for i, (c, _, color) in enumerate(C):
        y, e = k * by.loc[(c, "attack"), col], k * by.loc[(c, "attack"), col + "_ci95"]
        a.bar(i, y, 0.65, color=color, yerr=e, capsize=3, ecolor=INK)
        a.annotate(fmt.format(y), (i, y), (4, 2), textcoords="offset points", ha="left", va="bottom", fontsize=9)
    a.set_xticks(range(4), [c[1] for c in C]); a.margins(y=0.12); tidy(a, title)

models = [("dt", "Decision tree", BLUE), ("rf", "Random forest", ORANGE)]
types = [("syn_flood", "SYN\nflood"), ("ack_flood", "ACK\nflood"), ("rst_flood", "RST\nflood"),
         ("http_flood", "HTTP\nflood"), ("port_scan", "Port\nscan"), ("conn_exhaustion", "Slow-\nloris")]
x = np.arange(len(types))
for i, (m, label, color) in enumerate(models):
    d = det[det.condition == m].groupby("attack_type")
    off = (i - 0.5) * 0.38
    for a, s, fmt in [(ax[1, 0], d.ttd_s.median(), "%.2f"), (ax[1, 1], 100 * d.blocked_share.median(), "%.0f")]:
        b = a.bar(x + off, [s[t] for t, _ in types], 0.36, color=color, label=label)
        a.bar_label(b, fmt=fmt, padding=2, fontsize=8)
    y = [100 * by.loc[(m, r), "benign_false_block_rate"] for r in ("attack", "benign_only")]
    b = ax[1, 2].bar(np.arange(2) + off, y, 0.36, color=color)
    ax[1, 2].bar_label(b, fmt="%.1f%%", padding=2, fontsize=9)
detected = 100 * det.detected.mean()
for a, title in [(ax[1, 0], "Median time to detection (s)\nlower is better"),
                 (ax[1, 1], "Attacker packets dropped (%, median)\nhigher is better")]:
    a.set_xticks(x, [t[1] for t in types]); a.margins(y=0.12); tidy(a, title)
ax[1, 2].set_xticks([0, 1], ["Attack runs", "Benign-only runs"]); ax[1, 2].margins(y=0.12)
tidy(ax[1, 2], "Benign windows falsely blocked (%)\nlower is better")
fig.legend(*ax[1, 0].get_legend_handles_labels(), loc="outside lower center", ncol=2, frameon=False)
fig.suptitle(f"Experiment B: effect under attack (top: error bars are 95% CI; "
             f"{detected:.0f}% of attacker windows detected)", fontsize=14)
save(fig, "b")
