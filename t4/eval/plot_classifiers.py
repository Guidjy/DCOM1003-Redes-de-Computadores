"""Decision tree vs random forest, as exported to the switch -> results/fig_dt_vs_rf.png."""
import json, os, sys
import joblib, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "eval", "results")
sys.path.insert(0, os.path.join(ROOT, "ml"))
import p4gen

test = pd.read_csv(os.path.join(ROOT, "ml", "test_vectors.csv"))
keys = ["run_id", "host_idx", "win_id"]
# same weighting as train.ipynb: one vote per host-window, classes balanced
w = 1.0 / test.groupby(keys).label.transform("size")
tot = w.groupby(test.label).sum()
w *= test.label.map(tot.sum() / (2 * tot))
online = pd.read_csv(os.path.join(R, "online_by_condition.csv")).set_index(["condition", "runs"])

models = [("dt", "Decision tree", "#2a78d6", "o"), ("rf", "Random forest", "#eb6834", "s")]
res = {}
for k, *_ in models:
    b = joblib.load(os.path.join(ROOT, "ml", "models", f"{k}.joblib"))
    pred = p4gen.sklearn_predict(b, test[b["features"]].to_numpy())
    blocked = test.assign(p=pred).groupby(keys).agg(label=("label", "first"), p=("p", "max"))
    res[k] = {
        "scores": [f(test.label, pred, sample_weight=w) for f in (precision_score, recall_score, f1_score)],
        "blocked": [100 * blocked[blocked.label == 0].p.mean()]
                   + [100 * online.loc[(k, r), "benign_false_block_rate"] for r in ("attack", "benign_only")],
        "size": p4gen.count_conditions(b),
    }
    print(k, json.dumps(res[k], default=float))

INK, MUTED, GRID, BG = "#0b0b0b", "#52514e", "#e4e3df", "#fcfcfb"
plt.rcParams.update({"font.size": 10, "text.color": INK, "axes.labelcolor": MUTED,
                     "xtick.color": MUTED, "ytick.color": MUTED, "axes.edgecolor": GRID,
                     "figure.facecolor": BG, "axes.facecolor": BG})
fig, ax = plt.subplots(1, 3, figsize=(13, 4.4), gridspec_kw={"width_ratios": [1.1, 1.2, 0.7]})
x = np.arange(3)
for i, (k, name, c, m) in enumerate(models):
    off = (i - 0.5) * 0.3
    ax[0].plot(x + off, res[k]["scores"], m, color=c, ms=9, label=name)
    for xx, v in zip(x + off, res[k]["scores"]):
        ax[0].annotate(f"{v:.3f}", (xx, v), (0, -15), textcoords="offset points", ha="center", fontsize=9)
    bars = ax[1].bar(x + (i - 0.5) * 0.36, res[k]["blocked"], 0.34, color=c)
    ax[1].bar_label(bars, fmt="%.1f%%", padding=2, fontsize=9)
    bars = ax[2].bar(i, res[k]["size"], 0.55, color=c)
    ax[2].bar_label(bars, padding=2, fontsize=9)

ax[0].set_xticks(x, ["Precision", "Recall", "F1"]); ax[0].set_xlim(-0.5, 2.5); ax[0].set_ylim(0.95, 1.003)
ax[0].set_title("Offline detection, per snapshot\n(higher is better; axis starts at 0.95)", fontsize=10)
ax[1].set_xticks(x, ["Offline\ntest runs", "Online\nwith attack", "Online\nbenign only"])
ax[1].set_title("Benign windows falsely blocked, %\n(lower is better)", fontsize=10)
ax[1].set_ylim(0, 1.18 * max(max(r["blocked"]) for r in res.values()))
ax[2].set_xticks([0, 1], ["Tree", "Forest"]); ax[2].set_ylim(0, 180)
ax[2].set_title("Conditions in generated P4\n(lower is cheaper)", fontsize=10)
for a in ax:
    a.spines[["top", "right", "left"]].set_visible(False)
    a.grid(axis="y", color=GRID, lw=0.8); a.set_axisbelow(True); a.tick_params(length=0)
assert ax[0].get_ylim()[0] < min(min(r["scores"]) for r in res.values())
fig.legend(*ax[0].get_legend_handles_labels(), loc="lower center", ncol=2, frameon=False)
fig.suptitle("Decision tree vs random forest (final 15-feature models)", fontsize=13)
fig.tight_layout(rect=(0, 0.07, 1, 0.97), w_pad=3)
fig.savefig(os.path.join(R, "fig_dt_vs_rf.png"), dpi=150)
