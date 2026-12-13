"""Draw the exported trees, simplified exactly as p4gen.py writes them to P4
-> results/fig_tree_{dt,rf}.{png,svg}."""
import math, os, sys
import joblib, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.path.join(ROOT, "eval", "results")
sys.path.insert(0, os.path.join(ROOT, "ml"))
import p4gen

CMAP = LinearSegmentedColormap.from_list("p", ["#9ec5f4", "#f0efec", "#f4a3a3"])


def build(t, node, names, key):
    """Mirror of p4gen._emit: returns ('leaf', value) or (label, yes_child, no_child)."""
    same = p4gen._leaves(t, node, key)
    if len(same) == 1:
        return ("leaf", next(iter(same)))
    thr = math.floor(t.threshold[node])
    if thr < 0:
        return build(t, t.children_right[node], names, key)
    return (f"{names[t.feature[node]]}\n≤ {thr}", build(t, t.children_left[node], names, key),
            build(t, t.children_right[node], names, key))


def layout(n, depth, next_x, out):
    if n[0] == "leaf":
        x = next_x[0]; next_x[0] += 1
        out.append((x, depth, n, []))
    else:
        kids = [layout(c, depth + 1, next_x, out) for c in n[1:]]
        x = sum(k[0] for k in kids) / 2
        out.append((x, depth, n, kids))
    return (x, depth)


def draw(ax, tree, leaf_style, width):
    nodes, count = [], [0]
    layout(tree, 0, count, nodes)
    shift = (width - count[0]) / 2
    for x, d, n, kids in nodes:
        for (cx, cd), word in zip(kids, ("yes", "no")):
            ax.plot([x + shift, cx + shift], [-d, -cd], color="#b5b3ac", lw=1, zorder=1)
            ax.text((x + cx) / 2 + shift, -(d + cd) / 2, word, fontsize=6, color="#52514e",
                    ha="center", va="center", bbox=dict(fc="white", ec="none", pad=0.5))
        text, color = leaf_style(n[1]) if n[0] == "leaf" else (n[0], "white")
        ax.text(x + shift, -d, text, fontsize=7, ha="center", va="center", zorder=2,
                bbox=dict(boxstyle="round,pad=0.3", fc=color, ec="#8a887f", lw=0.6))
    ax.set_xlim(-0.8, width - 0.2); ax.set_ylim(-max(d for _, d, _, _ in nodes) - 0.4, 0.5); ax.axis("off")
    return count[0]


def leaves(n):
    return 1 if n[0] == "leaf" else leaves(n[1]) + leaves(n[2])


NOTE = "bytes64 = bytes / 64;  win_age_ms is in units of 1.024 ms;  counters cover one host's current 30 s window"


def save(fig, name):
    for ext in ("png", "svg"):
        fig.savefig(os.path.join(R, f"fig_tree_{name}.{ext}"), dpi=130, bbox_inches="tight")
    plt.close(fig)


for kind in ("dt", "rf"):
    b = joblib.load(os.path.join(ROOT, "ml", "models", f"{kind}.joblib"))
    thr = b["threshold"]
    if kind == "dt":
        estimators = [b["model"]]
        key = lambda v: int(p4gen._p_anom(v) > thr)
        style = lambda v: ("ATTACK", "#f4a3a3") if v else ("benign", "#9ec5f4")
        title = f"Decision tree: ATTACK if the leaf's attack probability > {thr}"
    else:
        estimators = b["model"].estimators_
        key = lambda v: round(p4gen._p_anom(v) * p4gen.SCALE)
        style = lambda v: (f"{v / p4gen.SCALE:.2f}", CMAP(v / p4gen.SCALE))
        title = (f"Random forest: each tree's leaf gives an attack probability; "
                 f"ATTACK if the average of the {len(estimators)} > {thr}")
    trees = [build(e.tree_, 0, b["features"], key) for e in estimators]
    width = max(leaves(t) for t in trees)
    fig, axes = plt.subplots(len(trees), 1, squeeze=False,
                             figsize=(max(14, 0.7 * width), 5.2 * len(trees) + 1))
    for i, (ax, t) in enumerate(zip(axes[:, 0], trees)):
        n = draw(ax, t, style, width)
        if kind == "rf":
            ax.set_title(f"Tree {i + 1} of {len(trees)}", loc="left", fontsize=12)
        print(kind, i, "conditions:", n - 1)
    h = fig.get_figheight()
    fig.suptitle(title, fontsize=14, y=1 - 0.15 / h)
    fig.text(0.5, 0.15 / h, NOTE, ha="center", fontsize=9, color="#52514e")
    fig.tight_layout(rect=(0, 0.4 / h, 1, 1 - 0.5 / h), h_pad=2)
    save(fig, kind)
