#!/usr/bin/env python3
"""Writes ml/train.ipynb (cells kept here so the notebook's source is reviewable as code).
Run:  python3 ml/build_notebook.py && jupyter nbconvert --to notebook --execute --inplace ml/train.ipynb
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
# Training: decision tree and random forest for in-switch attack detection

Every step from the raw switch snapshots to the generated P4 code, in order (PLAN.md,
*Model training*). The data comes from the switch itself in collect mode, so the features
here are bit-for-bit the features the model sees in enforce mode.

Set `QUICK = True` for a fast smoke run with small grids.
""")

md("""
## 1. Setup
One global seed drives the split and every model. The ordered feature list comes from
`features.yaml`, the single source of truth shared with the P4 struct, the collector and
the code generator.
""")
code("""
import glob, json, math, os, sys, time, warnings
import numpy as np, pandas as pd, yaml, joblib, sklearn
import matplotlib.pyplot as plt
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from sklearn.metrics import (precision_score, recall_score, f1_score, confusion_matrix)
warnings.filterwarnings("ignore", category=UserWarning)

QUICK = os.environ.get("QUICK", "0") == "1"
SEED = 42
MIN_PKTS = 8                      # must match MIN_PKTS in p4/main.p4
TARGET_FALSE_BLOCK = 0.01         # benign windows with any block
ROOT = os.path.abspath("..") if os.path.basename(os.getcwd()) == "ml" else os.getcwd()
RUNS = os.path.join(ROOT, "runs")
RESULTS = os.path.join(ROOT, "eval", "results"); os.makedirs(RESULTS, exist_ok=True)
MODELS = os.path.join(ROOT, "ml", "models"); os.makedirs(MODELS, exist_ok=True)
sys.path.insert(0, os.path.join(ROOT, "ml"))
import p4gen
FEATS = yaml.safe_load(open(os.path.join(ROOT, "features.yaml")))["features"]
N_JOBS = int(os.environ.get("N_JOBS", "-1"))
print("scikit-learn", sklearn.__version__, "| features:", len(FEATS), "| QUICK", QUICK)
""")

md("""
## 2. Load
Concatenate every run's `snapshots.csv`; also load the window-end summaries (`events.csv`)
and the per-run switch report (`switch.json`, which has the switch's packet loss).
""")
code("""
snap, ev, info = [], [], []
for d in sorted(glob.glob(os.path.join(RUNS, "run_*"))):
    if not os.path.exists(os.path.join(d, "switch.json")):
        continue
    j = json.load(open(os.path.join(d, "switch.json")))
    scn = yaml.safe_load(open(os.path.join(d, "scenario.yaml")))
    info.append({"run_id": j["run_id"], "switch_loss_pct": j.get("switch_loss_pct"),
                 "max_stall_s": j.get("max_stall_s", 0.0),
                 "n_attackers": sum(h["role"] != "benign" for h in scn["hosts"].values())})
    snap.append(pd.read_csv(os.path.join(d, "snapshots.csv")))
    e = pd.read_csv(os.path.join(d, "events.csv"))
    ev.append(e)
snap = pd.concat(snap, ignore_index=True)
ev = pd.concat(ev, ignore_index=True)
info = pd.DataFrame(info).set_index("run_id")
print(f"{len(info)} runs, {len(snap):,} snapshots, {len(ev):,} events")
display(snap.groupby(["role", "attack_type"]).size().rename("snapshots").to_frame())
display(info.describe().T)
""")

md("""
## 3. Clean
Each step from PLAN.md's dataset section, printing the row count before and after.

**3a. Switch overload and VM freezes.** A run where BMv2 dropped packets measures BMv2, not
the traffic. A run where the VM froze (VirtualBox stopped scheduling it, recorded by the
orchestrator as `max_stall_s`) has windows whose age includes the freeze and a burst of
queued packets afterwards; the collector redoes such runs, and any left are dropped here.
""")
code("""
bad_runs = info.index[info.switch_loss_pct.fillna(100) > 1.0].tolist()
n0 = len(snap); snap = snap[~snap.run_id.isin(bad_runs)]
print(f"runs with switch loss > 1%: {bad_runs}; snapshots {n0:,} -> {len(snap):,}")
stalled = info.index[info.max_stall_s.fillna(0) > 3.0].tolist()
n0 = len(snap); snap = snap[~snap.run_id.isin(stalled)]
print(f"runs with a VM stall > 3 s: {stalled}; snapshots {n0:,} -> {len(snap):,}")
""")
md("""
**3b. First and last window of each host in each run.** The first covers start-up (an
attacker may not have started yet), the last is cut off by teardown.
""")
code("""
g = snap.groupby(["run_id", "host_idx"]).win_id
first, last = g.transform("min"), g.transform("max")
n0 = len(snap); snap = snap[(snap.win_id != first) & (snap.win_id != last)].copy()
print(f"snapshots {n0:,} -> {len(snap):,}")
""")
md("""
**3c. Snapshots below `MIN_PKTS`.** Enforcement never classifies that early, and every host
looks alike there, so these rows only add label noise.
""")
code("""
n0 = len(snap); snap = snap[snap.c2s_pkts >= MIN_PKTS].copy()
print(f"snapshots {n0:,} -> {len(snap):,}")
""")
md("""
**3d. Did every attack actually run?** Compare each attacker's achieved rate of the packets its tool sends (e.g. SYNs for a SYN flood)
(window-end summaries, full windows only) with its configured rate. hping3's `-i u<gap>`
pacing is known to under-deliver, so the configured rate is an upper bound; a run is
discarded only when an attacker reached under 30% of it.
""")
code("""
we = ev[(ev.event == "window_end") & (ev.role == "attacker")].copy()
g = we.groupby(["run_id", "host_idx"]).win_id
we = we[(we.win_id != g.transform("min")) & (we.win_id != g.transform("max"))]
# count the packets the tool itself sends (a SYN flood's c2s_pkts also holds the attacker
# kernel's RSTs to the server's SYN-ACKs; a connect scan adds ACK + RST per open port)
TOOL_PKTS = {"syn_flood": "c2s_syn", "ack_flood": "c2s_pure_ack", "rst_flood": "c2s_rst", "port_scan": "c2s_syn"}
we["tool_pkts"] = [r[TOOL_PKTS.get(r.attack_type, "c2s_pkts")] for _, r in we.iterrows()]
we["pps"] = we.tool_pkts / (we.win_age_ms * 1.024 / 1000)
def configured_pps(r):
    s = r.intensity
    if r.attack_type in ("syn_flood", "ack_flood", "rst_flood"): return 1e6 / float(s[:-2])
    if r.attack_type == "port_scan": return float(s.split("_")[1][:-3])
    return np.nan                     # http_flood / slowloris: rate depends on the server
we["configured_pps"] = we.apply(configured_pps, axis=1)
we["ratio"] = we.pps / we.configured_pps
rate = we.groupby(["attack_type", "intensity"]).agg(windows=("pps", "size"),
        achieved_pps=("pps", "median"), configured_pps=("configured_pps", "first"),
        ratio=("ratio", "median")).round(2)
display(rate)
failed = we[we.ratio < 0.3].run_id.unique().tolist()
n0 = len(snap); snap = snap[~snap.run_id.isin(failed)]
print(f"runs with an attacker under 30% of its configured rate: {failed}; snapshots {n0:,} -> {len(snap):,}")
rate.to_csv(os.path.join(RESULTS, "attack_rates.csv"))
""")

md("""
## 4. Explore
Each feature by attack type (log scale), as a check that every attack leaves the signature
listed in PLAN.md's Feature set section.
""")
code("""
types = ["none", "syn_flood", "ack_flood", "rst_flood", "http_flood", "port_scan", "conn_exhaustion"]
types = [t for t in types if t in set(snap.attack_type)]
fig, axes = plt.subplots(5, 4, figsize=(18, 20)); axes = axes.ravel()
for ax, f in zip(axes, FEATS):
    data = [np.log10(1 + snap.loc[snap.attack_type == t, f]) for t in types]
    ax.boxplot(data, showfliers=False); ax.set_title(f)
    ax.set_xticks(range(1, len(types) + 1)); ax.set_xticklabels(types, rotation=60, fontsize=8)
    ax.set_ylabel("log10(1 + x)")
for ax in axes[len(FEATS):]: ax.axis("off")
plt.tight_layout(); plt.savefig(os.path.join(RESULTS, "features_by_attack.png"), dpi=80); plt.show()
display(snap.groupby("attack_type")[FEATS].median().T.round(0))
""")

md("""
## 5. Split
By run, never at random: snapshots from one window are near-duplicates, and a random split
would put them on both sides. 20% of runs are held out as the final test set, stratified
so benign-only runs appear in both parts. The test run ids are saved for `eval/run_eval.py`.
""")
code("""
rng = np.random.default_rng(SEED)
runs_all = sorted(snap.run_id.unique())
benign_only = [r for r in runs_all if info.loc[r, "n_attackers"] == 0]
attack_runs = [r for r in runs_all if r not in benign_only]
test_runs = sorted(rng.choice(benign_only, max(1, round(0.2 * len(benign_only))), replace=False).tolist()
                   + rng.choice(attack_runs, max(1, round(0.2 * len(attack_runs))), replace=False).tolist())
test_runs = [int(r) for r in test_runs]
json.dump({"seed": SEED, "test_runs": test_runs}, open(os.path.join(ROOT, "ml", "test_runs.json"), "w"))
train = snap[~snap.run_id.isin(test_runs)].copy()
test = snap[snap.run_id.isin(test_runs)].copy()
print("test runs:", test_runs)
print(f"train {len(train):,} snapshots / {train.run_id.nunique()} runs; test {len(test):,} / {test.run_id.nunique()} runs")
gkf = GroupKFold(n_splits=5)
""")

md("""
## 6. Weights
Floods and idle users produce different numbers of snapshots per window, so each snapshot
gets `1 / (snapshots in its host-window)` and every window counts once. Classes are then
balanced on those window weights (the equivalent of `class_weight="balanced"` counted in
windows rather than snapshots, which would otherwise reintroduce the flood bias).
""")
code("""
def weights(df):
    w = 1.0 / df.groupby(["run_id", "host_idx", "win_id"]).c2s_pkts.transform("size")
    tot = w.groupby(df.label).sum()
    return (w * df.label.map(tot.sum() / (2 * tot))).to_numpy()
train["w"] = weights(train); test["w"] = weights(test)
display(pd.DataFrame({"snapshots": train.groupby("label").size(),
                      "windows": train.groupby("label").apply(lambda d: d.groupby(["run_id","host_idx","win_id"]).ngroups),
                      "effective_weight": train.groupby("label").w.sum().round(1)}))
X_tr, y_tr, w_tr, g_tr = train[FEATS].to_numpy(), train.label.to_numpy(), train.w.to_numpy(), train.run_id.to_numpy()
X_te, y_te, w_te = test[FEATS].to_numpy(), test.label.to_numpy(), test.w.to_numpy()
assert X_tr.max() < 2**24 and X_tr.min() >= 0, "features must be integers in [0, 2^24)"
""")

md("""
## 7. Decision tree
Grid over depth (code size, readability) and minimum leaf size (no leaves fitted to one
window), scored by window-weighted F1 with `GroupKFold` on run id. The chosen model is the
**smallest** (fewest conditions) within 0.5 F1 points of the best.
""")
code("""
def n_conditions(m):
    trees = [m.tree_] if hasattr(m, "tree_") else [e.tree_ for e in m.estimators_]
    return int(sum((t.children_left != -1).sum() for t in trees))

def cv_score(make, X, y, w, groups):
    f1s, sizes = [], []
    for tr, va in gkf.split(X, y, groups):
        m = make().fit(X[tr], y[tr], sample_weight=w[tr])
        f1s.append(f1_score(y[va], m.predict(X[va]), sample_weight=w[va]))
        sizes.append(n_conditions(m))
    return float(np.mean(f1s)), float(np.std(f1s)), float(np.mean(sizes))

def search(grid, make):
    rows = []
    for p in grid:
        t0 = time.time()
        f1, sd, size = cv_score(lambda: make(p), X_tr, y_tr, w_tr, g_tr)
        rows.append({**p, "f1": round(f1, 4), "f1_sd": round(sd, 4), "conditions": round(size), "s": round(time.time() - t0, 1)})
    res = pd.DataFrame(rows)
    best = res.f1.max()
    pick = res[res.f1 >= best - 0.005].sort_values(["conditions", "f1"], ascending=[True, False]).iloc[0]
    return res, pick

dt_grid = [{"max_depth": d, "min_samples_leaf": l}
           for d in ([4, 6, 8] if QUICK else range(4, 13)) for l in ([20, 100] if QUICK else [20, 50, 100, 200])]
dt_res, dt_pick = search(dt_grid, lambda p: DecisionTreeClassifier(random_state=SEED, **p))
dt_res.to_csv(os.path.join(RESULTS, "cv_dt.csv"), index=False)
display(dt_res.sort_values("f1", ascending=False).head(12))
DT_PARAMS = {"max_depth": int(dt_pick.max_depth), "min_samples_leaf": int(dt_pick.min_samples_leaf)}
print("chosen:", DT_PARAMS, "F1", dt_pick.f1, "conditions", dt_pick.conditions)
dt = DecisionTreeClassifier(random_state=SEED, **DT_PARAMS).fit(X_tr, y_tr, sample_weight=w_tr)
print(export_text(dt, feature_names=FEATS, show_weights=False))
""")

md("""
## 8. Random forest
Same search. Per-packet cost in BMv2 grows linearly with the number of trees, so the
"smallest within 0.5 F1 points" rule matters even more here.
""")
code("""
rf_grid = [{"n_estimators": n, "max_depth": d, "min_samples_leaf": l, "max_features": mf}
           for n in ([5, 10] if QUICK else [5, 10, 20, 30])
           for d in ([4, 8] if QUICK else [4, 6, 8, 10])
           for l in ([50] if QUICK else [20, 100, 200])
           for mf in (["sqrt"] if QUICK else ["sqrt", 0.5])]
rf_res, rf_pick = search(rf_grid, lambda p: RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **p))
rf_res.to_csv(os.path.join(RESULTS, "cv_rf.csv"), index=False)
display(rf_res.sort_values("f1", ascending=False).head(12))
mf = rf_pick.max_features
RF_PARAMS = {"n_estimators": int(rf_pick.n_estimators), "max_depth": int(rf_pick.max_depth),
             "min_samples_leaf": int(rf_pick.min_samples_leaf),
             "max_features": mf if mf == "sqrt" else float(mf)}
print("chosen:", RF_PARAMS, "F1", rf_pick.f1, "conditions", rf_pick.conditions)
fig, ax = plt.subplots(figsize=(7, 4))
ax.scatter(dt_res.conditions, dt_res.f1, label="decision tree", s=18)
ax.scatter(rf_res.conditions, rf_res.f1, label="random forest", s=18, marker="x")
ax.set_xscale("log"); ax.set_xlabel("conditions in generated P4"); ax.set_ylabel("CV F1 (window-weighted)")
ax.legend(); plt.savefig(os.path.join(RESULTS, "f1_vs_size.png"), dpi=90); plt.show()
""")

md("""
## 9. Threshold
A false positive blocks a legitimate user for up to 30 s, so the operating point is chosen
on out-of-fold validation predictions: the **lowest** anomaly threshold for which under 1%
of benign windows would see any block. A window counts as blocked if any of its snapshots
is classified anomalous. Enforcement classifies every packet, a superset of the snapshots,
so this estimate is a lower bound on the online false-block rate (checked in eval).
""")
code("""
def oof_proba(make):
    p = np.zeros(len(y_tr))
    for tr, va in gkf.split(X_tr, y_tr, g_tr):
        p[va] = make().fit(X_tr[tr], y_tr[tr], sample_weight=w_tr[tr]).predict_proba(X_tr[va])[:, 1]
    return p

def window_rates(df, pred):
    d = df.assign(pred=pred).groupby(["run_id", "host_idx", "win_id"]).agg(label=("label", "first"), any_block=("pred", "max"))
    fb = d[d.label == 0].any_block.mean()
    det = d[d.label == 1].any_block.mean()
    return fb, det

def choose_threshold(p, candidates):
    rows = []
    for t in candidates:
        fb, det = window_rates(train, (p > t).astype(int))
        f1 = f1_score(y_tr, (p > t).astype(int), sample_weight=w_tr)
        rows.append({"threshold": t, "benign_false_block": fb, "attack_window_detect": det, "snapshot_f1": f1})
    r = pd.DataFrame(rows)
    ok = r[r.benign_false_block < TARGET_FALSE_BLOCK]
    return r, (float(ok.threshold.min()) if len(ok) else float(r.threshold.max()))

grid_t = np.round(np.arange(0.30, 0.99, 0.02), 2)
p_dt = oof_proba(lambda: DecisionTreeClassifier(random_state=SEED, **DT_PARAMS))
p_rf = oof_proba(lambda: RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **RF_PARAMS))
thr_dt_tab, THR_DT = choose_threshold(p_dt, grid_t)
thr_rf_tab, THR_RF = choose_threshold(p_rf, grid_t)
thr_dt_tab.to_csv(os.path.join(RESULTS, "threshold_dt.csv"), index=False)
thr_rf_tab.to_csv(os.path.join(RESULTS, "threshold_rf.csv"), index=False)
print(f"DT threshold {THR_DT}  RF threshold {THR_RF}")
fig, ax = plt.subplots(1, 2, figsize=(12, 4))
for a, tab, name, thr in [(ax[0], thr_dt_tab, "DT", THR_DT), (ax[1], thr_rf_tab, "RF", THR_RF)]:
    a.plot(tab.threshold, tab.benign_false_block, label="benign windows with a block")
    a.plot(tab.threshold, tab.attack_window_detect, label="attack windows detected")
    a.axhline(TARGET_FALSE_BLOCK, ls=":", c="gray"); a.axvline(thr, ls="--", c="k")
    a.set_title(f"{name} (validation)"); a.set_xlabel("anomaly threshold"); a.legend()
plt.show()
""")

md("""
## 10. Test evaluation
Both models refitted on all training runs with the chosen parameters and threshold, then
scored once on the held-out runs: per snapshot, per host-window (any snapshot anomalous ->
window flagged), recall by attack type and intensity, and confusion matrices.
""")
code("""
dt = DecisionTreeClassifier(random_state=SEED, **DT_PARAMS).fit(X_tr, y_tr, sample_weight=w_tr)
rf = RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **RF_PARAMS).fit(X_tr, y_tr, sample_weight=w_tr)
models = {"dt": (dt, THR_DT), "rf": (rf, THR_RF)}

def evaluate(m, thr, df, X, y, w):
    pred = (m.predict_proba(X)[:, 1] > thr).astype(int)
    d = df.assign(pred=pred).groupby(["run_id", "host_idx", "win_id"]).agg(
        label=("label", "first"), attack_type=("attack_type", "first"), level=("level", "first"),
        any_block=("pred", "max"))
    out = {"snap_precision": precision_score(y, pred, sample_weight=w), "snap_recall": recall_score(y, pred, sample_weight=w),
           "snap_f1": f1_score(y, pred, sample_weight=w), "snap_f1_unweighted": f1_score(y, pred),
           "win_precision": precision_score(d.label, d.any_block), "win_recall": recall_score(d.label, d.any_block),
           "win_f1": f1_score(d.label, d.any_block), "win_benign_false_block": d[d.label == 0].any_block.mean(),
           "conditions": n_conditions(m)}
    return pred, d, out

summary, per_type, per_level, cms = {}, {}, {}, {}
for name, (m, thr) in models.items():
    pred, d, out = evaluate(m, thr, test, X_te, y_te, w_te)
    test["pred_" + name] = pred
    summary[name] = out
    per_type[name] = d[d.label == 1].groupby("attack_type").any_block.mean()
    per_level[name] = d[d.label == 1].groupby(["attack_type", "level"]).any_block.mean()
    cms[name] = confusion_matrix(d.label, d.any_block)
summary = pd.DataFrame(summary).T.round(4); display(summary)
summary.to_csv(os.path.join(RESULTS, "test_summary.csv"))
pt = pd.DataFrame(per_type).round(3); display(pt); pt.to_csv(os.path.join(RESULTS, "test_recall_by_type.csv"))
pl = pd.DataFrame(per_level).round(3); display(pl); pl.to_csv(os.path.join(RESULTS, "test_recall_by_level.csv"))
for name, cm in cms.items():
    print(name, "window confusion matrix [[TN FP] [FN TP]]:\\n", cm)
""")
md("""
**Offline time to detection.** For each attack window, the window age of the first
snapshot classified anomalous (an upper bound: enforcement checks every packet).
""")
code("""
rows = []
for name in models:
    a = test[(test.label == 1) & (test["pred_" + name] == 1)]
    first = a.groupby(["run_id", "host_idx", "win_id", "attack_type"]).win_age_ms.min() * 1.024 / 1000
    r = first.groupby("attack_type").median().rename(name); rows.append(r)
ttd = pd.concat(rows, axis=1).round(2); ttd.columns = [c + "_median_s" for c in ttd.columns]
display(ttd); ttd.to_csv(os.path.join(RESULTS, "test_offline_detection_s.csv"))
""")
md("""
**Held-out intensity (harder test).** Train on intensity levels 0-2 of every attack (plus all
benign), test on the slowest level 3 only.
""")
code("""
tr_h = train[(train.label == 0) | (train.level < 3)]; te_h = test[(test.label == 0) | (test.level == 3)]
rows = {}
for name, make, thr in [("dt", lambda: DecisionTreeClassifier(random_state=SEED, **DT_PARAMS), THR_DT),
                        ("rf", lambda: RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **RF_PARAMS), THR_RF)]:
    m = make().fit(tr_h[FEATS].to_numpy(), tr_h.label, sample_weight=weights(tr_h))
    pred = (m.predict_proba(te_h[FEATS].to_numpy())[:, 1] > thr).astype(int)
    d = te_h.assign(pred=pred).groupby(["run_id", "host_idx", "win_id"]).agg(label=("label", "first"), at=("attack_type", "first"), b=("pred", "max"))
    rows[name] = d[d.label == 1].groupby("at").b.mean()
    rows[name]["benign_false_block"] = d[d.label == 0].b.mean()
held = pd.DataFrame(rows).round(3); display(held); held.to_csv(os.path.join(RESULTS, "test_heldout_intensity.csv"))
""")

md("""
## 11. Features
Importances of the final models, then an ablation: retrain without each feature (same
parameters, same folds) and record the change in CV F1. Features whose removal costs
nothing for either model are dropped, and the reduced set is kept only if it stays within
0.2 F1 points of the full set. The generated P4 then references only the kept features.
""")
code("""
imp = pd.DataFrame({"dt": dt.feature_importances_, "rf": rf.feature_importances_}, index=FEATS).round(4)
display(imp.sort_values("rf", ascending=False))
base_dt = cv_score(lambda: DecisionTreeClassifier(random_state=SEED, **DT_PARAMS), X_tr, y_tr, w_tr, g_tr)[0]
base_rf = cv_score(lambda: RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **RF_PARAMS), X_tr, y_tr, w_tr, g_tr)[0]
abl = []
for i, f in enumerate(FEATS):
    keep = [k for k in range(len(FEATS)) if k != i]
    fdt = cv_score(lambda: DecisionTreeClassifier(random_state=SEED, **DT_PARAMS), X_tr[:, keep], y_tr, w_tr, g_tr)[0]
    frf = cv_score(lambda: RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **RF_PARAMS), X_tr[:, keep], y_tr, w_tr, g_tr)[0]
    abl.append({"feature": f, "dF1_dt": round(fdt - base_dt, 4), "dF1_rf": round(frf - base_rf, 4)})
abl = pd.DataFrame(abl).set_index("feature").join(imp)
display(abl.sort_values("dF1_rf")); abl.to_csv(os.path.join(RESULTS, "ablation.csv"))
drop = [f for f in FEATS if abl.loc[f, "dF1_dt"] >= -0.0005 and abl.loc[f, "dF1_rf"] >= -0.0005]
used = [f for f in FEATS if f not in drop]
cols = [FEATS.index(f) for f in used]
red_dt = cv_score(lambda: DecisionTreeClassifier(random_state=SEED, **DT_PARAMS), X_tr[:, cols], y_tr, w_tr, g_tr)[0]
red_rf = cv_score(lambda: RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **RF_PARAMS), X_tr[:, cols], y_tr, w_tr, g_tr)[0]
print(f"candidate drop: {drop}\\nfull F1 dt {base_dt:.4f} rf {base_rf:.4f} | reduced dt {red_dt:.4f} rf {red_rf:.4f}")
FEATS_USED = used if (red_dt >= base_dt - 0.002 and red_rf >= base_rf - 0.002) else list(FEATS)
print("features used by the exported models:", FEATS_USED)
""")

md("""
## 12. Export
Refit on the kept features (thresholds re-chosen the same way when the set changed), save
each model with `joblib` together with its ordered feature list, threshold and
scikit-learn version, generate `p4/model_dt.p4` and `p4/model_rf.p4`, and run the Python
mirror equivalence check: the generated integer arithmetic must agree with
`predict_proba > threshold` on every test snapshot. Test vectors are written for the BMv2
harness check (`ml/check_equivalence.py`).
""")
code("""
cols = [FEATS.index(f) for f in FEATS_USED]
if FEATS_USED != FEATS:
    Xs = X_tr[:, cols]
    def oof(make):
        p = np.zeros(len(y_tr))
        for tr, va in gkf.split(Xs, y_tr, g_tr):
            p[va] = make().fit(Xs[tr], y_tr[tr], sample_weight=w_tr[tr]).predict_proba(Xs[va])[:, 1]
        return p
    _, THR_DT = choose_threshold(oof(lambda: DecisionTreeClassifier(random_state=SEED, **DT_PARAMS)), grid_t)
    _, THR_RF = choose_threshold(oof(lambda: RandomForestClassifier(random_state=SEED, n_jobs=N_JOBS, **RF_PARAMS)), grid_t)
    print(f"re-chosen thresholds: DT {THR_DT}  RF {THR_RF}")
final = {"dt": (DecisionTreeClassifier(random_state=SEED, **DT_PARAMS), THR_DT, DT_PARAMS),
         "rf": (RandomForestClassifier(random_state=SEED, n_jobs=1, **RF_PARAMS), THR_RF, RF_PARAMS)}
meta = {}
for kind, (m, thr, params) in final.items():
    m.fit(X_tr[:, cols], y_tr, sample_weight=w_tr)
    bundle = {"kind": kind, "model": m, "features": FEATS_USED, "threshold": float(thr),
              "sklearn": sklearn.__version__}
    joblib.dump(bundle, os.path.join(MODELS, f"{kind}.joblib"))
    src = p4gen.gen_model(bundle)
    open(os.path.join(ROOT, "p4", f"model_{kind}.p4"), "w").write(src)
    Xt = X_te[:, cols]
    mir, ref = p4gen.mirror_predict(bundle, Xt), p4gen.sklearn_predict(bundle, Xt)
    pred_t = ref
    meta[kind] = {"params": params, "threshold": float(thr), "features": FEATS_USED,
                  "conditions": p4gen.count_conditions(bundle), "sklearn": sklearn.__version__,
                  "mirror_agreement": int((mir == ref).sum()), "mirror_vectors": int(len(ref)),
                  "test_snap_f1": round(f1_score(y_te, pred_t, sample_weight=w_te), 4),
                  "p4_lines": src.count("\\n")}
    print(kind, meta[kind])
    assert (mir == ref).all(), f"{kind}: Python mirror disagrees with scikit-learn"
json.dump(meta, open(os.path.join(MODELS, "meta.json"), "w"), indent=1)
test[["run_id", "host_idx", "win_id", "label"] + FEATS].to_csv(os.path.join(ROOT, "ml", "test_vectors.csv"), index=False)
print("wrote models, p4/model_dt.p4, p4/model_rf.p4, ml/test_vectors.csv")
""")

nb = nbf.v4.new_notebook()
nb["cells"] = cells
nb["metadata"]["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
nbf.write(nb, os.path.join(HERE, "train.ipynb"))
print("wrote ml/train.ipynb with", len(cells), "cells")
