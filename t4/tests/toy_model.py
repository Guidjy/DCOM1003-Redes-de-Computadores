#!/usr/bin/env python3
"""Train a toy decision tree (anomalous iff c2s_syn > 20) for pipeline tests.
Writes tests/toy_dt.joblib and p4/model_dt.p4 (overwritten later by the real model)."""
import os, sys, joblib, numpy as np, sklearn
from sklearn.tree import DecisionTreeClassifier
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ml"))
import p4gen
feats = p4gen.load_features()
rng = np.random.default_rng(0)
X = rng.integers(0, 100, size=(5000, len(feats)))
y = (X[:, feats.index("c2s_syn")] > 20).astype(int)
m = DecisionTreeClassifier(max_depth=3, random_state=0).fit(X, y)
b = {"kind": "dt", "model": m, "features": feats, "threshold": 0.5, "sklearn": sklearn.__version__}
joblib.dump(b, os.path.join(ROOT, "tests", "toy_dt.joblib"))
assert (p4gen.mirror_predict(b, X) == p4gen.sklearn_predict(b, X)).all()
open(os.path.join(ROOT, "p4", "model_dt.p4"), "w").write(p4gen.gen_model(b))
print(open(os.path.join(ROOT, "p4", "model_dt.p4")).read())
