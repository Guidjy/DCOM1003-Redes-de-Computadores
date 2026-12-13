"""Egress delay registers (main.p4 / basic.p4): processing delay in us, excluding queueing.

read(ctl) -> dict(count, mean_us, max_us, p50_us, p99_us, min_us, std_us, jitter_pdv_us, hist)
reset(ctl) zeroes them. Mean and std are exact (t_sum, t_sumsq); percentiles come from the
histogram: 4 us buckets (bucket k = [4k, 4k+4) us, reported as its midpoint), bucket 4095
holds everything >= 16380 us (its share is reported as overflow_share).
"""
import numpy as np

BUCKET_US = 4
REGS = ["MyEgress.t_count", "MyEgress.t_sum", "MyEgress.t_sumsq", "MyEgress.t_max",
        "MyEgress.t_hist"]


def reset(ctl):
    for r in REGS:
        ctl.reg_reset(r)


def summarize(hist, count=None, total=None, mx=None, sumsq=None):
    hist = np.asarray(hist, dtype=np.int64)
    n = int(hist.sum())
    if n == 0:
        return {"count": 0}
    vals = np.arange(len(hist)) * BUCKET_US + BUCKET_US / 2
    cdf = np.cumsum(hist) / n
    pct = lambda q: float(vals[np.searchsorted(cdf, q)])  # noqa: E731
    mean_h = float((hist * vals).sum() / n)
    if count and sumsq is not None:
        mean = total / count
        std = float(np.sqrt(max(sumsq / count - mean * mean, 0.0)))
    else:
        std = float(np.sqrt((hist * (vals - mean_h) ** 2).sum() / n))
    mn = float(vals[np.nonzero(hist)[0][0]])
    return {"count": int(count if count is not None else n),
            "mean_us": round(total / count, 3) if count else round(mean_h, 3),
            "max_us": int(mx) if mx is not None else int(vals[np.nonzero(hist)[0][-1]]),
            "min_us": mn, "p50_us": pct(0.5), "p95_us": pct(0.95), "p99_us": pct(0.99),
            "std_us": round(std, 3), "jitter_pdv_us": pct(0.99) - mn,
            "overflow_share": round(float(hist[-1] / n), 5)}


def read(ctl):
    count = ctl.reg_read("MyEgress.t_count", 0)
    total = ctl.reg_read("MyEgress.t_sum", 0)
    sumsq = ctl.reg_read("MyEgress.t_sumsq", 0)
    mx = ctl.reg_read("MyEgress.t_max", 0)
    hist = ctl.reg_read("MyEgress.t_hist")
    s = summarize(hist, count, total, mx, sumsq)
    s["hist"] = list(map(int, hist))
    return s
