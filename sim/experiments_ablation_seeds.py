"""Ablation (Table 14) repeated over independent seeds. Output: results/ablation_seeds.json
Run: python3 -m sim.experiments_ablation_seeds"""
import json, os, random, sys, numpy as np
from . import experiments_review as er
from .experiments_iiot import TIERS, SEED
OUT = os.path.join(er.RES, "ablation_seeds.json")
POLS = ("threshold_only", "gate_only", "strict_only", "gate_strict", "raised_threshold", "min_score")
KINDS = ("partial mimicry", "stealthy mimicry", "full spoof (P,N,R=1)")

def one(seed):
    rng = random.Random(seed + 11)
    legit = er.population("legit", rng, upset=0.05)
    atk = {k: er.population(k, random.Random(seed + 17), n=4000) for k in KINDS}
    res = {}
    for rname in ("plc.setpoint.write", "plc.firmware.update"):
        cfg = TIERS[rname]; el = [x for x in legit if x[0] in cfg["classes"]]
        fa = np.mean([er.allow("gate_strict", cfg, x)[0] for x in el])
        c2 = dict(cfg, tau=er.fit_threshold("min_score", cfg, el, fa), theta2=er.fit_threshold("raised_threshold", cfg, el, fa))
        rows = {}
        for p in POLS:
            r = {"legit": 100 * float(np.mean([er.allow(p, c2, x)[0] for x in el]))}
            for k, pop in atk.items():
                pe = [x for x in pop if x[0] in cfg["classes"]]
                r[k] = 100 * float(np.mean([er.allow(p, c2, x)[0] for x in pe]))
            rows[p] = r
        res[rname] = rows
    return res

if __name__ == "__main__":
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 10
    runs = [one(SEED + 1000 * i) for i in range(n)]
    out = {"n_seeds": n, "seeds": [SEED + 1000 * i for i in range(n)], "tiers": {}}
    for t in runs[0]:
        out["tiers"][t] = {}
        for p in POLS:
            out["tiers"][t][p] = {}
            for c in runs[0][t][p]:
                v = np.array([r[t][p][c] for r in runs])
                out["tiers"][t][p][c] = {"mean": float(v.mean()), "sd": float(v.std(ddof=1)), "min": float(v.min()), "max": float(v.max())}
    json.dump(out, open(OUT, "w"), indent=1); print("saved", OUT)
