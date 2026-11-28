import time, json, numpy as np, pandas as pd, onnxruntime as ort
from pathlib import Path

OUT = Path("ml/output")
te = pd.read_csv(OUT / "features_test.csv")
feats = [c for c in te.columns if c not in ("label", "label_name")]
X = te[feats].values.astype(np.float32)
res = {}
for name in ["widps_model.onnx", "widps_model_fast.onnx"]:
    p = OUT / name
    if not p.exists():
        continue
    sess = ort.InferenceSession(str(p), providers=["CPUExecutionProvider"])
    inp = sess.get_inputs()[0].name
    nf = sess.get_inputs()[0].shape
    for i in range(10):
        sess.run(None, {inp: X[i:i + 1]})
    reps = 300
    rng = np.random.default_rng(42)
    idx = rng.integers(0, len(X), reps)
    ts = []
    for i in idx:
        x = X[i:i + 1]
        t0 = time.perf_counter()
        sess.run(None, {inp: x})
        ts.append((time.perf_counter() - t0) * 1000)
    ts = np.array(ts)
    res[name] = {
        "input_shape": str(nf),
        "per_window_ms_mean": float(ts.mean()),
        "per_window_ms_median": float(np.median(ts)),
        "windows_per_sec": float(1000 / ts.mean()),
    }
    print(f"{name}: mean={ts.mean():.4f}ms median={np.median(ts):.4f}ms "
          f"-> {1000/ts.mean():.0f} win/s  input={nf}")

pr = json.loads((OUT / "paper_results.json").read_text())
pr["benchmark_onnx"] = res
(OUT / "paper_results.json").write_text(json.dumps(pr, indent=2))
print("merged into paper_results.json")
