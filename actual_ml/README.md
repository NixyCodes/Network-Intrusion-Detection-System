# ML Module – Network IDS (NSL-KDD)

Contents: `train_model.ipynb` (full pipeline, already executed), `models/` (saved `.joblib` + `model_meta.json`), `reports/` (metrics CSVs + plots).

## Run
1. Download NSL-KDD `KDDTrain+.txt` and `KDDTest+.txt` into `data/` (not committed to Git; e.g. https://github.com/defcom17/NSL_KDD).
2. `pip install -r requirements.txt`
3. Open `ml/train_model.ipynb` and Run All (~2 min).

## Design decision
The model uses only **16 live-computable features** (protocol_type, service, flag, duration, src/dst_bytes, land, plus 2-second window features: count, srv_count, serror/rerror rates, same/diff_srv_rate, srv_diff_host_rate), so Scapy can feed it in real time. A 41-feature model is trained only as an offline reference.

## Results (KDDTest+, binary, live features)
| Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
|---|---|---|---|---|---|---|
| Decision Tree | 0.818 | 0.964 | 0.707 | 0.816 | 0.035 | 0.843 |
| Random Forest | 0.816 | 0.967 | 0.700 | 0.812 | 0.032 | 0.963 |
| **XGBoost (selected)** | 0.818 | 0.962 | 0.708 | 0.816 | 0.037 | 0.968 |

Final XGBoost (refit on full train): Acc 0.827, Prec 0.965, Recall 0.722, F1 0.826, FPR 0.035, AUC 0.971.
Validation (random split of train file) scores are ~0.998 F1; the drop on KDDTest+ is expected because it contains attack types unseen in training.

## Using the model in `detection/ml_detector.py`
```python
import joblib, json, pandas as pd
model = joblib.load("ml/models/ids_binary_model.joblib")
meta  = json.load(open("ml/models/model_meta.json"))
row = pd.DataFrame([flow_dict])[meta["features"]]   # 16 raw features, no manual scaling/encoding
is_attack = int(model.predict(row)[0]); p = model.predict_proba(row)[0, 1]
```
Unseen `service` values are handled (one-hot `handle_unknown="ignore"`). Use `service="other"` if a port isn't mapped.
