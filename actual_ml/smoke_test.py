"""Quick check that the saved models load and score three hand-made flows.
Run from anywhere:  python actual_ml/smoke_test.py
(The models are sklearn Pipelines: pass RAW categorical strings, no manual encoding.)"""
import json
import os

import joblib
import pandas as pd

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models")


def main():
    model = joblib.load(os.path.join(HERE, "ids_binary_model.joblib"))
    with open(os.path.join(HERE, "model_meta.json")) as f:
        features = json.load(f)["features"]

    base = dict(duration=0, src_bytes=0, dst_bytes=0, land=0, count=1, srv_count=1,
                serror_rate=0.0, srv_serror_rate=0.0, rerror_rate=0.0, srv_rerror_rate=0.0,
                same_srv_rate=1.0, diff_srv_rate=0.0, srv_diff_host_rate=0.0)
    flows = {
        "syn_flood": dict(base, protocol_type="tcp", service="http", flag="S0", count=250,
                          srv_count=250, serror_rate=1.0, srv_serror_rate=1.0),
        "normal_http": dict(base, protocol_type="tcp", service="http", flag="SF",
                            src_bytes=320, dst_bytes=5100, count=3, srv_count=3),
        "probe": dict(base, protocol_type="tcp", service="private", flag="REJ", count=120,
                      srv_count=2, rerror_rate=1.0, srv_rerror_rate=1.0, same_srv_rate=0.02,
                      diff_srv_rate=0.9),
    }
    df = pd.DataFrame(list(flows.values()))[features]
    for name, p in zip(flows, model.predict_proba(df)[:, 1]):
        print(f"{name}: attack probability {p:.4f}")


if __name__ == "__main__":
    main()
