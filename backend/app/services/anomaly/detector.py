from typing import Any, Dict, List

MODEL_VERSION = "IsolationForest-v1.0"
FEATURE_COLUMNS = [
    "event_frequency_per_min",
    "failed_auth_attempts",
    "bytes_transferred_kb",
    "unique_dst_ports",
    "off_hours_indicator",
]


def generate_documented_benchmark_dataset(seed: int = 42) -> Dict[str, Any]:
    """
    Generate a clearly documented synthetic SOC telemetry dataset for training and
    evaluation. Explicitly labeled as synthetic benchmark data (not real-world attacks).
    """
    import numpy as np
    import pandas as pd

    rng = np.random.default_rng(seed)

    # 80 baseline normal operational records
    normal = pd.DataFrame({
        "record_id": [f"NORM-{i:03d}" for i in range(80)],
        "event_frequency_per_min": rng.normal(12.0, 3.0, 80).clip(1, 25).round(2),
        "failed_auth_attempts": rng.poisson(0.4, 80),
        "bytes_transferred_kb": rng.normal(240.0, 65.0, 80).clip(20, 600).round(2),
        "unique_dst_ports": rng.integers(1, 5, 80),
        "off_hours_indicator": rng.choice([0, 1], size=80, p=[0.9, 0.1]),
        "ground_truth_label": 0,
    })

    # 10 synthetic anomalous behavioral outliers for evaluation
    anomalous = pd.DataFrame({
        "record_id": [f"OUTLIER-{i:03d}" for i in range(10)],
        "event_frequency_per_min": rng.normal(78.0, 12.0, 10).clip(45, 130).round(2),
        "failed_auth_attempts": rng.integers(12, 45, 10),
        "bytes_transferred_kb": rng.normal(4200.0, 750.0, 10).clip(2000, 7500).round(2),
        "unique_dst_ports": rng.integers(18, 65, 10),
        "off_hours_indicator": rng.choice([0, 1], size=10, p=[0.2, 0.8]),
        "ground_truth_label": 1,
    })

    df = pd.concat([normal, anomalous], ignore_index=True)
    return {
        "dataset_name": "Synthetic SOC Telemetry Benchmark v1 (Authorized Test Dataset)",
        "documentation": (
            "Synthetic benchmark containing 80 normal baseline telemetry rows and 10 statistical outlier rows "
            "across 5 operational features. Used strictly for algorithm verification; not real-world attack data."
        ),
        "dataframe": df,
    }


def run_anomaly_detection(
    records: List[Dict[str, Any]] | None = None,
    contamination: float = 0.1,
) -> Dict[str, Any]:
    """
    Fit an Isolation Forest model on baseline or provided telemetry records and return
    per-record anomaly scores, feature contribution explanations, evaluation metrics,
    and explicit model limitations.
    """
    import pandas as pd
    from sklearn.ensemble import IsolationForest
    from sklearn.metrics import f1_score, precision_score, recall_score
    from sklearn.preprocessing import StandardScaler

    benchmark = generate_documented_benchmark_dataset()
    has_ground_truth = False

    if records is not None:
        if len(records) < 10:
            raise ValueError(
                "Insufficient telemetry data: at least 10 records are required for reliable Isolation Forest density estimation."
            )
        df = pd.DataFrame(records)
        for col in FEATURE_COLUMNS:
            if col not in df.columns:
                raise ValueError(f"Missing required feature column: '{col}'.")
        if "record_id" not in df.columns:
            df["record_id"] = [f"REC-{i+1:03d}" for i in range(len(df))]
        dataset_name = f"User-Submitted Telemetry Batch ({len(df)} records)"
        documentation = "Caller-provided numeric security telemetry batch."
        if "ground_truth_label" in df.columns:
            has_ground_truth = True
    else:
        df = benchmark["dataframe"]
        dataset_name = benchmark["dataset_name"]
        documentation = benchmark["documentation"]
        has_ground_truth = True

    X = df[FEATURE_COLUMNS].astype(float)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(
        n_estimators=150,
        contamination=min(0.4, max(0.02, contamination)),
        random_state=42,
    )
    preds = model.fit_predict(X_scaled)  # -1 = anomaly, 1 = normal
    raw_scores = -model.decision_function(X_scaled)  # higher = more anomalous

    # Normalize anomaly score to 0..100 for UI readability
    min_s, max_s = float(raw_scores.min()), float(raw_scores.max())
    span = max(max_s - min_s, 1e-6)
    norm_scores = [round(float((s - min_s) / span) * 100, 1) for s in raw_scores]

    means = X.mean()
    stds = X.std().replace(0, 1.0)

    analyzed_records: List[Dict[str, Any]] = []
    for idx, row in df.iterrows():
        is_anom = bool(preds[idx] == -1)
        z_devs = {
            col: round(float(abs(row[col] - means[col]) / stds[col]), 2)
            for col in FEATURE_COLUMNS
        }
        top_features = sorted(z_devs.items(), key=lambda kv: kv[1], reverse=True)[:3]
        explanation = (
            f"Flagged as statistical outlier primarily due to elevated deviation in "
            + ", ".join(f"{k} (z={v})" for k, v in top_features)
            if is_anom
            else "Within expected baseline multivariate distribution."
        )
        analyzed_records.append({
            "record_id": str(row["record_id"]),
            "classification": "anomalous" if is_anom else "normal",
            "anomaly_score": norm_scores[idx],
            "features": {col: float(row[col]) for col in FEATURE_COLUMNS},
            "contributing_features": [{"feature": k, "z_deviation": v} for k, v in top_features],
            "explanation": explanation,
        })

    evaluation: Dict[str, Any] = {
        "dataset_documentation": documentation,
        "limitations": [
            "Statistical anomalies indicate deviation from the current batch baseline, NOT proof of malicious activity.",
            "Unsupervised Isolation Forest assumes anomalies are rare and structurally distinct; novel slow-burn behavior may blend into baseline.",
            "Accuracy depends on representative baseline volume and accurate feature extraction.",
        ],
    }

    if has_ground_truth:
        y_true = df["ground_truth_label"].astype(int).tolist()
        y_pred = [1 if p == -1 else 0 for p in preds]
        evaluation["metrics"] = {
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 3),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 3),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 3),
        }

    anomaly_count = sum(1 for r in analyzed_records if r["classification"] == "anomalous")
    avg_score = round(sum(norm_scores) / max(1, len(norm_scores)), 2)

    return {
        "dataset_name": dataset_name,
        "model_version": MODEL_VERSION,
        "total_records": len(analyzed_records),
        "anomaly_count": anomaly_count,
        "normal_count": len(analyzed_records) - anomaly_count,
        "avg_anomaly_score": avg_score,
        "evaluation": evaluation,
        "records": analyzed_records,
    }
