# SENTINEL LITE ML Anomaly Detection

## Why Isolation Forest

Isolation Forest is an unsupervised method suitable for a first defensive
monitoring baseline because it can model unusual combinations of numeric event
features without fabricated attack labels. The training set may itself contain
anomalies; therefore outputs are behavioural estimates, not proof of malicious
activity.

## Feature schema

Day 4 reuses the Day 3 chronological extractor and persists this fixed order as
`event-features-v1`:

1. `failed_login_count`
2. `successful_login_count`
3. `authentication_failure_ratio`
4. `attempts_per_time_window`
5. `unique_usernames_per_source_ip`
6. `unique_source_ips_per_username`
7. `time_since_previous_authentication`
8. `login_hour_utc`
9. `privileged_activity_indicator`

Missing optional values become `0.0`; non-finite values are rejected. Training
and inference both call the same matrix preparation function, so preprocessing
is not independently fitted at inference time.

## Training

`POST /api/v1/ml/train` reads stored normalized events, requires at least 50 by
default, and fits an Isolation Forest with:

- `n_estimators=200`
- `contamination=0.05`
- `random_state=42`
- `n_jobs=-1`

The configuration is adjustable in `MLConfig` for controlled deployments and
tests. No labels are used and no accuracy metrics are reported.

## Score calibration

Isolation Forest's `decision_function` is higher for more normal observations.
SENTINEL LITE negates that value and stores the training reference mean and
standard deviation. Inference uses those fixed values to calculate:

```text
score = clip(50 + 25 * (anomaly_strength - reference_mean) / reference_scale, 0, 100)
```

The score is a normalized behavioural ranking, not a probability. The raw
decision value and raw prediction (`1` inlier, `-1` outlier) remain in the API
and alert evidence.

Classification thresholds are configurable: NORMAL below 40, LOW ANOMALY at
40, MEDIUM ANOMALY at 60 and HIGH ANOMALY at 80.

## Persistence and versioning

The trusted application-owned files are:

- `data/models/isolation_forest.joblib`
- `data/models/isolation_forest.metadata.json`

Writes use temporary files and atomic replacement. Metadata records the model
version, feature schema version, training timestamp, sample count, Scikit-learn
version, configuration and calibration reference. A missing or incompatible
artifact returns an unavailable status; the service never silently uses it.
Joblib can execute code when loading artifacts, so only trusted local artifacts
must be used.

## Alert integration

Outlier events create `ML_BEHAVIORAL_ANOMALY` alerts with a stable event/model
fingerprint, anomaly score, classification, model version and feature evidence.
Repeated analysis does not create duplicate alerts. ML risk scores remain
independent from deterministic Day 3 rule risk scores.

## Limitations and future work

- No labelled dataset is available, so accuracy, precision, recall and F1 are
  intentionally not claimed.
- Isolation Forest can produce false positives when normal behaviour changes.
- The feature set has no user-specific or asset-specific baseline yet.
- Contamination is a configuration estimate, not a measured attack rate.
- Day 5 can add incident-level correlation and combined analyst workflows.

