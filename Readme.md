# EdgeSentry

**AI/ML-based SSH Honeypot Threat Detection**

EdgeSentry is a prototype security analytics project that analyses SSH activity captured by the [Cowrie honeypot](https://github.com/cowrie/cowrie). It groups raw Cowrie events into sessions, extracts behavioural and command-based features, predicts threat levels with machine learning, and combines predictions with rule-based indicators to prioritize sessions for analyst review.

> **Status:** Working ML and hybrid-detection prototype. Human validation, independent evaluation, live log integration, API, dashboard, alerting, and deployment remain planned or in progress.

## Features

- Parses Cowrie JSONL logs and groups events by SSH session.
- Extracts session-level features such as login outcomes, command counts, unique commands, event counts, and duration.
- Uses TF-IDF command features and numeric session features.
- Predicts `LOW`, `MEDIUM`, or `HIGH` threat levels.
- Applies rule-based checks for suspicious command patterns.
- Produces hybrid review priorities and CSV review files.
- Tests the trained model on a separate simulated Cowrie dataset.

## Detection workflow

```text
Cowrie honeypot
      |
      v
Raw Cowrie JSONL logs
      |
      v
Session analysis and feature extraction
      |
      v
TF-IDF + numeric features
      |
      v
ML threat prediction
      |
      v
Rule-based indicator checks
      |
      v
Hybrid results and analyst review queue
```

## Repository structure

```text
EdgeSentry/
├── .gitignore
├── README.md
└── ml/
    ├── 01_data_analysis.py
    ├── 02_feature_engineering.py
    ├── 03_labeling.py
    ├── 04_train_model.py
    ├── 05_improve_model.py
    ├── 06_test_model.py
    ├── 07_review_predictions.py
    ├── 08_hybrid_detection.py
    ├── 09_analyse_hybrid_results.py
    ├── 10_prepare_manual_validation.py
    └── data/
        └── (local Cowrie logs and generated CSV files)
```

## Requirements

- Python 3.11 recommended
- pandas
- scikit-learn
- joblib

Install dependencies:

```bash
python -m pip install pandas scikit-learn joblib
```

Optional virtual environment:

**Windows PowerShell**
```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install pandas scikit-learn joblib
```

**Linux/macOS**
```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install pandas scikit-learn joblib
```

## Run the ML pipeline

Run these commands from the `ml` directory:

```bash
python 01_data_analysis.py
python 02_feature_engineering.py
python 03_labeling.py
python 04_train_model.py
python 05_improve_model.py
```

The improved model is saved as:

```text
edgesentry_improved_model.pkl
```

### Test with simulated Cowrie data

Place the simulated JSONL file at:

```text
ml/data/simulated_attack.json
```

Then run from `ml`:

```bash
python 06_test_model.py
python 07_review_predictions.py
python 08_hybrid_detection.py
python 09_analyse_hybrid_results.py
python 10_prepare_manual_validation.py
```

The scripts currently use file paths configured in their source code. Update those paths if your filenames or folders differ.

## Current generated outputs

| Output | Purpose |
|---|---|
| `sessions_features.csv` | Extracted session-level features |
| `sessions_to_label.csv` | Sessions prepared for initial labelling |
| `edgesentry_model.pkl` | Initial Random Forest model |
| `edgesentry_improved_model.pkl` | Improved TF-IDF + LinearSVC model |
| `simulated_attack_predictions.csv` | Predictions on simulated sessions |
| `hybrid_detection_results.csv` | Predictions plus rule indicators and review actions |
| `hybrid_review_queue.csv` | Sessions prioritized for analyst review |
| `manual_validation_dataset.csv` | Sessions prepared for human verification |

Raw logs, generated datasets, and trained model files are excluded by the supplied `.gitignore`. Keep local backups or use an appropriate private data/artifact store.

## Model approach

The improved model uses:

- **Text:** TF-IDF features from commands observed in each SSH session.
- **Numeric:** login success/failure, command counts, unique command counts, total event count, and session duration.
- **Classifier:** class-balanced `LinearSVC`.
- **Classes:** `LOW`, `MEDIUM`, and `HIGH`.

An earlier experiment used Random Forest.

### Preliminary reported results

The improved model reported **88.3% accuracy** and **85.68% macro F1-score** in grouped cross-validation on the initial labelled dataset.

These results are preliminary. The initial labels were heuristic/weak labels and have not all been independently verified by a human analyst. These scores therefore measure agreement with those labels, not proven real-world detection accuracy. The simulated dataset currently provides predictions but no verified ground truth for calculating accuracy.

## Hybrid detection

The hybrid stage combines the ML prediction with rule-based indicators, including:

- Remote script download and execution patterns
- Malware-related download or execution chains
- SSH `authorized_keys` modification
- Reverse-shell-like command patterns
- Sensitive password-file access
- Scheduled-task and cron references
- Executable permission changes

Review actions include:

- `HIGH - ANALYST REVIEW`
- `URGENT REVIEW - STRONG INDICATORS`
- `MANUAL REVIEW`
- `NO RULE ALERT - ML LOW`

A rule match is an indicator for investigation, not proof that a command successfully executed or that a real system was compromised. Cowrie records activity within a honeypot environment.

## Limitations and safe interpretation

1. **Prototype, not production security software.** Do not rely on the current model as the only security control.
2. **Labels need human verification.** Initial threat labels were generated using heuristics and may contain errors.
3. **Small training dataset.** The initial dataset contains 171 SSH sessions, so generalization may be limited.
4. **No verified labels for simulated test data.** Predictions cannot be treated as measured accuracy.
5. **Commands show observed attempts.** A Cowrie command log does not by itself prove successful execution or compromise.
6. **Avoid data leakage.** Do not use label-derived fields, review-priority fields, session identifiers, IP addresses, or timestamps as model predictors without a carefully justified design.
7. **Protect collected data.** Logs may contain IP addresses, usernames, credentials, commands, or other sensitive information.

## Roadmap

- Complete analyst review of the prepared validation dataset.
- Evaluate against human-verified labels, including false negatives and class-wise metrics.
- Improve features and detection rules based on validation findings.
- Integrate with a live Cowrie log source.
- Build a backend/API for predictions.
- Build a dashboard for sessions, threat levels, indicators, and review queues.
- Add alert notifications and deployment/testing procedures.

## Contributing

1. Keep raw logs and sensitive data out of commits.
2. Document new features and rule patterns.
3. Test changes on a separate dataset where possible.
4. Report limitations and false-positive/false-negative behaviour clearly.

## Disclaimer

EdgeSentry is intended for defensive security research, honeypot log analysis, and educational use. Use it only with systems and data you are authorized to monitor.
