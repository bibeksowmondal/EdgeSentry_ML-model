
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

INPUT_FILE = DATA_DIR / "hybrid_detection_results.csv"

df = pd.read_csv(INPUT_FILE)

print("\n========== HYBRID RESULT ANALYSIS ==========")

# 1. Compare ML predictions and recommended actions
print("\nML Prediction vs Recommended Action:")

print(pd.crosstab(
    df["threat_level"],
    df["recommended_action"]
))

# 2. Count individual strong indicators
print("\nStrong Indicator Frequency:")

strong = (
    df["strong_indicators"]
    .fillna("")
    .str.split(", ")
    .explode()
)

strong = strong[strong != ""]

if len(strong):
    print(strong.value_counts())
else:
    print("No strong indicators found.")

# 3. Count additional indicators
print("\nAdditional Indicator Frequency:")

medium = (
    df["additional_indicators"]
    .fillna("")
    .str.split(", ")
    .explode()
)

medium = medium[medium != ""]

if len(medium):
    print(medium.value_counts())
else:
    print("No additional indicators found.")

# 4. Find suspicious sessions classified LOW by ML
missed = df[
    (df["threat_level"] == "LOW") &
    (
        (df["strong_indicators"].fillna("") != "") |
        (df["additional_indicators"].fillna("") != "")
    )
]

print("\nLOW ML Predictions With Rule Indicators:", len(missed))

# 5. Display examples
print("\n========== EXAMPLE SESSIONS ==========")

columns = [
    "session",
    "threat_level",
    "strong_indicators",
    "additional_indicators",
    "recommended_action",
    "commands_observed"
]

print(
    missed[columns]
    .head(15)
    .to_string(index=False)
)

# 6. Sessions with no rule alert and LOW prediction
no_alert = df[
    df["recommended_action"] == "NO RULE ALERT - ML LOW"
]

print("\nSessions with no rule alert and LOW prediction:", len(no_alert))

print("\n========== ANALYSIS COMPLETED ==========")
