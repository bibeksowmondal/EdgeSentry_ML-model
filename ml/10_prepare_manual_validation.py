
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

INPUT_FILE = DATA_DIR / "hybrid_detection_results.csv"
OUTPUT_FILE = DATA_DIR / "manual_validation_dataset.csv"

df = pd.read_csv(INPUT_FILE)

# Select all sessions requiring review
review_sessions = df[
    df["recommended_action"] != "NO RULE ALERT - ML LOW"
].copy()

# Randomly sample 100 sessions with no rule alert
no_alert_sessions = df[
    df["recommended_action"] == "NO RULE ALERT - ML LOW"
]

sample_size = min(100, len(no_alert_sessions))

no_alert_sample = no_alert_sessions.sample(
    n=sample_size,
    random_state=42
).copy()

# Combine both groups
validation = pd.concat(
    [review_sessions, no_alert_sample],
    ignore_index=True
)

# Identify why each session was selected
validation["validation_group"] = validation[
    "recommended_action"
].apply(
    lambda x: "No-alert sample"
    if x == "NO RULE ALERT - ML LOW"
    else "Flagged for review"
)

# Add blank columns for human verification
validation["verified_threat_level"] = ""
validation["analyst_notes"] = ""
validation["review_status"] = "PENDING"

# Select useful columns
columns = [
    "session",
    "threat_level",
    "recommended_action",
    "validation_group",
    "strong_indicators",
    "additional_indicators",
    "commands_observed",
    "verified_threat_level",
    "analyst_notes",
    "review_status"
]

validation[columns].to_csv(OUTPUT_FILE, index=False)

print("\n========== MANUAL VALIDATION DATASET ==========")

print("Flagged sessions:", len(review_sessions))
print("No-alert sample:", len(no_alert_sample))
print("Total sessions for validation:", len(validation))

print("\nValidation groups:")
print(validation["validation_group"].value_counts())

print("\nSaved file:")
print(OUTPUT_FILE)

print("\n========== COMPLETED ==========")
