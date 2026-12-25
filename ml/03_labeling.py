
from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
INPUT_FILE = BASE_DIR / "data" / "sessions_features.csv"
OUTPUT_FILE = BASE_DIR / "data" / "sessions_to_label.csv"

df = pd.read_csv(INPUT_FILE)

def assign_review_priority(row):

    # Download activity needs investigation
    if row["download_success"] > 0:
        return "REVIEW_HIGH"

    # Multiple potentially suspicious behaviors
    if (
        row["suspicious_command_count"] >= 3
        or row["password_change_events"] > 0
    ):
        return "REVIEW_HIGH"

    # Authentication and command activity
    if (
        row["login_success"] > 0
        and row["command_count"] > 0
    ):
        return "REVIEW_MEDIUM"

    if (
        row["login_failed"] > 0
        or row["command_failed"] > 0
        or row["download_failed"] > 0
    ):
        return "REVIEW_MEDIUM"

    return "REVIEW_LOW"


df["review_priority"] = df.apply(
    assign_review_priority,
    axis=1
)

# Leave actual threat labels empty for human review
df["threat_level"] = ""

df["analyst_notes"] = ""

# Put important columns first
columns = [
    "session",
    "review_priority",
    "threat_level",
    "analyst_notes",
    "login_success",
    "login_failed",
    "command_count",
    "command_failed",
    "unique_commands",
    "suspicious_command_count",
    "download_success",
    "download_failed",
    "password_change_events",
    "total_events",
    "session_duration_seconds",
    "commands_observed",
    "suspicious_commands"
]

df = df[columns]

df.to_csv(OUTPUT_FILE, index=False)

print("\n========== LABELING SUMMARY ==========")
print("Total sessions:", len(df))

print("\nReview priority distribution:")
print(df["review_priority"].value_counts())

print("\nThreat labels are intentionally left blank.")

print("\nSaved to:", OUTPUT_FILE)
