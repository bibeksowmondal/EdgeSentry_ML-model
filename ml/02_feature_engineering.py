
import json
import re
from pathlib import Path

import pandas as pd


# Project paths
BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR.parent / "logs" / "cowrie.jsonl"
OUTPUT_DIR = BASE_DIR / "data"

OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


# Suspicious command patterns: investigation signals, not proof
SUSPICIOUS_PATTERNS = [
    r"\bwget\b",
    r"\bcurl\b",
    r"\bchmod\b",
    r"\bchpasswd\b",
    r"\bpasswd\b",
    r"\buseradd\b",
    r"\buserdel\b",
    r"\bnc\b",
    r"\bnetcat\b",
    r"\bbase64\b",
    r"\bpython\b",
    r"\bperl\b",
    r"\bpowershell\b",
    r"\bcrontab\b",
    r"\bsystemctl\b",
    r"\biptables\b",
]

SUSPICIOUS_REGEX = re.compile(
    "|".join(SUSPICIOUS_PATTERNS),
    re.IGNORECASE
)


# Read JSONL file
records = []

with open(LOG_FILE, "r", encoding="utf-8") as file:
    for line_number, line in enumerate(file, start=1):
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            print(f"Skipping invalid JSON at line {line_number}")


df = pd.DataFrame(records)

if df.empty:
    raise ValueError("No valid Cowrie records found.")

if "session" not in df.columns:
    raise ValueError("The session field is missing.")

if "eventid" not in df.columns:
    raise ValueError("The eventid field is missing.")


# Normalize event names
df["eventid"] = df["eventid"].fillna("").astype(str)

# Extract command text from actual command events

def get_command(row):
    event = row.get("eventid", "")

    if event not in [
        "cowrie.command.input",
        "cowrie.command.failed",
        "cowrie.command.chpasswd",
    ]:
        return ""

    value = row.get("input")

    if pd.isna(value) or not str(value).strip():
        value = row.get("message")

    if pd.isna(value):
        return ""

    return str(value).strip()



df["command_text"] = df.apply(get_command, axis=1)


# Feature engineering per session
features = []

for session_id, group in df.groupby("session"):

    events = group["eventid"].tolist()

    commands = [
        command.strip()
        for command in group["command_text"].tolist()
        if command.strip()
    ]

    timestamps = pd.to_datetime(
        group["timestamp"],
        errors="coerce",
        utc=True
    ).dropna()

    if len(timestamps) >= 2:
        duration = (
            timestamps.max() - timestamps.min()
        ).total_seconds()
    else:
        duration = 0

    suspicious_commands = [
        command for command in commands
        if SUSPICIOUS_REGEX.search(command)
    ]

    row = {
        "session": session_id,

        # Authentication features
        "login_success": events.count("cowrie.login.success"),
        "login_failed": events.count("cowrie.login.failed"),

        # Command features
        "command_count": events.count("cowrie.command.input"),
        "command_failed": events.count("cowrie.command.failed"),
        "unique_commands": len(set(commands)),
        "suspicious_command_count": len(suspicious_commands),

        # File activity
        "download_success": events.count(
            "cowrie.session.file_download"
        ),
        "download_failed": events.count(
            "cowrie.session.file_download.failed"
        ),

        # Other activity
        "password_change_events": events.count(
            "cowrie.command.chpasswd"
        ),
        "connection_events": events.count(
            "cowrie.session.connect"
        ),
        "session_params_events": events.count(
            "cowrie.session.params"
        ),

        # Session behavior
        "total_events": len(group),
        "session_duration_seconds": duration,
        "ssh_session": int(
            group["protocol"].eq("ssh").any()
        ),

        # Keep for manual investigation, not model training
        "commands_observed": " | ".join(commands),
        "suspicious_commands": " | ".join(suspicious_commands),
    }

    features.append(row)


features_df = pd.DataFrame(features)

# Sort by activity for easier inspection
features_df = features_df.sort_values(
    by="total_events",
    ascending=False
)

output_file = OUTPUT_DIR / "sessions_features.csv"

features_df.to_csv(output_file, index=False)


# Display summary
print("\n========== FEATURE ENGINEERING SUMMARY ==========")
print("Total sessions:", len(features_df))
print("Total features:", len(features_df.columns))

print("\n========== FEATURE DATA ==========")
print(features_df.head(10).to_string(index=False))

print("\nSaved to:", output_file)
