
import pandas as pd
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

INPUT_FILE = DATA_DIR / "simulated_attack_predictions.csv"

LOW_REVIEW_FILE = DATA_DIR / "low_threat_review.csv"
HIGH_REVIEW_FILE = DATA_DIR / "high_threat_review.csv"

if not INPUT_FILE.exists():
    raise FileNotFoundError("Run 06_test_model.py first.")

df = pd.read_csv(INPUT_FILE)

# Suspicious command indicators for manual investigation
patterns = {
    "Remote script execution": r"curl.*\|\s*(bash|sh)|wget.*\|\s*(bash|sh)",
    "Malware download": r"malware|botnet|miner|payload",
    "SSH persistence": r"authorized_keys",
    "Password file access": r"/etc/shadow|/etc/passwd",
    "Reverse shell": r"bash\s+-i|nc\s+.*-e|/dev/tcp/",
    "Permission modification": r"chmod\s+\+x",
    "Scheduled persistence": r"crontab|/etc/cron",
    "Account modification": r"useradd|chpasswd|usermod",
    "Encoded commands": r"base64\s+(-d|--decode)"
}

def find_indicators(command_text):
    if pd.isna(command_text):
        return ""

    matches = []

    for name, pattern in patterns.items():
        if re.search(pattern, str(command_text), re.IGNORECASE):
            matches.append(name)

    return ", ".join(matches)


# Apply audit indicators
df["audit_indicators"] = df["commands_observed"].apply(
    find_indicators
)

# Find LOW predictions containing suspicious indicators
low_review = df[
    (df["threat_level"] == "LOW") &
    (df["audit_indicators"] != "")
].copy()

# HIGH predictions for inspection
high_review = df[
    df["threat_level"] == "HIGH"
].copy()

low_review.to_csv(LOW_REVIEW_FILE, index=False)
high_review.to_csv(HIGH_REVIEW_FILE, index=False)

print("\n========== PREDICTION AUDIT ==========")

print("\nTotal LOW predictions:", len(df[df["threat_level"] == "LOW"]))

print("LOW predictions with suspicious indicators:", len(low_review))

print("\nHIGH predictions:", len(high_review))

print("\nSuspicious indicators found in LOW predictions:")

if len(low_review) > 0:
    print(
        low_review["audit_indicators"]
        .str.split(", ")
        .explode()
        .value_counts()
    )
else:
    print("No matching indicators found.")

print("\n========== POSSIBLE MISSED THREATS ==========")

if len(low_review) > 0:
    print(
        low_review[
            ["session", "audit_indicators", "commands_observed"]
        ].head(10).to_string(index=False)
    )
else:
    print("No LOW predictions matched the current audit rules.")

print("\nSaved files:")
print(LOW_REVIEW_FILE)
print(HIGH_REVIEW_FILE)

print("\n========== AUDIT COMPLETED ==========")
