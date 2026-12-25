
import pandas as pd
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

INPUT_FILE = DATA_DIR / "simulated_attack_predictions.csv"
OUTPUT_FILE = DATA_DIR / "hybrid_detection_results.csv"
REVIEW_FILE = DATA_DIR / "hybrid_review_queue.csv"

df = pd.read_csv(INPUT_FILE)

# Strong indicators: require manual investigation
strong_rules = {
    "Remote script execution": r"curl\b[^|]*\|\s*(bash|sh)|wget\b[^|]*\|\s*(bash|sh)",
    "Malware execution chain": r"wget\b.*(?:miner|malware|botnet).*(?:chmod\s+\+x|/tmp/)",
    "SSH key persistence": r"(?:>>|>)\s*~?/\.ssh/authorized_keys",
    "Reverse shell": r"bash\s+-i|nc\s+.*-e|/dev/tcp/"
}

# Other suspicious indicators
medium_rules = {
    "Password file access": r"/etc/shadow",
    "Scheduled task inspection": r"crontab|/etc/cron",
    "Malware-related filename": r"malware|botnet|miner|payload",
    "Executable permission change": r"chmod\s+\+x"
}

def match_rules(text, rules):
    if pd.isna(text):
        return []

    return [
        name for name, pattern in rules.items()
        if re.search(pattern, str(text), re.IGNORECASE)
    ]

strong_matches = []
medium_matches = []
recommendations = []

for _, row in df.iterrows():

    commands = row["commands_observed"]

    strong = match_rules(commands, strong_rules)
    medium = match_rules(commands, medium_rules)

    strong_matches.append(", ".join(strong))
    medium_matches.append(", ".join(medium))

    if row["threat_level"] == "HIGH":
        recommendations.append("HIGH - ANALYST REVIEW")

    elif strong:
        recommendations.append("URGENT REVIEW - STRONG INDICATORS")

    elif row["threat_level"] == "MEDIUM" or medium:
        recommendations.append("MANUAL REVIEW")

    else:
        recommendations.append("NO RULE ALERT - ML LOW")

df["strong_indicators"] = strong_matches
df["additional_indicators"] = medium_matches
df["recommended_action"] = recommendations

# Save all results
df.to_csv(OUTPUT_FILE, index=False)

# Save sessions requiring investigation
review_df = df[
    df["recommended_action"] != "NO RULE ALERT - ML LOW"
].copy()

review_df.to_csv(REVIEW_FILE, index=False)

print("\n========== HYBRID DETECTION RESULTS ==========")

print("\nML Predictions:")
print(df["threat_level"].value_counts())

print("\nRecommended Actions:")
print(df["recommended_action"].value_counts())

print("\nTotal sessions:", len(df))
print("Sessions requiring review:", len(review_df))

print("\nStrong indicators found:",
      (df["strong_indicators"] != "").sum())

print("\nFiles saved:")
print(OUTPUT_FILE)
print(REVIEW_FILE)

print("\n========== COMPLETED ==========")
