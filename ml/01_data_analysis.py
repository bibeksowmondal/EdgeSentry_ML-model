
import json
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from collections import Counter
from pathlib import Path

# Dataset location
LOG_FILE = Path("../logs/cowrie.jsonl")

records = []
invalid_lines = 0

# Load JSONL
with open(LOG_FILE, "r", encoding="utf-8") as file:
    for line in file:
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            invalid_lines += 1

df = pd.DataFrame(records)

print("\n========== DATASET SUMMARY ==========")
print("Total records:", len(df))
print("Invalid JSON lines:", invalid_lines)
print("Unique sessions:", df["session"].nunique()
      if "session" in df.columns else "Session field missing")

print("\n========== DATASET COLUMNS ==========")
print(df.columns.tolist())

print("\n========== MISSING VALUES ==========")
print(df.isnull().sum().sort_values(ascending=False))

print("\n========== EVENT DISTRIBUTION ==========")
print(df["eventid"].value_counts().head(20))

print("\n========== PROTOCOL DISTRIBUTION ==========")
if "protocol" in df.columns:
    print(df["protocol"].value_counts())

print("\n========== TOP USERNAMES ==========")
if "username" in df.columns:
    print(df["username"].value_counts().head(15))

print("\n========== TARGET PORTS ==========")
if "dst_port" in df.columns:
    print(df["dst_port"].value_counts().head(15))

# Event visualization
plt.figure(figsize=(12, 6))
df["eventid"].value_counts().head(15).plot(kind="bar")
plt.title("Top 15 Cowrie Security Events")
plt.xlabel("Event ID")
plt.ylabel("Number of Events")
plt.xticks(rotation=45, ha="right")
plt.tight_layout()
plt.savefig("event_distribution.png")
plt.show()

# Protocol visualization
if "protocol" in df.columns:
    plt.figure(figsize=(7, 5))
    df["protocol"].value_counts().plot(kind="bar")
    plt.title("Protocol Distribution")
    plt.tight_layout()
    plt.savefig("protocol_distribution.png")
    plt.show()

# Save a flattened copy for inspection
df.to_csv("raw_logs_analysis.csv", index=False)

print("\nAnalysis completed!")
