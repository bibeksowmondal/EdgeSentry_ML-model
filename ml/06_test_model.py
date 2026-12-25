
import json
import joblib
import pandas as pd
from pathlib import Path
from collections import defaultdict

# -------------------------------------------------
# 1. Define file paths
# -------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"

INPUT_FILE = DATA_DIR / "simulated_attacks.json"
MODEL_FILE = BASE_DIR / "edgesentry_improved_model.pkl"
OUTPUT_FILE = DATA_DIR / "simulated_attack_predictions.csv"


# -------------------------------------------------
# 2. Check whether required files exist
# -------------------------------------------------

if not INPUT_FILE.exists():
    raise FileNotFoundError(
        f"Dataset not found: {INPUT_FILE}\n"
        "Place simulated_attack.json inside the ml/data folder."
    )

if not MODEL_FILE.exists():
    raise FileNotFoundError(
        f"Model not found: {MODEL_FILE}\n"
        "Make sure edgesentry_improved_model.pkl is inside ml."
    )


# -------------------------------------------------
# 3. Read Cowrie JSONL data and group by session
# -------------------------------------------------

sessions = defaultdict(list)

with open(INPUT_FILE, "r", encoding="utf-8") as file:
    for line_number, line in enumerate(file, start=1):
        line = line.strip()

        if not line:
            continue

        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            print(f"Skipping invalid JSON at line {line_number}")
            continue

        session_id = event.get("session")

        if session_id:
            sessions[session_id].append(event)

print(f"\nTotal sessions found: {len(sessions)}")


# -------------------------------------------------
# 4. Extract the same features used during training
# -------------------------------------------------

rows = []

for session_id, events in sessions.items():

    login_success = 0
    login_failed = 0
    command_count = 0
    command_failed = 0

    commands = []

    session_duration = 0

    for event in events:

        event_type = event.get("eventid", "")

        if event_type == "cowrie.login.success":
            login_success += 1

        elif event_type == "cowrie.login.failed":
            login_failed += 1

        elif event_type == "cowrie.command.input":
            command_count += 1

            command = event.get("input", "")

            if command:
                commands.append(str(command))

        elif event_type == "cowrie.command.failed":
            command_failed += 1

        elif event_type == "cowrie.session.closed":
            session_duration = float(event.get("duration", 0) or 0)

    unique_commands = len(set(commands))
    total_events = len(events)

    commands_observed = " ".join(commands)

    rows.append({
        "session": session_id,
        "commands_observed": commands_observed,
        "login_success": login_success,
        "login_failed": login_failed,
        "command_count": command_count,
        "command_failed": command_failed,
        "unique_commands": unique_commands,
        "total_events": total_events,
        "session_duration_seconds": session_duration
    })


# -------------------------------------------------
# 5. Convert extracted features into a DataFrame
# -------------------------------------------------

df = pd.DataFrame(rows)

feature_columns = [
    "commands_observed",
    "login_success",
    "login_failed",
    "command_count",
    "command_failed",
    "unique_commands",
    "total_events",
    "session_duration_seconds"
]

X = df[feature_columns]

print("\nFeature extraction completed.")
print(f"Sessions prepared for prediction: {len(X)}")


# -------------------------------------------------
# 6. Load the trained EdgeSentry model
# -------------------------------------------------

print("\nLoading trained EdgeSentry model...")

model = joblib.load(MODEL_FILE)


# -------------------------------------------------
# 7. Predict threat levels
# -------------------------------------------------

print("Predicting threat levels...")

predictions = model.predict(X)

df["threat_level"] = predictions


# -------------------------------------------------
# 8. Save prediction results
# -------------------------------------------------

output_columns = [
    "session",
    "threat_level",
    "login_success",
    "login_failed",
    "command_count",
    "command_failed",
    "unique_commands",
    "total_events",
    "session_duration_seconds",
    "commands_observed"
]

df[output_columns].to_csv(OUTPUT_FILE, index=False)


# -------------------------------------------------
# 9. Display threat summary
# -------------------------------------------------

print("\n========== EDGESENTRY TEST RESULTS ==========")

print("\nThreat Level Distribution:")

summary = (
    df["threat_level"]
    .value_counts()
    .reindex(["LOW", "MEDIUM", "HIGH"], fill_value=0)
)

print(summary)

print("\nTotal Sessions:", len(df))
print("HIGH Threat:", summary["HIGH"])
print("MEDIUM Threat:", summary["MEDIUM"])
print("LOW Threat:", summary["LOW"])

print("\nPrediction file saved successfully:")
print(OUTPUT_FILE)

print("\n========== TESTING COMPLETED ==========")
