
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

# 1. Load labeled dataset
DATA_PATH = "data/EdgeSentry_sessions_labeled.csv"

df = pd.read_csv(DATA_PATH)

print("Dataset loaded successfully!")
print("Total sessions:", len(df))

# 2. Select target
y = df["threat_level"]

# 3. Select independent numeric features
# Exclude features directly used by the labeling rules.
feature_columns = [
    "login_success",
    "command_count",
    "unique_commands",
    "total_events",
    "session_duration_seconds"
]

X = df[feature_columns].fillna(0)

# 4. Split into training and testing data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("\nTraining samples:", len(X_train))
print("Testing samples:", len(X_test))

# 5. Create Random Forest model
model = RandomForestClassifier(
    n_estimators=200,
    random_state=42,
    class_weight="balanced",
    max_depth=5
)

# 6. Train model
print("\nTraining model...")
model.fit(X_train, y_train)

# 7. Make predictions
y_pred = model.predict(X_test)

# 8. Evaluate model
print("\n========== MODEL EVALUATION ==========")

print("\nAccuracy:")
print(accuracy_score(y_test, y_pred))

print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    labels=["LOW", "MEDIUM", "HIGH"],
    zero_division=0
))

print("\nConfusion Matrix:")
print(confusion_matrix(
    y_test,
    y_pred,
    labels=["LOW", "MEDIUM", "HIGH"]
))

# 9. Feature importance
importance = pd.DataFrame({
    "Feature": feature_columns,
    "Importance": model.feature_importances_
})

importance = importance.sort_values(
    by="Importance",
    ascending=False
)

print("\nFeature Importance:")
print(importance)

# 10. Save trained model
joblib.dump(model, "edgesentry_model.pkl")

print("\nModel saved as edgesentry_model.pkl")
print("\nStage 5 completed!")
