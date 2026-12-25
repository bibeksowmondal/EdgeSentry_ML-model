
import pandas as pd
import joblib

from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score
)

# 1. Load dataset
df = pd.read_csv("data/EdgeSentry_sessions_labeled.csv")

df["commands_observed"] = (
    df["commands_observed"].fillna("").astype(str)
)

print("Dataset loaded:", len(df), "sessions")
print("\nLabel distribution:")
print(df["threat_level"].value_counts())

# 2. Select independent numerical features
numeric_features = [
    "login_success",
    "login_failed",
    "command_count",
    "command_failed",
    "unique_commands",
    "total_events",
    "session_duration_seconds"
]

X = df[["commands_observed"] + numeric_features]
y = df["threat_level"]

# 3. Convert commands into TF-IDF features
preprocessor = ColumnTransformer(
    transformers=[
        (
            "command_text",
            TfidfVectorizer(
                ngram_range=(1, 2),
                min_df=2,
                max_features=300,
                sublinear_tf=True
            ),
            "commands_observed"
        ),
        (
            "numeric",
            Pipeline([
                ("imputer", SimpleImputer(strategy="median")),
                ("scaler", StandardScaler())
            ]),
            numeric_features
        )
    ]
)

# 4. Create improved Linear SVM model
model = Pipeline([
    ("features", preprocessor),
    ("classifier", LinearSVC(
        class_weight="balanced",
        C=0.5,
        random_state=42
    ))
])

# 5. Group identical command strings together
groups = df["commands_observed"]

cv = StratifiedGroupKFold(
    n_splits=5,
    shuffle=True,
    random_state=42
)

# 6. Evaluate using cross-validation
print("\nRunning grouped 5-fold cross-validation...")

predictions = cross_val_predict(
    model,
    X,
    y,
    cv=cv,
    groups=groups
)

# 7. Display evaluation
print("\n========== IMPROVED MODEL RESULTS ==========")

print("\nAccuracy:")
print(round(accuracy_score(y, predictions), 4))

print("\nMacro F1-score:")
print(round(f1_score(y, predictions, average="macro"), 4))

print("\nClassification Report:")
print(classification_report(
    y,
    predictions,
    labels=["LOW", "MEDIUM", "HIGH"],
    zero_division=0
))

print("\nConfusion Matrix:")
print(confusion_matrix(
    y,
    predictions,
    labels=["LOW", "MEDIUM", "HIGH"]
))

# 8. Train final model on all labeled sessions
print("\nTraining final model on all sessions...")
model.fit(X, y)

# 9. Save improved model
joblib.dump(model, "edgesentry_improved_model.pkl")

print("\nImproved model saved!")
print("File: edgesentry_improved_model.pkl")
