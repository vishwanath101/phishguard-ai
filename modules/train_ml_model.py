import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

from url_features import extract_features

print("Loading dataset...")

df = pd.read_csv("database/prepared_urls.csv")

# Use a representative sample for the first training run
df = df.groupby("label", group_keys=False).sample(
    n=50000, random_state=42
)

print("Extracting URL features...")

X = pd.DataFrame(
    df["url"].apply(extract_features).tolist()
)

y = df["label"]

print("Splitting dataset...")

X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

print("Training Random Forest model...")

model = RandomForestClassifier(
    n_estimators=150,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced"
)

model.fit(X_train, y_train)

print("Evaluating model...")

predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print("\nModel Accuracy:", round(accuracy * 100, 2), "%")

print("\nClassification Report:")
print(classification_report(y_test, predictions))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, predictions))

# Save model and feature names together
joblib.dump(
    {
        "model": model,
        "feature_names": list(X.columns)
    },
    "models/url_model.pkl"
)

print("\nModel saved successfully!")