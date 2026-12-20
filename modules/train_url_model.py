import pandas as pd

# Load dataset
df = pd.read_csv("database/malicious_phish.csv")

# Remove missing and duplicate URLs
df = df.dropna(subset=["url", "type"])
df = df.drop_duplicates(subset=["url"])

# Convert four categories into two categories
df["label"] = df["type"].apply(
    lambda x: 0 if x == "benign" else 1
)

# Keep only required columns
df = df[["url", "label"]]

# Save prepared dataset
df.to_csv("database/prepared_urls.csv", index=False)

# Display information
print("Dataset preparation completed!")
print("Total URLs:", len(df))

print("\nCategory distribution:")
print(df["label"].value_counts())

print("\nSample data:")
print(df.head())