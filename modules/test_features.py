from url_features import extract_features

url = "http://secure-login-example.com/verify-account"

features = extract_features(url)

print("URL:", url)
print("\nExtracted Features:")

for name, value in features.items():
    print(f"{name}: {value}")