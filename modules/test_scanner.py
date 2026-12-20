from modules.url_scanner import scan_url

test_urls = [
    "https://www.google.com",
    "http://secure-login-example.com/verify-account",
    "http://192.168.1.1/login",
    "https://google.com.evil-site.com"
]

for url in test_urls:

    result = scan_url(url)

    print("\n-----------------------------")
    print("URL:", result["url"])
    print("Result:", result["result"])
    print("Risk:", result["risk"])
    print("ML Malicious Probability:", result["confidence"], "%")

    print("Reasons:")

    for reason in result["reasons"]:
        print("-", reason)