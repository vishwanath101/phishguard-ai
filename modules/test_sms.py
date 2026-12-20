from modules.sms_scanner import scan_sms

test_messages = [

    "Congratulations! You won a free gift. Click here to claim your prize.",

    "Your bank account will be blocked. Verify your KYC immediately.",

    "Your OTP is 123456. Do not share it with anyone.",

    "Hello, your appointment is confirmed for tomorrow at 10 AM.",

    "You have won a lottery! Claim your reward now."

]

for message in test_messages:

    result = scan_sms(message)

    print("\n-----------------------------")
    print("SMS:", message)
    print("Result:", result["result"])
    print("Risk:", result["risk"])
    print("Score:", result["score"])
    print("Reasons:")

    for reason in result["reasons"]:
        print("-", reason)