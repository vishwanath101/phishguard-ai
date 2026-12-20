from modules.email_scanner import scan_email

test_emails = [

    {
        "sender": "support@fake-bank.com",
        "subject": "Urgent! Your bank account will be blocked",
        "body": "Verify your account immediately. Enter your password to restore access."
    },

    {
        "sender": "winner@example.com",
        "subject": "Congratulations! You won a lottery",
        "body": "Click here to claim your reward."
    },

    {
        "sender": "friend@gmail.com",
        "subject": "Meeting tomorrow",
        "body": "Hello, let's meet tomorrow at 10 AM."
    },

    {
        "sender": "security@example.com",
        "subject": "Security notification",
        "body": "Your OTP is 123456. Do not share it with anyone."
    }
]

for email in test_emails:

    result = scan_email(
        email["sender"],
        email["subject"],
        email["body"]
    )

    print("\n-----------------------------")
    print("Sender:", email["sender"])
    print("Subject:", email["subject"])
    print("Result:", result["result"])
    print("Risk:", result["risk"])
    print("Score:", result["score"])

    print("Reasons:")

    for reason in result["reasons"]:
        print("-", reason)