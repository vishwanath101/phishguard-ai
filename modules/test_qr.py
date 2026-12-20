from modules.qr_scanner import scan_qr

image_path = input("Enter QR code image path: ")

result = scan_qr(image_path)

print("\n------ QR SCANNER RESULT ------")

for key, value in result.items():
    print(f"{key}: {value}")