import os
import tempfile

from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session
from modules.url_scanner import scan_url
from modules.sms_scanner import scan_sms
from modules.email_scanner import scan_email
from modules.qr_scanner import scan_qr
from modules.database import (
    init_db,
    register_user,
    login_user,
    save_scan,
    get_user_scans,
    get_scan_by_id
)
app = Flask(__name__)
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "phishguard-development-key-change-before-deployment"
)

init_db()
def save_scan_for_user(scan_type, content, result):

    user_id = session.get("user_id")

    if user_id:
        try:
            scan_id = save_scan(
                user_id,
                scan_type,
                content,
                result
            )
            return scan_id

        except Exception:
            app.logger.exception("Failed to save scan history.")

    return None



@app.route("/")
def home():
    if "user_id" not in session:
        return redirect(url_for("register"))

    return redirect(url_for("dashboard"))

# URL Scanner
@app.route("/api/scan-url", methods=["POST"])
def scan_url_api():

    data = request.get_json()

    if not data or not isinstance(data.get("url"), str):
        return jsonify({"error": "Please enter a valid URL."}), 400

    url = data["url"].strip()

    if not url:
        return jsonify({"error": "URL cannot be empty."}), 400

    result = scan_url(url)

    scan_id = save_scan_for_user("URL", url, result)

    if scan_id:
     result["scan_id"] = scan_id

    return jsonify(result)


# SMS Scanner
@app.route("/api/scan-sms", methods=["POST"])
def scan_sms_api():

    data = request.get_json()

    if not data or not isinstance(data.get("message"), str):
        return jsonify({"error": "Please enter an SMS message."}), 400

    message = data["message"].strip()

    if not message:
        return jsonify({"error": "SMS cannot be empty."}), 400

    result = scan_sms(message)

    scan_id = save_scan_for_user("SMS", message, result)

    if scan_id:
     result["scan_id"] = scan_id

    return jsonify(result)

# Email Scanner
@app.route("/api/scan-email", methods=["POST"])
def scan_email_api():

    data = request.get_json()

    if not data:
        return jsonify({"error": "Email details are required."}), 400

    sender = data.get("sender")
    subject = data.get("subject")
    body = data.get("body")

    if not all(isinstance(value, str) for value in [sender, subject, body]):
        return jsonify({"error": "Please provide valid email details."}), 400

    if not sender.strip() or not subject.strip() or not body.strip():
        return jsonify({"error": "All email fields are required."}), 400

    result = scan_email(sender, subject, body)

    email_content = f"Sender: {sender}\nSubject: {subject}\nBody: {body}"

    scan_id = save_scan_for_user("Email", email_content, result)

    if scan_id:
     result["scan_id"] = scan_id

    return jsonify(result)

# QR Code Scanner
@app.route("/api/scan-qr", methods=["POST"])
def scan_qr_api():

    if "qr_image" not in request.files:
        return jsonify({"error": "Please upload a QR code image."}), 400

    file = request.files["qr_image"]

    if not file.filename:
        return jsonify({"error": "No image selected."}), 400

    allowed_extensions = {"png", "jpg", "jpeg", "webp"}

    extension = file.filename.rsplit(".", 1)[-1].lower()

    if extension not in allowed_extensions:
        return jsonify({
            "error": "Only PNG, JPG and WEBP images are allowed."
        }), 400

    temp_path = None

    try:
        with tempfile.NamedTemporaryFile(
            suffix="." + extension,
            delete=False
        ) as temp_file:

            temp_path = temp_file.name
            file.save(temp_path)

        result = scan_qr(temp_path)

        qr_content = result.get("qr_content", file.filename)

        scan_id = save_scan_for_user("QR", qr_content, result)

        if scan_id:
         result["scan_id"] = scan_id

        return jsonify(result)

    finally:
        if temp_path and os.path.exists(temp_path):
            os.remove(temp_path)
# Registration Page
@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password:
            flash("All fields are required.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.")
            return redirect(url_for("register"))

        success = register_user(username, email, password)

        if success:
            flash("Account created successfully! Please login.")
            return redirect(url_for("login"))

        flash("Email already registered.")

    return render_template("register.html")

# Login Page
@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Please enter email and password.")
            return redirect(url_for("login"))

        user = login_user(email, password)

        if user:
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["email"] = user["email"]

            flash("Login successful!")
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.")

    return render_template("login.html")


# Logout
@app.route("/logout")
def logout():

    session.clear()

    flash("You have been logged out.")

    return redirect(url_for("login"))
# Dashboard
@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    scans = get_user_scans(session["user_id"])

    total_scans = len(scans)

    threats_detected = sum(
        1 for scan in scans
        if str(scan["risk"]).lower() == "high risk"
    )

    return render_template(
        "dashboard.html",
        username=session["username"],
        total_scans=total_scans,
        threats_detected=threats_detected
    )
# Scan History
@app.route("/history")
def history():

    if "user_id" not in session:
        flash("Please login to view your scan history.")
        return redirect(url_for("login"))

    scans = get_user_scans(session["user_id"])

    return render_template(
        "history.html",
        scans=scans
    )
# Individual Scan Result
@app.route("/result/<int:scan_id>")
def scan_result(scan_id):

    if "user_id" not in session:
        flash("Please login to view this report.")
        return redirect(url_for("login"))

    scan = get_scan_by_id(
        scan_id,
        session["user_id"]
    )

    if scan is None:
        flash("Scan report not found.")
        return redirect(url_for("history"))

    return render_template(
        "result.html",
        scan=scan
    )
@app.route("/scanners")
def scanners():
    if "user_id" not in session:
        return redirect(url_for("login"))

    return render_template("index.html")
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)