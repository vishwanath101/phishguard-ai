console.log("PhishGuard AI loaded successfully!");

document.addEventListener("DOMContentLoaded", function () {

    // Display results
    function displayResult(container, data) {

        container.replaceChildren();

        const heading = document.createElement("h3");
        heading.textContent = data.result;

        const risk = document.createElement("p");
        risk.textContent = "Risk Level: " + data.risk;

        const score = document.createElement("p");
        score.textContent = "Detection Score: " +
            (data.score ?? data.confidence) + "%";

        const reasonsHeading = document.createElement("h4");
        reasonsHeading.textContent = "Analysis Details:";

        const list = document.createElement("ul");

        (data.reasons || []).forEach(function (reason) {
            const item = document.createElement("li");
            item.textContent = reason;
            list.appendChild(item);
        });

        container.appendChild(heading);
        container.appendChild(risk);
        container.appendChild(score);
        container.appendChild(reasonsHeading);
        container.appendChild(list);
    // Open dedicated result page after a successful saved scan
if (data.scan_id) {
    window.location.href = `/result/${data.scan_id}`;
}
    
    }


    // URL Scanner
    const urlInput = document.getElementById("urlInput");
    const scanUrlBtn = document.getElementById("scanUrlBtn");
    const urlResult = document.getElementById("urlResult");

    if (scanUrlBtn && urlInput && urlResult) {

        scanUrlBtn.addEventListener("click", async function () {

            const url = urlInput.value.trim();

            if (!url) {
                urlResult.textContent = "Please enter a URL.";
                return;
            }

            scanUrlBtn.disabled = true;
            scanUrlBtn.textContent = "Scanning...";

            try {
                const response = await fetch("/api/scan-url", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({url: url})
                });

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.error || "Scanning failed.");
                }

                displayResult(urlResult, data);

            } catch (error) {
                urlResult.textContent = "Error: " + error.message;

            } finally {
                scanUrlBtn.disabled = false;
                scanUrlBtn.textContent = "Scan URL";
            }
        });
    }


    // SMS Scanner
    const smsInput = document.getElementById("smsInput");
    const scanSmsBtn = document.getElementById("scanSmsBtn");
    const smsResult = document.getElementById("smsResult");

    if (scanSmsBtn && smsInput && smsResult) {

        scanSmsBtn.addEventListener("click", async function () {

            const message = smsInput.value.trim();

            if (!message) {
                smsResult.textContent = "Please enter an SMS message.";
                return;
            }

            scanSmsBtn.disabled = true;
            scanSmsBtn.textContent = "Analyzing...";

            try {
                const response = await fetch("/api/scan-sms", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({message: message})
                });

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.error || "Scanning failed.");
                }

                displayResult(smsResult, data);

            } catch (error) {
                smsResult.textContent = "Error: " + error.message;

            } finally {
                scanSmsBtn.disabled = false;
                scanSmsBtn.textContent = "Scan SMS";
            }
        });
    }


    // Email Scanner
    const emailSender = document.getElementById("emailSender");
    const emailSubject = document.getElementById("emailSubject");
    const emailBody = document.getElementById("emailBody");
    const scanEmailBtn = document.getElementById("scanEmailBtn");
    const emailResult = document.getElementById("emailResult");

    if (scanEmailBtn && emailSender && emailSubject &&
        emailBody && emailResult) {

        scanEmailBtn.addEventListener("click", async function () {

            const sender = emailSender.value.trim();
            const subject = emailSubject.value.trim();
            const body = emailBody.value.trim();

            if (!sender || !subject || !body) {
                emailResult.textContent =
                    "Please fill in all email fields.";
                return;
            }

            scanEmailBtn.disabled = true;
            scanEmailBtn.textContent = "Analyzing...";

            try {
                const response = await fetch("/api/scan-email", {
                    method: "POST",
                    headers: {"Content-Type": "application/json"},
                    body: JSON.stringify({
                        sender: sender,
                        subject: subject,
                        body: body
                    })
                });

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.error || "Scanning failed.");
                }

                displayResult(emailResult, data);

            } catch (error) {
                emailResult.textContent =
                    "Error: " + error.message;

            } finally {
                scanEmailBtn.disabled = false;
                scanEmailBtn.textContent = "Scan Email";
            }
        });
    }

    // QR Code Scanner
    const qrImage = document.getElementById("qrImage");
    const scanQrBtn = document.getElementById("scanQrBtn");
    const qrResult = document.getElementById("qrResult");

    if (scanQrBtn && qrImage && qrResult) {

        scanQrBtn.addEventListener("click", async function () {

            const file = qrImage.files[0];

            if (!file) {
                qrResult.textContent = "Please upload a QR code image.";
                return;
            }

            scanQrBtn.disabled = true;
            scanQrBtn.textContent = "Scanning...";

            const formData = new FormData();
            formData.append("qr_image", file);

            try {

                const response = await fetch("/api/scan-qr", {
                    method: "POST",
                    body: formData
                });

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.error || "QR scanning failed.");
                }

                displayResult(qrResult, data);

            } catch (error) {

                qrResult.textContent = "Error: " + error.message;

            } finally {

                scanQrBtn.disabled = false;
                scanQrBtn.textContent = "Scan QR Code";

            }
        });
    }
});