"""Run: python tests/test_smoke.py   (from the project root)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from PIL import Image, ImageDraw, ImageFont

from fraudguard import (analyze_email, analyze_phone, analyze_screenshot,
                        analyze_sms, analyze_url)

FAILS = []


def check(name, rep, want_class=None, lo=0, hi=100):
    s = rep.score
    ok = (want_class is None or rep.classification in want_class) and (s is None or lo <= s <= hi)
    print(f"[{'PASS' if ok else 'FAIL'}] {name:38s} -> {rep.classification:28s} score={s}")
    if not ok:
        FAILS.append(name)


# ---- SMS
check("sms: KYC smishing (mobile sender)", analyze_sms(
    "Dear SBI user, your YONO account will be blocked today! Complete KYC update immediately: http://sbi-kyc-update.xyz/login",
    sender="+919876543210"), {"SMISHING"}, 60)
check("sms: legit UPI debit alert", analyze_sms(
    "Rs 450.00 debited from A/c XX4321 on 12-11-26 to VPA cafe@upi. UPI Ref 612345678901. If not you call 1800-1234. -SBI",
    sender="VM-SBIUPI"), {"SAFE / LIKELY LEGITIMATE"}, 0, 20)
check("sms: legit OTP with 'do not share'", analyze_sms(
    "482913 is your OTP to login to HDFC Bank NetBanking. Do not share it with anyone.", sender="AX-HDFCBK"),
    {"SAFE / LIKELY LEGITIMATE"}, 0, 20)
check("sms: lottery + apk", analyze_sms(
    "Congratulations you won Rs 25 lakh lucky draw! Install our app http://claim-prize.top/win.apk to get reward",
    sender="+447911123456"), {"MALICIOUS", "FRAUDULENT", "SMISHING"}, 60)
check("sms: friend text", analyze_sms("Hey, are we still on for dinner at 8? I'll book the table."),
      {"SAFE / LIKELY LEGITIMATE"}, 0, 15)
check("sms: remote app + secrecy", analyze_sms(
    "Sir this is bank support. Install AnyDesk and tell me the code. Do not tell anyone about this call."),
    None, 40)

# ---- Links
check("link: lookalike bank login", analyze_url("http://hdfcbank-secure-login.top/verify"), {"PHISHING"}, 50)
check("link: typosquat amazon", analyze_url("https://amaz0n-support.click/refund"), {"PHISHING", "SUSPICIOUS"}, 40)
check("link: IP + php", analyze_url("http://185.234.12.9/kyc/login.php"), {"SUSPICIOUS", "PHISHING"}, 21)
check("link: real google", analyze_url("https://www.google.com/search?q=weather"), {"SAFE-LOOKING"}, 0, 20)
check("link: real sbi", analyze_url("https://onlinesbi.sbi/"), {"SAFE-LOOKING"}, 0, 20)
check("link: github", analyze_url("https://github.com/anthropics"), {"SAFE-LOOKING"}, 0, 20)
check("link: bit.ly shortener", analyze_url("https://bit.ly/3xYz12"), None, 5)
check("link: apk download", analyze_url("http://free-rewards.buzz/app.apk"), {"SUSPICIOUS", "PHISHING"}, 21)

# ---- Email
RAW_PHISH = """From: "SBI Security" <alerts@sbi-secure-alerts.top>
Reply-To: helpdesk@gmail.com
Subject: Urgent: your account will be suspended
Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=sbi-secure-alerts.top; dkim=none; dmarc=fail
Content-Type: text/html

<html><body>Dear customer, verify your password and OTP immediately.
<a href="http://sbi-secure-alerts.top/login">https://www.onlinesbi.sbi/login</a></body></html>
"""
check("email: phishing with mismatch", analyze_email(RAW_PHISH), {"PHISHING", "MALICIOUS"}, 60)
RAW_OK = """From: Priya Sharma <priya@example-corp.com>
To: team@example-corp.com
Subject: Sprint review Friday
Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass
Content-Type: text/plain

Hi all, the sprint review is on Friday at 3pm. Please update your tickets before then. Thanks, Priya
"""
check("email: normal colleague mail", analyze_email(RAW_OK), {"SAFE / LIKELY LEGITIMATE"}, 0, 20)

# ---- Phone
check("phone: number only -> unknown", analyze_phone("+91 98765 43210"), {"UNKNOWN / INSUFFICIENT INFORMATION"})
check("phone: bank-caller description", analyze_phone(
    "9876543210", "He said he is from SBI customer care, asked me to share OTP and install AnyDesk immediately, do not tell anyone"),
    {"POTENTIAL SCAM", "HIGH-RISK FRAUD INDICATOR"}, 41)
check("phone: 140 series", analyze_phone("1400123456"), {"SPAM", "SUSPICIOUS"})
check("phone: invalid format", analyze_phone("12345"), {"UNKNOWN / INSUFFICIENT INFORMATION"})

# ---- Screenshot (synthetic image drawn with PIL)
try:
    font = ImageFont.load_default(size=30)
except TypeError:
    font = ImageFont.load_default()
img = Image.new("RGB", (900, 500), "white")
dr = ImageDraw.Draw(img)
for i, line in enumerate(["Payment Successful", "Paid to Rahul Kumar", "Rs 25000", "UPI Transaction",
                          "12 Dec 2031", "Verify KYC now http://paytm-kyc-update.xyz/login"]):
    dr.text((40, 40 + i * 70), line, fill="black", font=font)
r = analyze_screenshot(img)
check("screenshot: fake payment + phishing url", r, {"FAKE PAYMENT INDICATOR", "PHISHING", "POTENTIAL FRAUD"}, 30)
blank = analyze_screenshot(Image.new("RGB", (400, 300), "white"))
check("screenshot: blank image -> unknown", blank, {"UNKNOWN / INSUFFICIENT EVIDENCE"})

print("\n" + ("ALL TESTS PASSED" if not FAILS else f"FAILED: {FAILS}"))
sys.exit(1 if FAILS else 0)
