
"""
Model 4 - Screenshot analyzer.

Pipeline:
OCR (Tesseract) -> text rules -> SMS text model -> URL analysis
-> QR decoding -> payment screenshot checks -> editing metadata.

Visual forgery detection is deliberately NOT scored.
"""

import re
from datetime import datetime
from urllib.parse import parse_qs, urlparse

from PIL import Image, ExifTags

try:
    import pytesseract
except ImportError:
    pytesseract = None

from .common import Report, add_ml, default_actions, make_verdict
from .link_model import analyze_url, extract_urls
from .sms_model import ml_probability
from .text_features import BANK_WORDS, SMISH_KEYS, classify_text, scan_text


# --------------------------------------------------
# TESSERACT CONFIGURATION
# --------------------------------------------------

if pytesseract is not None:
    pytesseract.pytesseract.tesseract_cmd = (
        r"C:\Program Files\Tesseract-OCR\tesseract.exe"
    )


# --------------------------------------------------
# REGULAR EXPRESSIONS
# --------------------------------------------------

EDITORS = re.compile(
    r"photoshop|gimp|canva|picsart|snapseed|lightroom|pixlr|photopea|fotor",
    re.I
)

PAY_WORDS = re.compile(
    r"(payment|transaction|transfer|paid|money sent|sent to|received from)"
    r"[^\n]{0,30}(success|successful|completed|done)|"
    r"(success|successful|completed)[^\n]{0,30}"
    r"(payment|transaction|transfer)|paid to|money sent",
    re.I
)

PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)"
)

MONTHS = {
    m: i
    for i, m in enumerate(
        ["jan", "feb", "mar", "apr", "may", "jun",
         "jul", "aug", "sep", "oct", "nov", "dec"],
        1
    )
}

DATE_RE = re.compile(
    r"\b(\d{1,2})[\s/.-]+([A-Za-z]{3,9}|\d{1,2})"
    r"[a-z]*[\s/,-]+(\d{4})\b",
    re.I
)


# --------------------------------------------------
# SCREENSHOT-SPECIFIC PHISHING RULES
# --------------------------------------------------

BANK_IMPERSONATION_RE = re.compile(
    r"\b(yono|sbi|state bank of india|hdfc|icici|axis bank)\b",
    re.I
)

ACCOUNT_THREAT_RE = re.compile(
    r"\b(account|bank account)\b.{0,60}"
    r"\b(blocked|suspended|disabled|frozen|closed)\b",
    re.I
)

SENSITIVE_INFO_RE = re.compile(
    r"\b(update|verify|submit|provide|confirm|enter)\b.{0,60}"
    r"\b(pan card|pan number|aadhaar|account number|card details)\b",
    re.I
)

URGENT_RE = re.compile(
    r"\b(today|immediately|urgent|now|within 24 hours|expire|"
    r"last chance|as soon as possible)\b",
    re.I
)

SHORT_URL_RE = re.compile(
    r"\b(byrl\.me|bit\.ly|tinyurl\.com|t\.co|cutt\.ly|"
    r"is\.gd|rebrand\.ly|shorturl\.at)\b",
    re.I
)


# --------------------------------------------------
# OCR
# --------------------------------------------------

def ocr_text(img) -> str:
    if pytesseract is None:
        raise RuntimeError("pytesseract is not installed")

    processed = img.convert("L")

    if processed.width < 1000:
        processed = processed.resize(
            (processed.width * 2, processed.height * 2)
        )

    return pytesseract.image_to_string(processed)


# --------------------------------------------------
# DATE EXTRACTION
# --------------------------------------------------

def _dates(text):
    out = []

    for day, month, year in DATE_RE.findall(text):
        try:
            if month.isdigit():
                month_number = int(month)
            else:
                month_number = MONTHS.get(month.lower()[:3])

            if (
                month_number
                and 1 <= int(day) <= 31
                and 1 <= month_number <= 12
            ):
                out.append(
                    datetime(int(year), month_number, int(day))
                )

        except ValueError:
            pass

    return out


# --------------------------------------------------
# QR CODE DECODING
# --------------------------------------------------

def decode_qr(img):
    try:
        import cv2
        import numpy as np

        arr = cv2.cvtColor(
            np.asarray(img.convert("RGB")),
            cv2.COLOR_RGB2BGR
        )

        data, _, _ = cv2.QRCodeDetector().detectAndDecode(arr)

        return data or None

    except Exception:
        return None


# --------------------------------------------------
# MAIN SCREENSHOT ANALYZER
# --------------------------------------------------

def analyze_screenshot(path_or_img, text_override: str = None) -> Report:

    rep = Report("SCREENSHOT")

    rep.caps = {
        "sender": 15,
        "otp": 20,
        "financial": 20,
        "social": 10,
        "app": 25,
        "url": 20,
        "ml": 20,
        "payment": 20,
        "metadata": 15,
        "qr": 20
    }

    img = (
        Image.open(path_or_img)
        if not isinstance(path_or_img, Image.Image)
        else path_or_img
    )

    rep.note(
        "IMAGE INFORMATION",
        f"Format: {img.format or 'n/a'}  "
        f"Size: {img.width}x{img.height}  "
        f"Mode: {img.mode}"
    )

    # ----------------------------------------------
    # TEXT EXTRACTION
    # ----------------------------------------------

    text = text_override

    if text is None:
        try:
            text = ocr_text(img)

        except Exception as e:
            text = ""
            rep.limitations.append(
                f"OCR unavailable ({e}); install Tesseract + pytesseract."
            )

    text = text.strip()

    rep.note(
        "IMAGE INFORMATION",
        "Extracted text: " +
        (re.sub(r"\s+", " ", text)[:500] or "NONE")
    )

    # ----------------------------------------------
    # IMAGE METADATA
    # ----------------------------------------------

    try:
        exif = img.getexif()

        tags = {
            ExifTags.TAGS.get(k, k): v
            for k, v in exif.items()
        }

    except Exception:
        tags = {}

    software = (
        str(tags.get("Software", "")) +
        " " +
        str(img.info.get("Software", ""))
    )

    if EDITORS.search(software):
        rep.add(
            "editor",
            15,
            f"Metadata names an image editor ({software.strip()})",
            "Possibly edited image",
            "metadata"
        )

    rep.note(
        "IMAGE MANIPULATION ANALYSIS",
        "Metadata: " +
        (
            software.strip()
            or "No useful metadata. Absence proves nothing."
        )
    )

    rep.note(
        "IMAGE MANIPULATION ANALYSIS",
        "Pixel-level forgery detection: NOT PERFORMED "
        "(unreliable on UI screenshots)"
    )

    # ----------------------------------------------
    # TEXT RULES AND PHISHING DETECTION
    # ----------------------------------------------

    hits = scan_text(text, rep) if text else []

    if text:

        # Bank impersonation
        if BANK_IMPERSONATION_RE.search(text):
            rep.add(
                "bank_impersonation",
                10,
                "Message mentions or impersonates a banking service",
                "Possible bank impersonation",
                "sender"
            )

        # Account blocking threats
        if ACCOUNT_THREAT_RE.search(text):
            rep.add(
                "account_threat",
                15,
                "Message threatens account blocking or suspension",
                "Account blocking threat",
                "financial"
            )

        # Sensitive information requests
        if SENSITIVE_INFO_RE.search(text):
            rep.add(
                "sensitive_request",
                15,
                "Message requests sensitive financial or identity information",
                "Sensitive information request",
                "financial"
            )

        # Urgency and pressure
        if URGENT_RE.search(text):
            rep.add(
                "urgent_message",
                5,
                "Message uses urgency to pressure the recipient",
                "Urgent message",
                "social"
            )

        # Known shortened URL services
        if SHORT_URL_RE.search(text):
            rep.add(
                "short_url",
                10,
                "Message contains a potentially suspicious shortened URL",
                "Suspicious shortened URL",
                "url"
            )

    # ----------------------------------------------
    # URL ANALYSIS
    # ----------------------------------------------

    worst = 0
    urls = extract_urls(text) if text else []

    for url in urls:

        url_report = analyze_url(url)

        worst = max(worst, url_report.score or 0)

        rep.note(
            "MESSAGE AND PHISHING ANALYSIS",
            f"URL {url} -> {url_report.classification} "
            f"(risk {url_report.score})"
        )

        for threat in url_report.threats:
            if threat not in rep.threats:
                rep.threats.append(threat)

    if worst >= 41:
        rep.add(
            "url_bad",
            20,
            "Contains a dangerous-looking link",
            group="url"
        )

    elif worst >= 21:
        rep.add(
            "url_mid",
            10,
            "Contains a questionable link",
            group="url"
        )

    # ----------------------------------------------
    # PHONE NUMBER DETECTION
    # ----------------------------------------------

    phones = sorted(set(PHONE_RE.findall(text)))

    if phones:
        rep.note(
            "MESSAGE AND PHISHING ANALYSIS",
            "Phone numbers seen: " +
            ", ".join(phones) +
            " (not verified)"
        )

    # ----------------------------------------------
    # PAYMENT SCREENSHOT CHECKS
    # ----------------------------------------------

    is_payment = bool(PAY_WORDS.search(text))

    if is_payment:

        rep.note(
            "PAYMENT ANALYSIS",
            "Screenshot claims a successful payment - "
            "this proves NOTHING by itself."
        )

        refs = re.findall(
            r"(?<!\d)\d{12}(?!\d)",
            text
        )

        rep.note(
            "PAYMENT ANALYSIS",
            f"12-digit reference/UTR found: "
            f"{refs[0] if refs else 'none'}"
        )

        if not refs and re.search(r"\bupi\b", text, re.I):
            rep.add(
                "no_utr",
                10,
                "UPI payment screenshot without a 12-digit reference number",
                "Possible fake payment confirmation",
                "payment"
            )

        future = [
            date for date in _dates(text)
            if date > datetime.now()
        ]

        if future:
            rep.add(
                "future_date",
                15,
                f"Payment dated in the future "
                f"({future[0]:%d %b %Y})",
                "Possible fake payment confirmation",
                "payment"
            )

        rep.note(
            "PAYMENT ANALYSIS",
            "Verification status: NOT VERIFIED - "
            "confirm in the receiving bank account/app."
        )

    # ----------------------------------------------
    # QR CODE ANALYSIS
    # ----------------------------------------------

    qr = decode_qr(img)

    if qr:

        rep.note(
            "QR CODE ANALYSIS",
            f"Decoded: {qr[:200]}"
        )

        if qr.lower().startswith("upi://"):

            query = parse_qs(urlparse(qr).query)

            rep.note(
                "QR CODE ANALYSIS",
                f"UPI payee: {query.get('pa', ['?'])[0]}  "
                f"name: {query.get('pn', ['?'])[0]}  "
                f"amount: {query.get('am', ['-'])[0]}"
            )

            if re.search(
                r"\b(receive|refund|cashback|get money|credit)\b",
                text,
                re.I
            ):
                rep.add(
                    "qr_receive",
                    20,
                    "QR is a PAYMENT code but the text says "
                    "you will RECEIVE money",
                    "QR-code payment scam",
                    "qr"
                )

        else:

            qr_report = analyze_url(qr)

            rep.note(
                "QR CODE ANALYSIS",
                f"Destination classified "
                f"{qr_report.classification} "
                f"(risk {qr_report.score})"
            )

            if (qr_report.score or 0) >= 41:
                rep.add(
                    "qr_url",
                    20,
                    "QR code leads to a dangerous-looking link",
                    "Malicious QR destination",
                    "qr"
                )

    else:

        rep.note(
            "QR CODE ANALYSIS",
            "No QR code decoded (or none present)"
        )

    # ----------------------------------------------
    # MACHINE LEARNING ANALYSIS
    # ----------------------------------------------

    add_ml(
        rep,
        ml_probability(text) if text else None
    )

    # ----------------------------------------------
    # FINAL CLASSIFICATION
    # ----------------------------------------------

    score = rep.score or 0
    keys = set(rep.findings)

    phishing_indicators = {
        "otp_request",
        "url_bad",
        "qr_url",
        "bank_impersonation",
        "account_threat",
        "sensitive_request",
        "short_url"
    }

    if not text and not qr and not rep.findings:

        rep.assessable = False

        rep.classification = (
            "UNKNOWN / INSUFFICIENT EVIDENCE"
        )

        rep.limitations.append(
            "No readable text or QR code found. "
            "Try a clearer, uncropped screenshot."
        )

    elif keys & {"no_utr", "future_date"} and is_payment:

        rep.classification = "FAKE PAYMENT INDICATOR"

    elif score >= 41 and keys & (SMISH_KEYS | phishing_indicators):

        rep.classification = "PHISHING"

    elif score >= 41:

        rep.classification = "POTENTIAL FRAUD"

    elif "editor" in keys:

        rep.classification = "POTENTIALLY MANIPULATED"

    elif score >= 21:

        rep.classification = "SUSPICIOUS"

    else:

        rep.classification = "SAFE-LOOKING"

    rep.limitations.append(
        "Authenticity of payments, logos, and documents "
        "cannot be established from an image alone."
    )

    # ----------------------------------------------
    # RECOMMENDED ACTIONS AND VERDICT
    # ----------------------------------------------

    default_actions(
        rep,
        financial=(
            is_payment or
            bool(BANK_WORDS.search(text))
        )
    )

    make_verdict(rep)

    return rep
