"""Model 2 - SMS analyzer: sender-ID checks + rule engine + TF-IDF/LogReg model + link analysis."""
import re

from .common import Report, add_ml, default_actions, load_model, make_verdict
from .link_model import analyze_url, extract_urls
from .text_features import BANK_WORDS, PROMO, classify_text, scan_text

HEADER_RE = re.compile(r"^[A-Za-z]{2}-[A-Za-z0-9]{3,8}$")   # e.g. VM-HDFCBK, AX-SBIINB
MOBILE_IN = re.compile(r"^(\+?91|0)?[6-9]\d{9}$")


def ml_probability(text: str, model_name: str = "sms"):
    mdl = load_model(model_name)
    if mdl is None:
        return None
    try:
        return float(mdl.predict_proba([text])[0][1])
    except Exception:
        return None


def analyze_sender(rep: Report, sender, text):
    if not sender:
        rep.note("SENDER ANALYSIS", "Sender: NOT AVAILABLE")
        rep.limitations.append("No sender number/ID supplied, so sender checks were skipped.")
        return
    s = sender.strip().replace(" ", "")
    rep.note("SENDER ANALYSIS", f"Sender: {s}")
    claims_bank = bool(BANK_WORDS.search(text))
    if HEADER_RE.match(s):
        rep.note("SENDER ANALYSIS", "Type: alphanumeric sender header (format looks like a registered Indian header). "
                 "Headers can still be misused - not proof of authenticity.")
    elif MOBILE_IN.match(s):
        rep.note("SENDER ANALYSIS", "Type: ordinary Indian mobile number")
        if claims_bank:
            rep.add("sender_mobile", 15, "Bank / KYC / payment message sent from a personal mobile number",
                    "Possible sender impersonation", "sender")
    elif s.startswith("+") or s.startswith("00"):
        rep.note("SENDER ANALYSIS", "Type: international number")
        rep.add("sender_intl", 12, "Message from an international number" +
                (" claiming to be a local bank/service" if claims_bank else ""),
                "Possible sender impersonation", "sender")
    else:
        rep.note("SENDER ANALYSIS", "Type: unrecognised sender format")
        rep.add("sender_odd", 8, "Sender ID does not match standard header or mobile formats", group="sender")
    rep.note("SENDER ANALYSIS", "Sender reputation: NOT VERIFIED (no lookup performed)")


def analyze_sms(text: str, sender: str = None) -> Report:
    rep = Report("SMS")
    rep.caps = {"sender": 15, "otp": 20, "financial": 20, "social": 10, "app": 25, "url": 20, "ml": 20}
    rep.note("MESSAGE CONTENT", "Message: " + (text[:300] + ("..." if len(text) > 300 else "")))

    analyze_sender(rep, sender, text)
    hits = scan_text(text, rep)

    urls = extract_urls(text)
    worst = 0
    for u in urls:
        ur = analyze_url(u)
        sc = ur.score or 0
        worst = max(worst, sc)
        rep.note("URL ANALYSIS", f"{u} -> {ur.classification} (risk {sc})")
        for t in ur.threats:
            if t not in rep.threats:
                rep.threats.append(t)
    if not urls:
        rep.note("URL ANALYSIS", "No URLs found")
    if worst >= 41:
        rep.add("url_bad", 20, "Contains a dangerous-looking link", group="url")
    elif worst >= 21:
        rep.add("url_mid", 10, "Contains a questionable link", group="url")

    add_ml(rep, ml_probability(text))
    rep.classification = classify_text(rep, text)

    rep.note("OTP AND CREDENTIAL ANALYSIS", "OTP/PIN/password request detected" if "otp_request" in hits
             else "No request to share OTP/PIN/password found (a legit OTP SMS is not itself fraud)")
    rep.limitations.append("Sender reputation, link reputation, redirects and scam-number databases were not checked (offline).")
    default_actions(rep, financial=bool(BANK_WORDS.search(text)) or rep.score > 40)
    make_verdict(rep)
    return rep
