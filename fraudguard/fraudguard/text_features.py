"""Rule engine shared by the SMS, email, phone-description and screenshot analyzers.

Each rule: (key, regex, points, group, message, threat_label).
Groups map to the scoring buckets in the prompts (otp / financial / social / app).
"""
import re

# "Do not share your OTP" is a legitimate warning, not an OTP request.
NEG_SHARE = re.compile(
    r"(do not|don't|dont|never|not to)\s+(share|disclose|give|tell|reveal)[^.\n]{0,40}"
    r"(otp|pin|password|cvv|passcode)", re.I)

_R = [
    ("otp_request", r"\b(share|send|give|tell|provide|forward|reply with|read out|confirm)\b[^.\n]{0,40}\b(otp|upi pin|atm pin|pin|cvv|password|passcode)\b",
     20, "otp", "Asks you to share an OTP / PIN / password / CVV", "OTP or credential theft attempt"),
    ("kyc", r"\b(re-?kyc|kyc)\b|\b(pan|aadhaar|aadhar)\b[^.\n]{0,25}\b(update|verify|verification|link|expire)",
     15, "financial", "Fake-KYC / document verification pressure", "Fake KYC scam"),
    ("account_threat", r"\b(will be|has been|have been|is being|shall be|get|gets)\s+(blocked|suspended|deactivated|closed|frozen|disconnected|terminated|expired)\b|\b(block|suspension|deactivation|disconnection)\s+(of|within|today|tonight)\b",
     12, "financial", "Threatens account / card / SIM / service blocking", "Account-suspension threat"),
    ("prize", r"\b(lottery|lucky draw|you (have )?won|winner|prize|congratulations|gift voucher|claim (your )?(reward|prize|gift)|cashback of)\b",
     15, "financial", "Unexpected prize / reward claim", "Prize / lottery scam"),
    ("job_scam", r"\b(work from home|part[- ]time job|daily income|earn[^.\n]{0,25}(per day|daily|per hour)|telegram[^.\n]{0,25}(task|job|group))\b",
     15, "financial", "Too-good-to-be-true job offer", "Fake job offer"),
    ("loan", r"\b(pre-?approved loan|instant loan|loan (is )?(approved|sanctioned)|no cibil|loan without)\b",
     12, "financial", "Unsolicited loan approval", "Loan scam"),
    ("invest", r"\b(guaranteed returns?|double your (money|investment)|crypto|bitcoin|usdt|trading group|stock tips?|insider tips?)\b",
     12, "financial", "Investment / crypto return promise", "Investment scam"),
    ("legal_threat", r"\b(arrest|police|cbi|narcotics|customs|court|legal action|warrant|digital arrest|enforcement directorate|fir)\b",
     15, "financial", "Threat of arrest / legal action / authority impersonation", "Authority-impersonation / extortion scam"),
    ("delivery", r"\b(parcel|courier|package|consignment|delivery)\b[^.\n]{0,60}\b(held|pending|failed|on hold|address|reschedule|customs|fee|incomplete)\b",
     12, "financial", "Fake delivery problem asking for action", "Fake courier / parcel scam"),
    ("bill", r"\b(electricity|power|bijli)\b[^.\n]{0,50}\b(disconnect|tonight|unpaid|overdue|cut)\b",
     15, "financial", "Electricity-bill disconnection threat", "Electricity bill scam"),
    ("refund", r"\brefund\b[^.\n]{0,60}\b(click|link|verify|process|claim|pending)\b",
     12, "financial", "Refund that requires clicking / verifying", "Fake refund scam"),
    ("upi_collect", r"(collect request|approve (the |this )?request|enter (your )?upi pin to (receive|get|accept)|scan (this )?qr[^.\n]{0,40}(receive|get|credit))",
     20, "financial", "UPI collect / PIN-to-receive-money trick (a PIN is only for paying)", "UPI payment scam"),
    ("urgency", r"\b(urgent(ly)?|immediately|within \d+ ?(hours?|hrs?|minutes?|mins?)|expires? (today|soon|in)|last (chance|warning|notice)|act now|right now|asap|today only)\b",
     8, "social", "Creates artificial urgency", "Social-engineering pressure"),
    ("secrecy", r"\b(do not tell|don't tell|keep (this )?(confidential|secret)|don't inform|do not inform|stay on the (line|call))\b",
     10, "social", "Asks for secrecy / isolation", "Social-engineering pressure"),
    ("remote_app", r"\b(anydesk|teamviewer|quick ?support|rustdesk|airdroid|screen ?shar(e|ing))\b",
     25, "app", "Asks you to install / use a remote-access or screen-sharing tool", "Remote-access app scam"),
    ("apk", r"\.apk\b|\b(install|download)\b[^.\n]{0,20}\b(apk|the app|this app)\b",
     25, "app", "Pushes an APK / app install from a message", "Malicious APK distribution"),
]

RULES = [(k, re.compile(rx, re.I), pts, grp, msg, thr) for k, rx, pts, grp, msg, thr in _R]

BANK_WORDS = re.compile(
    r"\b(bank|sbi|hdfc|icici|axis|kotak|pnb|paytm|phonepe|gpay|google pay|upi|a/c|account|"
    r"kyc|pan|aadhaar|aadhar|credit card|debit card|netbanking|net banking)\b", re.I)
PROMO = re.compile(r"\b(sale|offer|discount|\d+% ?off|buy now|subscribe|coupon|limited stock|shop now|unsubscribe)\b", re.I)

SMISH_KEYS = {"otp_request", "kyc", "account_threat", "upi_collect", "refund", "bill", "delivery"}
FRAUD_KEYS = {"prize", "job_scam", "loan", "invest", "legal_threat"}


def scan_text(text: str, rep, group_map=None, prefix: str = "", scale: float = 1.0):
    """Apply all rules to text; add findings to rep. Returns matched keys."""
    cleaned = NEG_SHARE.sub(" ", text or "")
    hit = []
    for key, rx, pts, grp, msg, thr in RULES:
        if rx.search(cleaned):
            g = group_map(grp) if group_map else grp
            rep.add(prefix + key, round(pts * scale), msg, thr, group=g)
            hit.append(key)
    return hit


def classify_text(rep, text: str = "") -> str:
    """Shared classification used by SMS and screenshot-text analysis."""
    s = rep.score or 0
    keys = set(k.replace("subj_", "") for k in rep.findings)
    if keys & {"apk", "remote_app"} and s >= 60:
        return "MALICIOUS"
    if s >= 41 and keys & SMISH_KEYS:
        return "SMISHING"
    if s >= 41 and keys & FRAUD_KEYS:
        return "FRAUDULENT"
    if s >= 41:
        return "SUSPICIOUS"
    if s >= 21:
        return "SUSPICIOUS"
    if PROMO.search(text or ""):
        return "SPAM"
    return "SAFE / LIKELY LEGITIMATE"
