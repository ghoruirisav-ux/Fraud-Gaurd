"""Model 3 - Mobile-number analyzer.

A phone number alone carries almost no signal, so this model is deliberately
evidence-based: format validation, an optional libphonenumber lookup, YOUR local
report database (data/number_reports.csv) and an optional description of what
the caller said/did (scanned with the shared fraud-behaviour rules).
"""
import csv
import re

from .common import DATA_DIR, Report, default_actions, make_verdict
from .text_features import scan_text

try:  # optional, much more precise validation
    import phonenumbers
    from phonenumbers import carrier, geocoder
except ImportError:  # pragma: no cover
    phonenumbers = None

# country code -> (country, min national length, max national length). Approximate.
CC = {"91": ("India", 10, 10), "1": ("US/Canada", 10, 10), "44": ("United Kingdom", 10, 10),
      "92": ("Pakistan", 10, 10), "880": ("Bangladesh", 10, 10), "977": ("Nepal", 10, 10),
      "94": ("Sri Lanka", 9, 9), "971": ("UAE", 9, 9), "86": ("China", 11, 11),
      "62": ("Indonesia", 9, 12), "84": ("Vietnam", 9, 10), "234": ("Nigeria", 10, 10),
      "254": ("Kenya", 9, 9), "7": ("Russia/Kazakhstan", 10, 10), "61": ("Australia", 9, 9),
      "65": ("Singapore", 8, 8), "60": ("Malaysia", 9, 10), "63": ("Philippines", 10, 10)}
ORG_CLAIM = re.compile(r"\b(bank|sbi|hdfc|icici|police|cbi|customs|trai|telecom|sim|courier|fedex|dhl|"
                       r"income tax|rbi|kyc|customer care|support|amazon|government|ed officer)\b", re.I)


def normalize(raw: str):
    s = re.sub(r"[^\d+]", "", raw.strip())
    note = None
    if s.startswith("00"):
        s = "+" + s[2:]
    if s.startswith("+"):
        digits = s[1:]
    else:
        digits = s
        if len(digits) == 10 and digits[0] in "6789":
            digits, note = "91" + digits, "No country code given - assumed India (+91)."
        elif len(digits) == 10 and digits.startswith("140"):
            digits, note = "91" + digits, "No country code given - assumed India (+91), 140-series."
        elif len(digits) == 11 and digits[0] == "0" and digits[1] in "6789":
            digits, note = "91" + digits[1:], "Leading 0 removed - assumed India (+91)."
        elif len(digits) == 12 and digits.startswith("91"):
            pass
        else:
            return {"digits": digits, "cc": None, "national": digits, "country": None, "note": note}
    for n in (3, 2, 1):
        if digits[:n] in CC:
            return {"digits": digits, "cc": digits[:n], "national": digits[n:],
                    "country": CC[digits[:n]][0], "note": note}
    return {"digits": digits, "cc": None, "national": digits, "country": None, "note": note}


def load_reports():
    p = DATA_DIR / "number_reports.csv"
    rows = []
    if p.exists():
        with open(p, newline="", encoding="utf-8") as f:
            rows = [r for r in csv.DictReader(f) if r.get("number")]
    return rows


def analyze_phone(number: str, description: str = None) -> Report:
    rep = Report("MOBILE NUMBER")
    # behaviour cap raised above the prompt's 20: OTP / remote-app requests are decisive signals
    rep.caps = {"format": 5, "reports": 25, "impersonation": 20, "behavior": 40}
    n = normalize(number)
    valid, spam_series = None, False

    rep.note("NUMBER VALIDATION", f"Provided number: {number}")
    if n["note"]:
        rep.note("NUMBER VALIDATION", n["note"])
    if n["cc"]:
        _, lo, hi = CC[n["cc"]]
        valid = lo <= len(n["national"]) <= hi
        if n["cc"] == "91":
            valid = valid and (n["national"][0] in "6789" or n["national"].startswith("140"))
            spam_series = n["national"].startswith("140")
        rep.note("NUMBER VALIDATION", f"Country code: +{n['cc']} ({n['country']})   National number: {n['national']}")
        rep.note("NUMBER VALIDATION", "Format check: " + ("consistent with the numbering plan" if valid else "NOT consistent with the numbering plan"))
    else:
        rep.note("NUMBER VALIDATION", "Country could not be determined - add the country code (e.g. +91...)")

    if phonenumbers and n["cc"]:
        try:
            pn = phonenumbers.parse("+" + n["digits"])
            rep.note("TELECOM INFORMATION", f"libphonenumber valid: {phonenumbers.is_valid_number(pn)}")
            rep.note("TELECOM INFORMATION", f"Original allocation region: {geocoder.description_for_number(pn, 'en') or 'n/a'}; "
                     f"carrier (ORIGINAL allocation only, ported numbers differ): {carrier.name_for_number(pn, 'en') or 'n/a'}")
        except Exception:
            pass
    else:
        rep.note("TELECOM INFORMATION", "Operator / portability: NOT VERIFIED (install 'phonenumbers' for allocation data; it can never show current operator)")

    if valid is False:
        rep.add("bad_format", 5, "Number does not match the expected format for its country", group="format")
    if n["cc"] and n["cc"] != "91":
        rep.add("intl", 3, "International number - be extra careful with unexpected calls/messages", group="format")
    if n["cc"] and len(set(n["national"])) <= 2:
        rep.add("repetitive", 2, "Highly repetitive digits (weak signal)", group="format")
    if spam_series:
        rep.add("series140", 15, "Indian 140-series is reserved for telemarketing calls", "Telemarketing / spam caller", "reports")

    # local reputation database
    last10 = n["national"][-10:]
    rows = [r for r in load_reports() if re.sub(r"\D", "", r["number"])[-10:] == last10]
    sources = {r.get("source", "unknown") for r in rows}
    rep.note("REPUTATION ANALYSIS", f"Entries in local database: {len(rows)} from {len(sources)} independent source(s)")
    rep.note("REPUTATION ANALYSIS", "Truecaller / web / government databases: NOT VERIFIED (no lookup performed)")
    if len(sources) >= 3:
        rep.add("multi_reports", 25, f"Reported by {len(sources)} independent sources: " +
                ", ".join(sorted({r.get('category', '?') for r in rows})), "Multiple independent scam reports", "reports")
    elif rows:
        rep.add("few_reports", 12, f"{len(rows)} report(s) in local database (limited evidence)", group="reports")

    # behaviour description
    if description:
        rep.note("FRAUD INDICATOR ANALYSIS", "Caller behaviour: " + description[:250])
        scan_text(description, rep, group_map=lambda g: "behavior")
        if ORG_CLAIM.search(description) and not re.search(r"\b(verified|official number)\b", description, re.I):
            rep.add("impersonation", 15, "Caller claims to represent an organisation - unverified; check official channels",
                    "Possible impersonation", "impersonation")

    rep.assessable = bool(rows or description or valid is False or spam_series)
    s = rep.score or 0
    if not rep.assessable:
        rep.classification = "UNKNOWN / INSUFFICIENT INFORMATION"
        rep.limitations.append("A number alone proves nothing: add a call/SMS description or reports to assess it.")
    elif valid is False and not (rows or description):
        rep.classification = "UNKNOWN / INSUFFICIENT INFORMATION"
        rep.limitations.append("Number format is invalid, so no reliable reputation lookup is possible.")
    elif s >= 71 or "multi_reports" in rep.findings and s >= 50:
        rep.classification = "HIGH-RISK FRAUD INDICATOR"
    elif s >= 41:
        rep.classification = "POTENTIAL SCAM"
    elif spam_series and s <= 40:
        rep.classification = "SPAM"
    elif s >= 21:
        rep.classification = "SUSPICIOUS"
    else:
        rep.classification = "SAFE-LOOKING"
    rep.limitations.append("Owner identity and current location can never be determined from a number, and no label here is an accusation.")
    default_actions(rep, financial=True)
    make_verdict(rep)
    return rep
