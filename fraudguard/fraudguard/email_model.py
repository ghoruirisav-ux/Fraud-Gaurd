"""Model 1 - Email analyzer: header/auth checks, sender spoofing, body rules, links, attachments, ML."""
import html as htmllib
import re
from email import policy
from email.parser import Parser
from email.utils import parseaddr

from .common import Report, add_ml, default_actions, load_model, make_verdict
from .link_model import (OFFICIAL, KEYS, analyze_url, brand_check, extract_urls,
                         registered_domain)
from .text_features import PROMO, SMISH_KEYS, scan_text

FREE_MAIL = {"gmail.com", "yahoo.com", "yahoo.in", "outlook.com", "hotmail.com", "live.com",
             "proton.me", "protonmail.com", "rediffmail.com", "aol.com", "icloud.com"}
EXEC_EXT = {"exe", "bat", "scr", "js", "vbs", "cmd", "com", "jar", "lnk", "ps1", "msi", "apk"}
ARCH_EXT = {"zip", "rar", "7z", "iso", "img", "html", "htm"}
MACRO_EXT = {"docm", "xlsm", "pptm", "xlam"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|pptx?)\.(exe|scr|bat|js|vbs|cmd|com|jar|lnk)$", re.I)
ANCHOR = re.compile(r"<a\s[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", re.I | re.S)
ROLE_WORDS = re.compile(r"\b(bank|support|security|helpdesk|hr|payroll|ceo|admin|service|accounts?|billing)\b", re.I)


def _strip_html(h):
    h = re.sub(r"<(script|style).*?</\1>", " ", h, flags=re.S | re.I)
    return htmllib.unescape(re.sub(r"<[^>]+>", " ", h))


def _domain(addr):
    return addr.split("@")[-1].lower().strip(">") if "@" in addr else ""


def parse_email(raw: str = "", sender: str = None, subject: str = None, body: str = None):
    """Return dict(from_name, from_addr, reply_to, return_path, subject, text, html, attachments, auth)."""
    d = dict(from_name="", from_addr="", reply_to="", return_path="", subject=subject or "",
             text=body or "", html="", attachments=[], auth={}, has_headers=False)
    if raw and re.search(r"^(From|Subject|Received|Return-Path|Message-ID|Date|To):", raw, re.M | re.I):
        msg = Parser(policy=policy.default).parsestr(raw)
        d["has_headers"] = True
        d["from_name"], d["from_addr"] = parseaddr(str(msg.get("From", "")))
        d["reply_to"] = parseaddr(str(msg.get("Reply-To", "")))[1]
        d["return_path"] = parseaddr(str(msg.get("Return-Path", "")))[1]
        d["subject"] = subject or str(msg.get("Subject", ""))
        texts, htmls = [], []
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            fn = part.get_filename()
            if fn:
                d["attachments"].append(fn)
                continue
            try:
                payload = part.get_content()
            except Exception:
                continue
            if part.get_content_type() == "text/plain":
                texts.append(payload)
            elif part.get_content_type() == "text/html":
                htmls.append(payload)
        d["html"] = "\n".join(htmls)
        d["text"] = "\n".join(texts) or _strip_html(d["html"])
        ar = " ".join(str(h) for h in (msg.get_all("Authentication-Results") or []))
        for k, v in re.findall(r"\b(spf|dkim|dmarc)=(\w+)", ar, re.I):
            d["auth"].setdefault(k.lower(), v.lower())
        if "spf" not in d["auth"]:
            m = re.match(r"\s*(\w+)", str(msg.get("Received-SPF", "")))
            if m:
                d["auth"]["spf"] = m.group(1).lower()
    else:
        d["text"] = body or raw or ""
        if sender:
            d["from_name"], d["from_addr"] = parseaddr(sender)
    return d


def analyze_email(raw: str = "", sender: str = None, subject: str = None, body: str = None) -> Report:
    d = parse_email(raw, sender, subject, body)
    rep = Report("EMAIL")
    rep.caps = {"sender": 20, "subject": 10, "content": 15, "app": 25, "url": 20,
                "attachment": 20, "auth": 10, "ml": 20}
    name, addr = d["from_name"], d["from_addr"]
    dom = _domain(addr)
    reg = registered_domain(dom) if dom else ""

    # ---- sender
    rep.note("SENDER ANALYSIS", f"Sender address: {addr or 'NOT AVAILABLE'}   Display name: {name or '-'}")
    rep.note("SENDER ANALYSIS", f"Domain: {reg or 'NOT AVAILABLE'}   Reputation: NOT VERIFIED")
    if dom:
        bc = brand_check(dom)
        if bc:
            rep.add("sender_brand", 20, f"Sender domain {'imitates' if bc['type']=='impersonation' else 'misspells'} "
                    f"'{bc['brand']}' but is not its official domain", "Sender spoofing / look-alike domain", "sender")
        name_l = re.sub(r"[^a-z0-9]", "", name.lower())
        brand_in_name = next((b for k, b in KEYS.items() if len(k) >= 4 and k in name_l), None)
        if brand_in_name and reg not in OFFICIAL.get(brand_in_name, []):
            rep.add("display_spoof", 20, f"Display name suggests '{brand_in_name}' but address is {reg}",
                    "Display-name spoofing", "sender")
        elif reg in FREE_MAIL and ROLE_WORDS.search(name):
            rep.add("free_mail_role", 12, "Official-sounding sender name used with a free email account",
                    "Possible impersonation via free mail", "sender")
    else:
        rep.limitations.append("No sender address available - sender checks skipped.")
    if d["reply_to"] and dom and registered_domain(_domain(d["reply_to"])) != reg:
        rep.add("reply_to", 10, "Reply-To domain differs from the From domain", "Reply redirection", "sender")
    if d["return_path"] and dom and registered_domain(_domain(d["return_path"])) != reg:
        rep.add("return_path", 4, "Return-Path domain differs from From domain (common for bulk senders too)", group="sender")

    # ---- auth
    if d["has_headers"]:
        for k in ("spf", "dkim", "dmarc"):
            v = d["auth"].get(k, "NOT AVAILABLE")
            rep.note("EMAIL HEADER ANALYSIS", f"{k.upper()}: {v}")
            if v in ("fail", "softfail", "permerror", "temperror"):
                rep.add(f"auth_{k}", 6 if v == "softfail" else 10, f"{k.upper()} result: {v}",
                        "Email authentication failure", "auth")
        rep.note("EMAIL HEADER ANALYSIS", "Passing SPF/DKIM/DMARC does NOT prove an email is safe.")
    else:
        rep.note("EMAIL HEADER ANALYSIS", "Headers not provided - NOT AVAILABLE")
        rep.limitations.append("Full headers not supplied: SPF/DKIM/DMARC and routing were not checked.")

    # ---- subject + body
    rep.note("SUBJECT ANALYSIS", f"Subject: {d['subject'] or 'NOT AVAILABLE'}")
    scan_text(d["subject"], rep, group_map=lambda g: "subject", prefix="subj_", scale=0.8)
    body_text = d["text"]
    scan_text(body_text, rep, group_map=lambda g: "app" if g == "app" else "content")

    # ---- links
    urls = extract_urls(body_text + " " + d["html"])
    worst = 0
    for u in urls[:25]:
        ur = analyze_url(u)
        sc = ur.score or 0
        worst = max(worst, sc)
        rep.note("URL ANALYSIS", f"{u} -> {ur.classification} (risk {sc})")
        for t in ur.threats:
            if t not in rep.threats:
                rep.threats.append(t)
    for href, inner in ANCHOR.findall(d["html"]):
        shown = _strip_html(inner).strip()
        if re.search(r"(https?://|www\.|\.[a-z]{2,}(/|$))", shown, re.I) and " " not in shown:
            h1 = registered_domain((re.sub(r"^https?://", "", shown).split("/")[0]).lower())
            h2 = registered_domain((re.sub(r"^https?://", "", href).split("/")[0]).lower())
            if h1 and h2 and h1 != h2:
                rep.add("href_mismatch", 20, f"Link text shows {h1} but goes to {h2}",
                        "Mismatched hyperlink", "url")
                rep.note("URL ANALYSIS", f"MISMATCH: text '{shown}' -> {href}")
    if not urls:
        rep.note("URL ANALYSIS", "No URLs found")
    if worst >= 41:
        rep.add("url_bad", 20, "Contains a dangerous-looking link", group="url")
    elif worst >= 21:
        rep.add("url_mid", 10, "Contains a questionable link", group="url")

    # ---- attachments
    for fn in d["attachments"]:
        ext = fn.lower().rsplit(".", 1)[-1] if "." in fn else ""
        rep.note("ATTACHMENT ANALYSIS", f"{fn} (.{ext}) - content NOT scanned")
        if DOUBLE_EXT.search(fn):
            rep.add("att_double", 20, f"Double extension: {fn}", "Disguised executable attachment", "attachment")
        elif ext in EXEC_EXT:
            rep.add("att_exec", 20, f"Executable attachment: {fn}", "Executable attachment", "attachment")
        elif ext in MACRO_EXT:
            rep.add("att_macro", 15, f"Macro-enabled document: {fn}", "Macro-enabled attachment", "attachment")
        elif ext in ARCH_EXT:
            rep.add("att_arch", 10, f"Archive/HTML attachment: {fn}", group="attachment")
    if not d["attachments"]:
        rep.note("ATTACHMENT ANALYSIS", "No attachments detected")
    else:
        rep.limitations.append("Attachments were judged by name/type only - not opened or sandbox-scanned.")

    # ---- ML
    prob = None
    mdl = load_model("email")
    if mdl is not None:
        try:
            prob = float(mdl.predict_proba([(d["subject"] + "\n" + body_text)])[0][1])
        except Exception:
            prob = None
    add_ml(rep, prob)

    # ---- classification
    s = rep.score or 0
    keys = set(rep.findings)
    phish_signals = keys & {"otp_request", "sender_brand", "display_spoof", "href_mismatch", "kyc", "url_bad"}
    if keys & {"att_exec", "att_double", "att_macro", "blocklist"} and s >= 50:
        rep.classification = "MALICIOUS"
    elif s >= 41 and phish_signals:
        rep.classification = "PHISHING"
    elif s >= 21:
        rep.classification = "SUSPICIOUS"
    elif PROMO.search(body_text):
        rep.classification = "SPAM"
    else:
        rep.classification = "SAFE / LIKELY LEGITIMATE"
    rep.limitations.append("Domain age, blacklists, link reputation and sandbox scans were not performed (offline).")
    default_actions(rep, financial=bool(phish_signals))
    make_verdict(rep)
    return rep
