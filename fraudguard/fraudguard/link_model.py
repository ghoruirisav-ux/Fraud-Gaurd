"""Model 5 - Link analyzer (fully offline).

Lexical URL features -> small ML classifier (models/link.joblib), plus rules for
lookalike domains, shorteners, executable downloads and credential keywords.
No network request is ever made, so reputation / DNS / SSL / redirects are
reported as NOT VERIFIED.
"""
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlparse

from .common import (DATA_DIR, Report, add_ml, default_actions, load_model,
                     make_verdict)

# Starter list of official domains (extend it!). Used for impersonation checks.
OFFICIAL = {
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "bank.sbi", "sbicard.com"],
    "hdfc": ["hdfcbank.com"],
    "icici": ["icicibank.com", "icicidirect.com"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "pnb": ["pnbindia.in"],
    "bankofbaroda": ["bankofbaroda.in", "bankofbaroda.com"],
    "canarabank": ["canarabank.com"],
    "paytm": ["paytm.com", "paytmbank.com"],
    "phonepe": ["phonepe.com"],
    "npci": ["npci.org.in"],
    "amazon": ["amazon.in", "amazon.com", "amazonaws.com", "amazonpay.in"],
    "flipkart": ["flipkart.com"],
    "google": ["google.com", "google.co.in", "googleapis.com", "gstatic.com", "googleusercontent.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com", "cdninstagram.com"],
    "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
    "paypal": ["paypal.com"],
    "jio": ["jio.com"],
    "airtel": ["airtel.in"],
    "incometax": ["incometax.gov.in", "incometaxindiaefiling.gov.in"],
    "uidai": ["uidai.gov.in"],
    "epfindia": ["epfindia.gov.in"],
    "irctc": ["irctc.co.in"],
    "indiapost": ["indiapost.gov.in"],
    "dtdc": ["dtdc.in"],
    "bluedart": ["bluedart.com"],
    "fedex": ["fedex.com"],
    "dhl": ["dhl.com"],
}
KEYS = {}
for _brand, _doms in OFFICIAL.items():
    KEYS[_brand] = _brand
    for _d in _doms:
        _label = _d.split(".")[0]
        if len(_label) >= 4:
            KEYS[_label] = _brand
KEYS["hdfc"] = "hdfc"
KEYS["icici"] = "icici"

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly",
              "shorturl.at", "tiny.cc", "rebrand.ly", "t.ly", "s.id", "lnkd.in", "buff.ly"}
SUSP_TLDS = {"xyz", "top", "click", "link", "icu", "buzz", "vip", "live", "shop", "online", "site",
             "cc", "tk", "ml", "ga", "cf", "gq", "work", "rest", "cam", "monster", "sbs", "cyou", "zip", "mov"}
MULTI = {"co.in", "gov.in", "org.in", "nic.in", "net.in", "ac.in", "res.in", "co.uk", "org.uk",
         "gov.uk", "com.au", "co.za", "com.br", "co.jp"}
KEYWORDS = ["login", "signin", "verify", "secure", "update", "account", "kyc", "bank", "wallet",
            "confirm", "password", "otp", "refund", "claim", "reward", "free", "gift", "support",
            "suspend", "unlock", "apk", "pay", "recharge"]
EXEC_RE = re.compile(r"\.(apk|exe|msi|bat|scr|jar|vbs|ps1|cmd|dmg)(\?|$)", re.I)
ARCH_RE = re.compile(r"\.(zip|rar|7z|iso)(\?|$)", re.I)
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})

URL_RE = re.compile(
    r"""(?:(?:https?://|www\.)[^\s<>"'\]\)]+|(?<![@\w.-])(?:[a-z0-9-]+\.)+(?:com|in|net|org|co|info|xyz|top|click|link|online|site|live|vip|shop|icu|buzz|cc|ly|gl|me|app|apk|sbs|cyou)(?:/[^\s<>"'\]\)]*)?(?![\w@-]))""",
    re.I)

FEATURE_NAMES = ["len", "host_len", "dots", "hyphens", "digits", "digit_ratio", "at", "https", "is_ip",
                 "subdomains", "path_len", "query_len", "n_params", "entropy", "shortener", "susp_tld",
                 "punycode", "kw_count", "brand_flag", "pct", "dbl_slash", "port", "exec_ext"]


# ---------------------------------------------------------------------------
def extract_urls(text: str):
    seen, out = set(), []
    for m in URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;:!?)\"'")
        if u.lower() not in seen:
            seen.add(u.lower())
            out.append(u)
    return out


def registered_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in MULTI:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def parse_url(raw: str) -> dict:
    u = raw.strip().strip(".,;:!?)\"'")
    assumed = not re.match(r"^[a-z][a-z0-9+.-]*://", u, re.I)
    full = "http://" + u if assumed else u
    try:
        p = urlparse(full)
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        p, host, port = urlparse("http://invalid"), "", None
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host or ""):
            is_ip = True
    return {"url": full, "raw": raw, "host": host, "reg": registered_domain(host), "scheme": p.scheme,
            "scheme_assumed": assumed, "path": p.path, "query": p.query, "port": port,
            "userinfo": "@" in (p.netloc or ""), "is_ip": is_ip,
            "nonascii": any(ord(c) > 127 for c in host), "punycode": "xn--" in host}


def brand_check(host: str):
    """Return {'type','brand'} if the host impersonates a known brand, else None."""
    reg = registered_domain(host)
    if any(reg in doms for doms in OFFICIAL.values()):
        return None
    tokens = [t for t in re.split(r"[-.]", host) if t]
    sld = tokens[:-1] if len(tokens) > 1 else tokens
    flat = "".join(sld)
    for key, brand in KEYS.items():
        if key in sld or (len(key) >= 5 and key in flat):
            return {"type": "impersonation", "brand": brand}
    for t in sld:
        tn = t.translate(LEET)
        for key, brand in KEYS.items():
            if len(key) < 4 or t == key:
                continue
            if tn == key or (len(key) >= 5 and _lev(t, key) <= (1 if len(key) < 8 else 2)):
                return {"type": "typosquat", "brand": brand}
    return None


def _entropy(s):
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values())


def url_features(raw: str):
    d = parse_url(raw)
    host, path, query = d["host"], d["path"], d["query"]
    parts = [p for p in host.split(".") if p]
    reg_parts = len(d["reg"].split("."))
    digits = sum(c.isdigit() for c in host)
    low = (host + path).lower()
    f = [len(d["url"]), len(host), host.count("."), host.count("-"), digits, digits / max(1, len(host)),
         int("@" in d["url"]), int(d["scheme"] == "https"), int(d["is_ip"]), max(0, len(parts) - reg_parts),
         len(path), len(query), (query.count("&") + 1) if query else 0, _entropy(host),
         int(d["reg"] in SHORTENERS), int(parts[-1] in SUSP_TLDS if parts else 0),
         int(d["punycode"] or d["nonascii"]), sum(k in low for k in KEYWORDS),
         int(brand_check(host) is not None), d["url"].count("%"), int("//" in path),
         int(d["port"] not in (None, 80, 443)), int(bool(EXEC_RE.search(path)))]
    return [float(x) for x in f]


def load_blocklist():
    p = DATA_DIR / "blocklist_domains.txt"
    if not p.exists():
        return set()
    return {l.strip().lower() for l in p.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.startswith("#")}


# ---------------------------------------------------------------------------
def analyze_url(raw: str, model="auto") -> Report:
    d = parse_url(raw)
    rep = Report("LINK")
    rep.caps = {"structure": 15, "brand": 20, "redirect": 15, "download": 25, "cred": 15,
                "http": 5, "blocklist": 25, "ml": 20}
    host = d["host"]
    if not host:
        rep.classification = "UNKNOWN"
        rep.assessable = False
        rep.limitations.append("Could not parse a hostname from the input.")
        make_verdict(rep)
        return rep

    parts = host.split(".")
    tld = parts[-1]
    sub = ".".join(parts[: -len(d["reg"].split("."))]) if len(parts) > len(d["reg"].split(".")) else ""
    rep.note("URL INFORMATION", f"Submitted URL: {d['raw']}")
    rep.note("URL INFORMATION", f"Domain: {d['reg']}   Subdomain: {sub or '-'}   TLD: .{tld}")
    rep.note("URL INFORMATION", "Protocol: " + (d["scheme"] + (" (assumed - none given)" if d["scheme_assumed"] else "")))

    # structure
    if d["is_ip"]:
        rep.add("ip_host", 15, "Uses a raw IP address instead of a domain name", "IP-based URL", "structure")
    if d["userinfo"]:
        rep.add("userinfo", 15, "Contains '@' - real destination is hidden after it", "Deceptive URL formatting", "structure")
    if sub.count(".") >= 3:
        rep.add("many_sub", 8, "Excessive number of subdomains", group="structure")
    if host.count("-") >= 3:
        rep.add("hyphens", 8, "Many hyphens in the domain name", group="structure")
    if len(d["url"]) > 100:
        rep.add("long_url", 5, "Unusually long URL", group="structure")
    if tld in SUSP_TLDS:
        rep.add("susp_tld", 6, f"Top-level domain .{tld} is frequently abused (not proof by itself)", group="structure")
    if sum(c.isdigit() for c in host) / max(1, len(host)) > 0.3 and not d["is_ip"]:
        rep.add("digit_host", 6, "Domain is digit-heavy", group="structure")
    if d["port"] not in (None, 80, 443):
        rep.add("odd_port", 6, f"Non-standard port {d['port']}", group="structure")

    # impersonation / homograph
    if d["punycode"] or d["nonascii"]:
        rep.add("homograph", 20, "Punycode / non-ASCII characters (possible look-alike attack)",
                "Homograph / look-alike domain", "brand")
    bc = brand_check(host)
    if bc:
        label = "imitates" if bc["type"] == "impersonation" else "is a misspelling of"
        rep.add("brand", 20, f"Domain {label} '{bc['brand']}' but is not its official domain",
                "Brand impersonation / typosquatting", "brand")
        rep.note("PHISHING ANALYSIS", f"Possible impersonated organisation: {bc['brand']} "
                 f"(official: {', '.join(OFFICIAL[bc['brand']])})")

    # redirect / download / credentials
    if d["reg"] in SHORTENERS:
        rep.add("shortener", 10, "URL shortener hides the final destination", "Hidden redirect", "redirect")
    if EXEC_RE.search(d["path"]):
        rep.add("exec_download", 25, "Link points directly to an executable / APK file",
                "Possible malware / malicious APK download", "download")
    elif ARCH_RE.search(d["path"]):
        rep.add("archive_download", 10, "Link points directly to an archive file", group="download")
    kw = [k for k in KEYWORDS if k in (host + d["path"]).lower()]
    if len(kw) >= 2 or (kw and bc):
        rep.add("cred_kw", 10, "Credential/payment keywords in URL: " + ", ".join(kw[:5]),
                "Possible credential-harvesting page", "cred")
    if d["scheme"] == "http" and not d["scheme_assumed"]:
        rep.add("http", 5, "Unencrypted HTTP (HTTPS alone would not prove safety either)", group="http")

    # local blocklist
    bl = load_blocklist()
    if host in bl or d["reg"] in bl:
        rep.add("blocklist", 25, "Domain is on your local blocklist", "Known malicious domain", "blocklist")

    # ML
    mdl = load_model("link") if model == "auto" else model
    prob = None
    if mdl is not None:
        try:
            prob = float(mdl.predict_proba([url_features(raw)])[0][1])
        except Exception:
            prob = None
    add_ml(rep, prob)

    # classification
    s = rep.score or 0
    phish = rep.has("brand", "homograph", "cred_kw")
    if rep.has("blocklist"):
        rep.classification = "MALICIOUS"
    elif s >= 41 and phish:
        rep.classification = "PHISHING"
    elif s >= 21 or (s >= 41):
        rep.classification = "SUSPICIOUS"
    elif rep.has("shortener"):
        rep.classification = "UNKNOWN / INSUFFICIENT INFORMATION"
        rep.limitations.append("Shortened link: the real destination is hidden and must be checked safely before trusting it.")
    else:
        rep.classification = "SAFE-LOOKING"

    for sec, txt in [("DOMAIN REPUTATION", "Domain age / registrar / DNS / blacklists: NOT VERIFIED (offline)"),
                     ("REDIRECT ANALYSIS", "Redirect chain / final destination: NOT VERIFIED (never followed)"),
                     ("TECHNICAL SECURITY", "SSL/TLS certificate and security headers: NOT VERIFIED")]:
        rep.note(sec, txt)
    rep.limitations.append("Offline analysis of the URL string only: no DNS, WHOIS, SSL, page content, "
                           "redirect or reputation-service checks were performed.")
    default_actions(rep, financial=bool(phish))
    make_verdict(rep)
    return rep
