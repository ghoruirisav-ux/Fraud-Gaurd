"""Command-line interface.

  python cli.py sms "Your account will be blocked, update KYC http://x.xyz" --sender +919876543210
  python cli.py email suspicious.eml
  python cli.py phone +919876543210 --desc "caller asked for my OTP"
  python cli.py link http://sbi-kyc-update.xyz/login
  python cli.py shot screenshot.png
Add --json for machine output, --explain to have a local Ollama LLM write the report.
"""
import argparse
import json

from fraudguard import (analyze_email, analyze_phone, analyze_screenshot,
                        analyze_sms, analyze_url)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sms"); s.add_argument("text"); s.add_argument("--sender")
    e = sub.add_parser("email"); e.add_argument("file", help=".eml / .txt file")
    p = sub.add_parser("phone"); p.add_argument("number"); p.add_argument("--desc")
    l = sub.add_parser("link"); l.add_argument("url")
    h = sub.add_parser("shot"); h.add_argument("image")
    for x in (s, e, p, l, h):
        x.add_argument("--json", action="store_true")
        x.add_argument("--explain", action="store_true", help="LLM-written report via local Ollama")
    a = ap.parse_args()

    if a.cmd == "sms":
        rep = analyze_sms(a.text, a.sender)
    elif a.cmd == "email":
        rep = analyze_email(open(a.file, encoding="utf-8", errors="replace").read())
    elif a.cmd == "phone":
        rep = analyze_phone(a.number, a.desc)
    elif a.cmd == "link":
        rep = analyze_url(a.url)
    else:
        rep = analyze_screenshot(a.image)

    if a.explain:
        from explain import explain
        print(explain(rep.to_dict(), a.cmd))
    elif a.json:
        print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(rep.to_text())


if __name__ == "__main__":
    main()
