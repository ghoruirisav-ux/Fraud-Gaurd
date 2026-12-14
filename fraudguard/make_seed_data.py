"""Generate SYNTHETIC seed datasets (data/seed_*.csv) so the pipeline runs end-to-end.

These are template-based and tiny. A model trained on them mostly memorises the
templates - replace them with real datasets (see README) before trusting any ML score.
"""
import csv
import random

random.seed(7)
BANKS = ["SBI", "HDFC Bank", "ICICI Bank", "Axis Bank", "Kotak", "PNB", "Paytm", "PhonePe"]
TLDS = ["xyz", "top", "click", "icu", "online", "site", "vip", "buzz", "shop", "live"]
WORDS = ["kyc", "update", "verify", "secure", "login", "refund", "reward", "claim", "support", "alert"]
BRANDS = ["sbi", "hdfcbank", "icicibank", "axisbank", "paytm", "phonepe", "amazon", "flipkart", "airtel", "jio", "irctc"]


def pick(x):
    return random.choice(x)


def amt():
    return f"{random.randint(10, 9999)}.{random.randint(0, 99):02d}"


def short_url():
    return f"http://{pick(BRANDS)}-{pick(WORDS)}-{pick(WORDS)}.{pick(TLDS)}/{pick(WORDS)}"


def sms_rows(n=250):
    rows = []
    for _ in range(n):
        b = pick(BANKS)
        bad = [
            f"Dear customer your {b} account will be blocked today. Update KYC immediately {short_url()}",
            f"URGENT: Your {b} KYC has expired. Click {short_url()} to avoid suspension of your account.",
            f"Congratulations! You have won Rs {random.randint(1, 50)} lakh lottery. Claim your prize at {short_url()}",
            f"Your electricity will be disconnected tonight due to unpaid bill. Call {random.randint(6, 9)}{random.randint(10**8, 10**9-1)} now",
            f"Part time job work from home earn Rs {random.randint(2, 9)}000 per day. Join Telegram group {short_url()}",
            f"Pre-approved loan of Rs {random.randint(1, 9)} lakh sanctioned. No CIBIL needed. Share OTP to confirm",
            f"Your {b} refund of Rs {amt()} is pending. Verify details here {short_url()}",
            f"Parcel held at customs, address incomplete. Pay Rs {random.randint(20, 99)} fee: {short_url()}",
            f"Download the {b} rewards app: http://{pick(BRANDS)}-{pick(WORDS)}.{pick(TLDS)}/app.apk to claim cashback",
            f"Install AnyDesk to resolve your {b} account issue. Do not tell anyone.",
            f"Your UPI request of Rs {amt()} approve the collect request and enter UPI PIN to receive money",
            f"Police case registered against your SIM. Digital arrest warrant, contact immediately, do not inform family",
        ]
        good = [
            f"Rs {amt()} debited from A/c XX{random.randint(1000, 9999)} on {random.randint(1, 28)}-{random.randint(1, 12)}-26 to VPA shop@upi. UPI Ref {random.randint(10**11, 10**12-1)}. -{b}",
            f"{random.randint(100000, 999999)} is your OTP for login. Do not share it with anyone. -{b}",
            f"Rs {amt()} credited to your A/c XX{random.randint(1000, 9999)} by NEFT. Available balance Rs {amt()}. -{b}",
            f"Your order #{random.randint(10**5, 10**6)} has been delivered. Thank you for shopping with us.",
            f"Hi, running 10 min late, see you at the cafe near the station.",
            f"Your appointment is confirmed for {random.randint(1, 28)}/{random.randint(1, 12)} at {random.randint(9, 17)}:00. Reply C to cancel.",
            f"Your {b} statement for the month is ready. View it in the official app.",
            f"Recharge of Rs {random.choice([199, 299, 479, 599])} successful. Validity {random.choice([28, 56, 84])} days.",
            f"Mom: please pick up milk and bread on your way home.",
            f"Flat {random.randint(10, 60)}% off on weekend sale at our store. Shop now. T&C apply. Reply STOP to unsubscribe.",
        ]
        rows.append((pick(bad), 1))
        rows.append((pick(good), 0))
    return rows


def email_rows(n=150):
    rows = []
    for _ in range(n):
        b = pick(BANKS)
        bad = [
            (f"Urgent: verify your {b} account", f"Dear user, your account will be suspended within 24 hours. Verify your password and OTP immediately: {short_url()}"),
            (f"Your {b} KYC has expired", f"Complete KYC update now to avoid blocking. Click {short_url()} and enter your card number and CVV."),
            ("You have won a prize", f"Congratulations winner! Claim your reward of Rs {random.randint(1, 20)} lakh. Send your bank details and PIN to {pick(['claims','prize'])}@mail.com"),
            ("Invoice attached - payment overdue", "Please see attached invoice. Immediate payment required or legal action will follow. Enable macros to view."),
            ("Password expires today", f"Your password expires today. Sign in to keep access: {short_url()}"),
            ("Refund pending", f"Your refund is pending. Verify bank details here {short_url()} and share OTP."),
        ]
        good = [
            ("Meeting notes", "Hi team, attaching the notes from today's meeting. Let me know if I missed anything."),
            (f"Your {b} statement", "Your monthly statement is available in the official app. We never ask for your OTP or password by email."),
            ("Lunch tomorrow?", "Are you free for lunch tomorrow around 1pm? Thinking of the place near office."),
            ("Order confirmation", f"Thanks for your order #{random.randint(10**5, 10**6)}. It will ship in 2 days. Track it in your account."),
            ("Project update", "Sprint review is on Friday. Please update your tickets before then. Thanks."),
            ("Newsletter: new features", "This month: dark mode, faster search and bug fixes. Unsubscribe any time."),
        ]
        s, bd = pick(bad)
        rows.append((s, bd, 1))
        s, bd = pick(good)
        rows.append((s, bd, 0))
    return rows


def url_rows(n=400):
    good_hosts = ["www.google.com", "www.amazon.in", "www.flipkart.com", "www.hdfcbank.com", "onlinesbi.sbi",
                  "www.irctc.co.in", "en.wikipedia.org", "github.com", "www.icicibank.com", "paytm.com",
                  "www.bbc.com", "stackoverflow.com", "www.incometax.gov.in", "www.nytimes.com", "docs.python.org"]
    paths = ["", "/", "/search?q=test", "/account/orders", "/en/home", "/products/12345", "/wiki/India", "/docs/index.html"]
    rows = []
    for _ in range(n):
        rows.append((f"https://{pick(good_hosts)}{pick(paths)}", 0))
        style = random.randint(0, 4)
        if style == 0:
            u = short_url()
        elif style == 1:
            u = f"http://{pick(BRANDS).replace('a', '4', 1)}.{pick(WORDS)}-{pick(WORDS)}.{pick(TLDS)}/login"
        elif style == 2:
            u = f"http://{random.randint(11, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}/{pick(WORDS)}/{pick(WORDS)}.php"
        elif style == 3:
            u = f"https://{pick(BRANDS)}.{pick(WORDS)}.{pick(WORDS)}-{random.randint(10, 99)}.{pick(TLDS)}/{pick(WORDS)}?id={random.randint(10**5, 10**7)}"
        else:
            u = f"http://{pick(BRANDS)}-{pick(WORDS)}.{pick(TLDS)}/{pick(['rewards','update','kyc'])}.apk"
        rows.append((u, 1))
    return rows


def write(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    print(f"wrote {path} ({len(rows)} rows)")


if __name__ == "__main__":
    write("data/seed_sms.csv", ["text", "label"], sms_rows())
    write("data/seed_email.csv", ["subject", "body", "label"], email_rows())
    write("data/seed_links.csv", ["url", "label"], url_rows())
