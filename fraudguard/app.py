"""Streamlit UI:  streamlit run app.py"""
import tempfile

import streamlit as st

from fraudguard import (analyze_email, analyze_phone, analyze_screenshot,
                        analyze_sms, analyze_url)

st.set_page_config(page_title="FraudGuard", page_icon="🛡️", layout="centered")

from pathlib import Path

BASE_DIR = Path(__file__).parent

css = (BASE_DIR / "static" / "style.css").read_text(encoding="utf-8")

st.markdown(
    f"<style>{css}</style>",
    unsafe_allow_html=True
)

# Load external HTML
html = (BASE_DIR / "templates" / "header.html").read_text(encoding="utf-8")
st.markdown(html, unsafe_allow_html=True)


COLORS = {"LOW": "green", "MODERATE": "orange", "HIGH": "red", "CRITICAL": "red", "UNKNOWN": "gray"}


def show(rep):
    s = rep.score
    st.markdown(f"### :{COLORS[rep.level]}[{rep.classification}]")
    c1, c2 = st.columns(2)
    c1.metric("Risk score", "n/a" if s is None else f"{s}/100")
    c2.metric("Risk level", rep.level)
    if s is not None:
        st.progress(min(s, 100) / 100)
    st.write(rep.verdict)
    with st.expander("Full report", expanded=False):
        st.code(rep.to_text(), language="text")


tabs = st.tabs(["📧 Email", "💬 SMS", "📞 Number", "🖼️ Screenshot", "🔗 Link"])

with tabs[0]:
    raw = st.text_area("Paste the email (raw source with headers is best, plain body also works)", height=220)
    c1, c2 = st.columns(2)
    snd = c1.text_input("From (optional if no headers)")
    sub = c2.text_input("Subject (optional)")
    if st.button("Analyze email") and (raw or snd):
        show(analyze_email(raw, sender=snd or None, subject=sub or None))

with tabs[1]:
    txt = st.text_area("SMS text", height=130)
    sender = st.text_input("Sender ID / number (optional)", placeholder="VM-HDFCBK or +91...")
    if st.button("Analyze SMS") and txt:
        show(analyze_sms(txt, sender or None))

with tabs[2]:
    num = st.text_input("Mobile number", placeholder="+91 98765 43210")
    desc = st.text_area("What did the caller / message say or ask? (strongly improves accuracy)", height=100)
    if st.button("Analyze number") and num:
        show(analyze_phone(num, desc or None))

with tabs[3]:
    up = st.file_uploader("Screenshot", type=["png", "jpg", "jpeg", "webp"])
    if up and st.button("Analyze screenshot"):
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as f:
            f.write(up.read())
        st.image(f.name, width=300)
        show(analyze_screenshot(f.name))

with tabs[4]:
    url = st.text_input("URL (it is never opened)")
    if st.button("Analyze link") and url:
        show(analyze_url(url))
