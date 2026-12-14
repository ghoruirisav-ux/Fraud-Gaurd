"""FraudGuard - five small local fraud-analysis models (email, SMS, phone, screenshot, link)."""
from .email_model import analyze_email
from .sms_model import analyze_sms
from .phone_model import analyze_phone
from .screenshot_model import analyze_screenshot
from .link_model import analyze_url

__all__ = ["analyze_email", "analyze_sms", "analyze_phone", "analyze_screenshot", "analyze_url"]
