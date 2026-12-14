"""Shared report structure, grouped/capped risk scoring and helpers.

Scoring follows the weights in the system prompts: every finding belongs to a
*group*, each group has a cap, and the final score is the sum of the capped
groups limited to 100. Missing information never adds points.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

BASE = Path(__file__).resolve().parent.parent
MODELS_DIR = BASE / "models"
DATA_DIR = BASE / "data"

INDIA_HELP = [
    "Lost money or shared banking details? Call 1930 (India's financial cyber-fraud helpline) immediately.",
    "Report cybercrime at https://cybercrime.gov.in/",
    "Report suspicious calls/SMS through Sanchar Saathi (Chakshu): https://www.sancharsaathi.gov.in/",
]


def risk_level(score: Optional[int]) -> str:
    if score is None:
        return "UNKNOWN"
    if score <= 20:
        return "LOW"
    if score <= 40:
        return "MODERATE"
    if score <= 70:
        return "HIGH"
    return "CRITICAL"


@dataclass
class Report:
    kind: str
    classification: str = "UNKNOWN"
    caps: dict = field(default_factory=dict)
    findings: dict = field(default_factory=dict)   # key -> {points, group, msg}
    sections: dict = field(default_factory=dict)   # section title -> [lines]
    threats: list = field(default_factory=list)
    actions: list = field(default_factory=list)
    limitations: list = field(default_factory=list)
    ml_prob: Optional[float] = None
    assessable: bool = True
    verdict: str = ""

    # ---- building ---------------------------------------------------------
    def add(self, key, points, msg, threat=None, group=None):
        if key in self.findings:
            return
        self.findings[key] = {"points": points, "group": group or key, "msg": msg}
        if threat and threat not in self.threats:
            self.threats.append(threat)

    def has(self, *keys) -> bool:
        return any(k in self.findings for k in keys)

    def note(self, section, text):
        self.sections.setdefault(section, []).append(text)

    # ---- scoring ----------------------------------------------------------
    @property
    def score(self) -> Optional[int]:
        if not self.assessable:
            return None
        groups: dict = {}
        for f in self.findings.values():
            groups[f["group"]] = groups.get(f["group"], 0) + f["points"]
        total = sum(min(v, self.caps.get(g, v)) for g, v in groups.items())
        return min(100, total)

    @property
    def level(self) -> str:
        return risk_level(self.score)

    # ---- output -----------------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "classification": self.classification,
            "risk_score": self.score,
            "risk_level": self.level,
            "ml_probability": self.ml_prob,
            "evidence": [
                {"key": k, **v} for k, v in sorted(
                    self.findings.items(), key=lambda kv: -kv[1]["points"])
            ],
            "sections": self.sections,
            "threats": self.threats,
            "recommended_actions": self.actions,
            "verdict": self.verdict,
            "limitations": self.limitations,
        }

    def to_text(self) -> str:
        s = self.score
        out = [f"{self.kind} SECURITY ANALYSIS REPORT", "=" * 44,
               f"1. OVERALL CLASSIFICATION: {self.classification}",
               f"2. RISK SCORE: {s if s is not None else 'NOT ASSESSABLE'}",
               f"3. RISK LEVEL: {self.level}"]
        if self.ml_prob is not None:
            out.append(f"   ML model fraud-likelihood: {self.ml_prob:.0%} (uncalibrated)")
        for title, lines in self.sections.items():
            out += ["", f"{title}:"] + [f"  - {l}" for l in lines]
        out += ["", "EVIDENCE (points, capped per group):"]
        for k, v in sorted(self.findings.items(), key=lambda kv: -kv[1]["points"]):
            out.append(f"  - [{v['points']:>2}] {v['msg']}")
        if not self.findings:
            out.append("  - No suspicious indicators found in the available data.")
        out += ["", "DETECTED SECURITY THREATS:"]
        out += [f"  - {t}" for t in self.threats] or ["  - None identified"]
        out += ["", "RECOMMENDED ACTIONS:"] + [f"  - {a}" for a in self.actions]
        out += ["", "FINAL VERDICT:", f"  {self.verdict}"]
        out += ["", "LIMITATIONS / NOT VERIFIED:"] + [f"  - {l}" for l in self.limitations]
        return "\n".join(out)


# ---------------------------------------------------------------------------
def load_model(name: str):
    """Load models/<name>.joblib; return None if missing or incompatible."""
    path = MODELS_DIR / f"{name}.joblib"
    if not path.exists():
        return None
    try:
        import joblib
        return joblib.load(path)
    except Exception:
        return None


def add_ml(rep: Report, prob: Optional[float], weight: int = 20):
    """Attach an ML fraud-likelihood. Only counts when the model leans fraud."""
    if prob is None:
        rep.limitations.append("ML model not trained yet - result is rule-based only (run train.py).")
        return
    rep.ml_prob = float(prob)
    if prob >= 0.5:
        rep.add("ml", round(prob * weight), f"ML model rates this as fraud-like ({prob:.0%})", group="ml")


def default_actions(rep: Report, financial: bool = True):
    s = rep.score or 0
    if s <= 20:
        rep.actions.append("No strong warning signs found, but stay cautious: verify through the official app/website before acting.")
        return
    rep.actions += [
        "Do not click links, open attachments or install apps from this message.",
        "Never share OTPs, UPI PINs, passwords, CVV or card details with anyone.",
        "Verify using contact details from the organisation's official website/app - not from the message.",
        "Report it and block the sender.",
    ]
    if financial:
        rep.actions += INDIA_HELP


def make_verdict(rep: Report):
    s = rep.score
    top = sorted(rep.findings.values(), key=lambda f: -f["points"])[:3]
    why = "; ".join(f["msg"] for f in top) or "no suspicious indicators in the available data"
    head = (f"Classified as {rep.classification} (risk {s}/100, {rep.level})."
            if s is not None else f"Classified as {rep.classification} (not enough information to score).")
    rep.verdict = (f"{head} Key evidence: {why}. The score is a heuristic, not a "
                   "probability, and no result can guarantee safety.")
