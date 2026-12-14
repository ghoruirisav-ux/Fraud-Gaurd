"""Train the small ML components.

    python train.py --task all                      # trains on data/seed_*.csv (synthetic demo data)
    python train.py --task sms   --data my_sms.csv  # columns: text,label   (1 = fraud, 0 = legit)
    python train.py --task sms   --data SMSSpamCollection   # UCI tab-separated: ham/spam<TAB>text
    python train.py --task email --data my_email.csv        # columns: subject,body,label
    python train.py --task link  --data my_urls.csv         # columns: url,label

Models are saved to models/<task>.joblib and picked up automatically by the analyzers.
"""
import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

from fraudguard.link_model import url_features

OUT = Path("models")
OUT.mkdir(exist_ok=True)


def text_pipeline():
    return Pipeline([
        ("tfidf", FeatureUnion([
            ("word", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True, lowercase=True)),
            ("char", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, sublinear_tf=True)),
        ])),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced", C=3.0)),
    ])


def report(name, y_true, y_pred, y_prob):
    print(f"\n=== {name} hold-out results ===")
    print(classification_report(y_true, y_pred, target_names=["legit", "fraud"], digits=3))
    print("confusion matrix [[TN FP],[FN TP]]:\n", confusion_matrix(y_true, y_pred))
    try:
        print("ROC-AUC:", round(roc_auc_score(y_true, y_prob), 4))
    except ValueError:
        pass


def load_labels(series):
    return series.map(lambda v: 1 if str(v).strip().lower() in {"1", "spam", "fraud", "phishing", "malicious", "bad"} else 0)


def train_text(task, path):
    p = Path(path)
    if task == "sms" and p.suffix in {"", ".tsv", ".txt"}:
        df = pd.read_csv(p, sep="\t", header=None, names=["label", "text"], encoding="latin-1")
    else:
        df = pd.read_csv(p)
    if task == "email":
        X = (df["subject"].fillna("") + "\n" + df["body"].fillna("")).tolist()
    else:
        X = df["text"].fillna("").tolist()
    y = load_labels(df["label"]).values
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    model = text_pipeline().fit(Xtr, ytr)
    report(task, yte, model.predict(Xte), model.predict_proba(Xte)[:, 1])
    model.fit(X, y)                          # refit on everything for deployment
    return model


def train_link(path):
    df = pd.read_csv(path)
    X = np.array([url_features(u) for u in df["url"]])
    y = load_labels(df["label"]).values
    Xtr, Xte, ytr, yte = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    model = RandomForestClassifier(n_estimators=300, min_samples_leaf=2, class_weight="balanced",
                                   random_state=42, n_jobs=-1).fit(Xtr, ytr)
    report("link", yte, model.predict(Xte), model.predict_proba(Xte)[:, 1])
    model.fit(X, y)
    return model


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--task", required=True, choices=["sms", "email", "link", "all"])
    ap.add_argument("--data")
    a = ap.parse_args()
    seed = {"sms": "data/seed_sms.csv", "email": "data/seed_email.csv", "link": "data/seed_links.csv"}
    tasks = ["sms", "email", "link"] if a.task == "all" else [a.task]
    if a.task == "all" and a.data:
        sys.exit("--data cannot be combined with --task all")
    for t in tasks:
        path = a.data or seed[t]
        if not Path(path).exists():
            sys.exit(f"{path} not found. Run: python make_seed_data.py")
        print(f"\n>>> Training {t} model from {path}")
        model = train_link(path) if t == "link" else train_text(t, path)
        joblib.dump(model, OUT / f"{t}.joblib")
        print(f"saved models/{t}.joblib")
    if a.task == "all" or not a.data:
        print("\nNOTE: seed data is synthetic - scores above are NOT realistic accuracy. Train on real data.")


if __name__ == "__main__":
    main()
