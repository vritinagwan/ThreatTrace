"""ThreatTrace: local email review with Flask, scikit-learn and SQLite."""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, jsonify, request, send_from_directory
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "threattrace_cases.sqlite3"
MAX_EMAIL_BYTES = 5 * 1024 * 1024
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 7 * 1024 * 1024


def train_model():
    """Fit a small teaching model from the bundled, clearly synthetic CSV."""
    texts, labels = [], []
    with (ROOT / "training_data.csv").open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            text, label = row["text"].strip(), row["label"].strip()
            if text and label in {"phishing", "legitimate"}:
                texts.append(text)
                labels.append(label)
    if len(set(labels)) != 2 or len(texts) < 8:
        raise RuntimeError("Training data needs examples for both email classes.")
    vectorizer = TfidfVectorizer(ngram_range=(1, 2), stop_words="english", sublinear_tf=True)
    matrix = vectorizer.fit_transform(texts)
    classifier = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
    classifier.fit(matrix, labels)
    return vectorizer, classifier, len(texts)


VECTORIZER, CLASSIFIER, TRAINING_COUNT = train_model()


@contextmanager
def db_connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with db_connect() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS cases (
            case_id TEXT PRIMARY KEY, created_at TEXT NOT NULL,
            subject TEXT NOT NULL, sender TEXT NOT NULL, risk INTEGER NOT NULL,
            report_json TEXT NOT NULL)""")


init_db()


def text_body(message) -> str:
    parts = []
    for part in message.walk():
        if part.is_multipart() or part.get_filename():
            continue
        if part.get_content_type() in {"text/plain", "text/html"}:
            try:
                content = part.get_content()
                if part.get_content_type() == "text/html":
                    content = re.sub(r"<[^>]+>", " ", content)
                parts.append(str(content))
            except (LookupError, UnicodeError, AttributeError):
                continue
    return "\n".join(parts)


def analyze_email(raw: bytes, filename: str) -> dict:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    body = text_body(message)
    subject = str(message.get("Subject", "(no subject)"))[:300]
    sender = str(message.get("From", "(unknown sender)"))[:500]
    reply_to = str(message.get("Reply-To", "—"))[:500]
    sender_match = re.search(r"@([\w.-]+)", sender)
    reply_match = re.search(r"@([\w.-]+)", reply_to)
    sender_domain = sender_match.group(1).lower() if sender_match else ""
    reply_domain = reply_match.group(1).lower() if reply_match else ""
    urls = list(dict.fromkeys(re.findall(r"https?://[^\s<>\"']+", body, re.I)))[:100]
    url_domains = sorted({(urlparse(url).hostname or "").lower() for url in urls})
    auth = " ".join(str(x) for x in message.get_all("Authentication-Results", []))[:2000]
    filenames = []
    for part in message.walk():
        name = part.get_filename()
        if name:
            filenames.append(str(name)[:250])
    text_for_model = f"{subject}\n{body[:20000]}"
    probability = float(CLASSIFIER.predict_proba(VECTORIZER.transform([text_for_model]))[0]
                        [list(CLASSIFIER.classes_).index("phishing")])
    model_label = "phishing-like" if probability >= 0.5 else "legitimate-like"
    findings, rule_score = [], 0

    def add(title, detail, points):
        nonlocal rule_score
        findings.append({"label": title, "detail": detail, "points": points})
        rule_score += points

    if reply_to != "—" and sender_domain and reply_domain and sender_domain != reply_domain:
        add("Reply-To differs from sender", f"From domain: {sender_domain}; Reply-To domain: {reply_domain}.", 22)
    if re.search(r"password|passcode|bank details|credit card|\bPIN\b", body, re.I):
        add("Requests sensitive information", "Credential or financial-information language appears in the message.", 22)
    if re.search(r"urgent|immediately|suspended|final warning|act now|within 24 hours", subject + " " + body, re.I):
        add("Pressure or urgency language", "Urgent wording can push a recipient to act before checking.", 14)
    suspicious_domains = [domain for domain in url_domains
                         if sender_domain and domain != sender_domain and not domain.endswith("." + sender_domain)]
    if suspicious_domains:
        add("Link host differs from sender domain", ", ".join(suspicious_domains) + ". Links were not opened.", 16)
    failures = [name.upper() for name in ("spf", "dkim", "dmarc")
                if re.search(rf"\b{name}\s*=\s*(?:fail|softfail|none)\b", auth, re.I)]
    if failures:
        add("Authentication header reports a problem", ", ".join(failures) + "; header values are not independently verified.", 18)
    if not message.get_all("Received"):
        add("No Received route header found", "The uploaded message has no visible Received header to review.", 5)
    if filenames:
        add("Attachment metadata present", ", ".join(filenames) + ". No attachment was opened or executed.", 6)

    # Keep the ML signal distinct and visible. The combined score is triage, not probability.
    risk_score = min(100, round(min(72, rule_score) + probability * 28))
    created_at = datetime.now().astimezone().isoformat(timespec="seconds")
    report = {
        "caseId": "SS-" + uuid.uuid4().hex[:8].upper(),
        "filename": Path(filename).name[:180], "subject": subject, "from": sender,
        "reply": reply_to, "date": str(message.get("Date", "—"))[:300],
        "received": len(message.get_all("Received", [])), "auth": auth or "No Authentication-Results header",
        "urls": urls, "urlDomains": url_domains, "attachments": filenames,
        "findings": findings, "risk": risk_score, "ruleScore": min(72, rule_score),
        "model": {"name": "TF-IDF + Logistic Regression", "label": model_label,
                  "phishingProbability": round(probability, 4), "trainingExamples": TRAINING_COUNT,
                  "trainingNote": "Small synthetic teaching dataset; not production validated."},
        "sha": hashlib.sha256(raw).hexdigest(), "body": body[:1800], "time": created_at,
        "limitations": ["The ML model was trained on a small synthetic teaching dataset; its probabilities are not calibrated or production validated.",
                        "SPF/DKIM/DMARC values are read from the uploaded message and are not independently verified.",
                        "Links and attachments are never opened. Findings are review leads, not proof of fraud or sender identity."]
    }
    return report


@app.get("/")
def home():
    return send_from_directory(ROOT, "index.html")


@app.get("/<path:asset>")
def assets(asset):
    if asset in {"app.js", "styles.css"}:
        return send_from_directory(ROOT, asset)
    return jsonify({"error": "Not found"}), 404


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "model": "TF-IDF + Logistic Regression",
                    "trainingExamples": TRAINING_COUNT, "database": "SQLite"})


@app.post("/api/analyze")
def analyze_route():
    payload = request.get_json(silent=True) or {}
    try:
        raw = base64.b64decode(payload.get("rawBase64", ""), validate=True)
        if not raw:
            return jsonify({"error": "The selected email file is empty."}), 400
        if len(raw) > MAX_EMAIL_BYTES:
            return jsonify({"error": "Email file is larger than the 5 MB limit."}), 413
        filename = payload.get("filename", "email.eml")
        report = analyze_email(raw, str(filename))
        with db_connect() as conn:
            conn.execute("INSERT INTO cases VALUES (?, ?, ?, ?, ?, ?)",
                         (report["caseId"], report["time"], report["subject"], report["from"],
                          report["risk"], json.dumps(report, ensure_ascii=False)))
        return jsonify(report)
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify({"error": f"Could not read this email: {exc}"}), 400


@app.get("/api/cases")
def get_cases():
    with db_connect() as conn:
        rows = conn.execute("SELECT report_json FROM cases ORDER BY created_at DESC LIMIT 100").fetchall()
    return jsonify([json.loads(row["report_json"]) for row in rows])


@app.delete("/api/cases")
def clear_cases():
    with db_connect() as conn:
        conn.execute("DELETE FROM cases")
    return jsonify({"ok": True})


@app.errorhandler(413)
def too_large(_error):
    return jsonify({"error": "Request exceeds the 5 MB email limit."}), 413


if __name__ == "__main__":
    import webbrowser
    url = "http://127.0.0.1:8000"
    print(f"ThreatTrace ready at {url}. Close this window to stop it.")
    webbrowser.open(url)
    app.run(host="127.0.0.1", port=8000, debug=False)
