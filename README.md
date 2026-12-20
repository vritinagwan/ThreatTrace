# ThreatTrace — Email Evidence Lab

A local classroom prototype for SIH26106. It combines a Flask API, a TF-IDF + Logistic Regression email-text classifier, explainable header/link checks, and a SQLite case register.

## Run on Windows

1. Install Python 3.12 or newer.
2. Extract this ZIP and double-click `run.bat`.
3. On first run, the script creates a private `.venv` and installs packages from `requirements.txt` (internet is needed once).
4. The website opens at `http://127.0.0.1:8000`. Use **Try phishing demo** or select a `.eml` file.

Close the black terminal window to stop the server. Later launches reuse `.venv` and `threattrace_cases.sqlite3`.

## How the ML flow works

1. Flask receives the email and Python's standard `email` package extracts its text and headers.
2. `TfidfVectorizer` converts words and short phrases into numeric features.
3. `LogisticRegression` predicts a phishing-like text score from `training_data.csv`.
4. Separate evidence rules check sender/reply-to, URL, authentication-result, route, and attachment clues. The UI presents model output separately from rule findings.
5. Flask stores the report in SQLite.

## Important limitations

Training examples are synthetic and intentionally small. The model has not been validated on a representative real-world dataset; its probability is not calibrated and must not be treated as operational accuracy. Do not upload private mail for real security decisions. Links are not opened, attachments are not executed, and SPF/DKIM/DMARC are not independently verified. Findings are review leads, not proof.
