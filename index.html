"""
app.py - the interactive demo ("PhishSpotter").

Type or paste a link. Three checkers give an answer:
  1. the simple rule (baseline)
  2. the Random Forest (main model)
  3. the hardened Random Forest (trained against the attacker's tricks)
Then press "Try the attacker's tricks" to see how an attacker could fool them.

SAFETY: this app NEVER opens or downloads the link. It only reads the text.

Run:  python src/app.py     then open  http://127.0.0.1:5000
"""
import json

import joblib
from flask import Flask, jsonify, render_template, request

from attacks import attack_three, camouflage
from common import MODELS, ROOT
from features import explain, features_df, rule_score

app = Flask(__name__, template_folder=str(ROOT / "templates"))

try:
    RULE_T = json.load(open(MODELS / "rule.json"))["threshold"]
    RF = joblib.load(MODELS / "rf.joblib")
    HARD = joblib.load(MODELS / "hardened_rf.joblib")
except FileNotFoundError:
    raise SystemExit("Models not found. Run  python run_all.py  first to build the data and train the models.")


def check(url):
    """Run all three checkers on one link."""
    X = features_df([url])
    flags = int(rule_score(X).iloc[0])
    rf_p = float(RF.predict_proba(X)[0, 1])
    hard_p = float(HARD.predict_proba(X)[0, 1])
    return {
        "url": url,
        "rule": {"phishing": flags >= RULE_T, "detail": f"{flags} red flags (needs {RULE_T} or more)"},
        "rf": {"phishing": rf_p >= 0.5, "probability": round(rf_p * 100, 1)},
        "hardened": {"phishing": hard_p >= 0.5, "probability": round(hard_p * 100, 1)},
        "reasons": explain(url),
    }


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/check", methods=["POST"])
def api_check():
    url = (request.get_json(force=True).get("url") or "").strip()
    if not url or len(url) > 2000:
        return jsonify({"error": "Please type a link (under 2000 characters)."}), 400
    if "://" not in url:
        url = "http://" + url
    return jsonify(check(url))


@app.route("/api/attack", methods=["POST"])
def api_attack():
    """Show what the attacker's tricks do to a link, and re-check it."""
    url = (request.get_json(force=True).get("url") or "").strip()
    if not url or len(url) > 2000:
        return jsonify({"error": "Please type a link (under 2000 characters)."}), 400
    if "://" not in url:
        url = "http://" + url
    tricked = attack_three(url)
    sneaky = camouflage(tricked)
    return jsonify({"tricks_123": check(tricked), "all_four": check(sneaky)})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)