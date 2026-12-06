"""
features.py  -  turns a URL (just text) into numbers a model can use.

We NEVER visit the URL. We only read the characters of the link.
"""
import math
import re
from urllib.parse import urlsplit

# Well-known names that phishers like to pretend to be.
BRANDS = ["paypal", "amazon", "apple", "microsoft", "google", "netflix",
          "facebook", "instagram", "chase", "wellsfargo", "dropbox",
          "linkedin", "adobe", "dhl", "usps"]

# Words that often show up in fake "log in" pages.
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update",
            "confirm", "banking", "password", "billing", "wallet", "recover"]

# Cheap endings that are used a lot by scam sites (an assumption, see limits).
RISKY_TLDS = {"xyz", "top", "click", "icu", "online", "site", "buzz",
              "work", "info", "live"}

SCRIPT_EXTS = (".php", ".asp", ".aspx", ".jsp", ".cgi")
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

FEATURE_NAMES = [
    "url_length", "host_length", "path_length", "num_dots_host",
    "num_subdomains", "num_hyphens_host", "num_digits_host",
    "digit_ratio_url", "has_ip_host", "has_at_symbol", "uses_https",
    "has_punycode", "risky_tld", "num_keywords_host", "num_keywords_path",
    "fake_brand", "num_path_segments", "num_query_params", "query_length",
    "host_entropy", "num_special_chars", "has_port", "longest_label",
    "mixed_letter_digit_labels", "path_has_script_ext",
]


def parse(url):
    """Return (host, path, query, scheme, port, has_at). Safe on bad input."""
    url = url.strip()
    if "://" not in url:
        url = "http://" + url
    try:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
        try:
            port = p.port
        except ValueError:
            port = None
        return host, p.path.lower(), p.query.lower(), p.scheme.lower(), port, "@" in p.netloc
    except ValueError:
        return "", "", "", "http", None, False


def registered_domain(host):
    """example: 'a.b.shop.com' -> 'shop.com'. IP addresses stay as they are."""
    if IP_RE.match(host):
        return host
    labels = host.split(".")
    return ".".join(labels[-2:])


def entropy(text):
    """How random does the text look? Higher = more random."""
    if not text:
        return 0.0
    counts = {c: text.count(c) for c in sorted(set(text))}   # sorted = same result every run
    return -sum((n / len(text)) * math.log2(n / len(text)) for n in counts.values())


def extract_features(url):
    """Return a dict {feature_name: number} for one URL."""
    host, path, query, scheme, port, has_at = parse(url)
    labels = host.split(".") if host else [""]
    is_ip = bool(IP_RE.match(host))
    tld = labels[-1]
    reg_label = labels[-2] if len(labels) >= 2 else labels[0]
    full = url.lower()

    # "paypal.something-else.xyz" pretends to be PayPal but is not paypal.com
    fake_brand = int(any(b in host and reg_label != b for b in BRANDS))

    mixed = sum(1 for lab in labels
                if any(c.isdigit() for c in lab) and any(c.isalpha() for c in lab))

    return {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "num_dots_host": host.count("."),
        "num_subdomains": 0 if is_ip else max(len(labels) - 2, 0),
        "num_hyphens_host": host.count("-"),
        "num_digits_host": sum(c.isdigit() for c in host),
        "digit_ratio_url": sum(c.isdigit() for c in full) / max(len(full), 1),
        "has_ip_host": int(is_ip),
        "has_at_symbol": int(has_at),
        "uses_https": int(scheme == "https"),
        "has_punycode": int("xn--" in host),
        "risky_tld": int(tld in RISKY_TLDS),
        "num_keywords_host": sum(host.count(k) for k in KEYWORDS),
        "num_keywords_path": sum((path + query).count(k) for k in KEYWORDS),
        "fake_brand": fake_brand,
        "num_path_segments": len([s for s in path.split("/") if s]),
        "num_query_params": len([q for q in query.split("&") if q]),
        "query_length": len(query),
        "host_entropy": entropy(host),
        "num_special_chars": sum(full.count(c) for c in "%=&?_~"),
        "has_port": int(port not in (None, 80, 443)),
        "longest_label": max(len(lab) for lab in labels),
        "mixed_letter_digit_labels": mixed,
        "path_has_script_ext": int(path.endswith(SCRIPT_EXTS)),
    }


def features_df(urls):
    import pandas as pd
    return pd.DataFrame([extract_features(u) for u in urls], columns=FEATURE_NAMES)


# ---------- the simple RULE (our baseline) ----------
RULE_FLAGS = {
    "has_ip_host":     ("Uses an IP address instead of a website name", lambda f: f["has_ip_host"] == 1),
    "has_at_symbol":   ("Has an '@' sign (can hide the real site)", lambda f: f["has_at_symbol"] == 1),
    "no_https":        ("Does not use https", lambda f: f["uses_https"] == 0),
    "risky_tld":       ("Ends in a cheap, often-abused domain ending", lambda f: f["risky_tld"] == 1),
    "keyword_in_host": ("Scary words (login, verify, secure...) in the website name", lambda f: f["num_keywords_host"] >= 1),
    "many_subdomains": ("Three or more sub-domains", lambda f: f["num_subdomains"] >= 3),
    "long_url":        ("Very long link (over 75 characters)", lambda f: f["url_length"] > 75),
    "hyphens_in_host": ("Two or more hyphens in the website name", lambda f: f["num_hyphens_host"] >= 2),
}


def rule_flags(feat_row):
    """Return the list of red-flag descriptions that fire for one feature row."""
    return [text for text, test in RULE_FLAGS.values() if test(feat_row)]


def rule_score(df):
    """How many red flags fire for each row of a feature table."""
    score = 0
    for _, test in RULE_FLAGS.values():
        score = score + df.apply(test, axis=1).astype(int)
    return score


def explain(url):
    """Extra plain-English reasons (used by the demo page)."""
    f = extract_features(url)
    reasons = rule_flags(f)
    if f["fake_brand"]:
        reasons.append("Uses a famous brand name but is NOT the real brand's website")
    if f["mixed_letter_digit_labels"]:
        reasons.append("Mixes letters and numbers in a name (like 'paypa1')")
    if f["has_punycode"]:
        reasons.append("Uses look-alike letters (punycode)")
    if f["path_has_script_ext"]:
        reasons.append("Link ends in a script file (.php, .asp ...)")
    return reasons