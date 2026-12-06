"""
make_data.py - builds a SYNTHETIC dataset of web links (URLs).

Why synthetic?  Real phishing lists change every day and may point to live
dangerous sites. Made-up links are safe to share, free to use, and exactly
the same every time we run this file (fixed seed).

IMPORTANT: none of these links point to a real page. The website names are
random word mixes. Famous brand names appear only as "bait words".

Output: data/phish_urls.csv   (columns: url, label)   label 1 = phishing, 0 = safe
"""
import csv
import random

from common import DATA, SEED

N_SAFE = 8000     # 80% safe
N_PHISH = 2000    # 20% phishing  (real life: phishing is the minority)

WORDS = ("green bright river stone blue maple cedar north south sun moon star cloud iron "
         "gold silver smart fast easy open happy lucky pixel data tech book food travel "
         "music art garden home city coast valley hill lake forest ocean summit harbor "
         "bridge market studio design craft health fit learn study play game photo video "
         "news daily local global prime alpha delta nova urban rural wild swift bold clear "
         "pure fresh sweet sharp quiet simple true first next best great royal noble eagle "
         "falcon tiger panda koala otter robin").split()

BRANDS = ["paypal", "amazon", "apple", "microsoft", "google", "netflix", "facebook",
          "instagram", "chase", "wellsfargo", "dropbox", "linkedin", "adobe", "dhl", "usps"]
KEYWORDS = ["login", "signin", "verify", "secure", "account", "update", "confirm",
            "banking", "password", "billing", "wallet", "recover"]
RISKY_TLDS = ["xyz", "top", "click", "icu", "online", "site", "buzz", "work", "info", "live"]
PATH_WORDS = ["about", "products", "blog", "news", "contact", "help", "faq", "careers",
              "pricing", "docs", "category", "shop", "events", "team", "press", "gallery"]


def pick(r, items, weights):
    return r.choices(items, weights=weights)[0]


def hex_id(r, n=12):
    return "".join(r.choice("0123456789abcdef") for _ in range(n))


def rand_name(r, n=8):
    return "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


def site_name(r):
    name = r.choice(WORDS) + (r.choice(WORDS) if r.random() < 0.75 else "")
    return name


# ------------------------------------------------------------------ SAFE links
def safe_path(r):
    k = r.random()
    if k < 0.25:
        return pick(r, ["", "/"], [1, 1])
    if k < 0.55:
        p = "/" + r.choice(PATH_WORDS) + "/" + r.choice(PATH_WORDS)
        return p + ("/" + r.choice(WORDS) if r.random() < 0.3 else "")
    if k < 0.75:
        slug = "-".join(r.choice(WORDS) for _ in range(r.randint(3, 7)))
        return f"/blog/{r.choice(['2022', '2023', '2024'])}/{r.randint(1, 12):02d}/{slug}"
    if k < 0.85:
        return f"/products/{r.choice(WORDS)}-{r.randint(100, 99999)}"
    if k < 0.93:   # honest sites also have login / account pages
        return "/" + r.choice(["login", "signin", "account/settings", "verify-email",
                               "update-profile", "secure/checkout", "password/reset"])
    return f"/downloads/{r.choice(WORDS)}.pdf"


def safe_query(r):
    k = r.random()
    if k < 0.68:
        return ""
    if k < 0.93:
        return "?" + r.choice(["id=%d" % r.randint(1, 9999), "ref=home", "page=%d" % r.randint(1, 40),
                               "q=" + r.choice(WORDS)])
    # long tracking links (honest, but they look "busy")
    return (f"?utm_source={r.choice(WORDS)}&utm_medium=email&utm_campaign={r.choice(WORDS)}"
            f"&sid={hex_id(r, 16)}&ref={r.randint(1000, 99999)}")


def safe_url(r):
    k = r.random()
    if k < 0.04:    # the REAL brand sites
        brand = r.choice(BRANDS)
        host = pick(r, ["www.", "", "login.", "accounts."], [6, 2, 1, 1]) + brand + ".com"
        return "https://" + host + safe_path(r) + safe_query(r)
    if k < 0.045:   # internal / test server (looks odd but is honest)
        return f"http://192.168.{r.randint(0, 9)}.{r.randint(2, 99)}:8080/admin"
    name = site_name(r)
    if r.random() < 0.06:
        name += "-" + r.choice(WORDS)
    if r.random() < 0.04:
        name += str(r.randint(1, 99))
    tld = pick(r, ["com", "org", "net", "edu", "gov", "io", "co", "us", "uk", "online", "site"],
               [60, 12, 8, 4, 2, 4, 3, 3, 2, 1, 1])
    sub = pick(r, ["", "www.", "blog.", "shop.", "mail.", "docs.", "support.", "cdn.", "login.",
                   "account.", "app.", "static.assets.cdn."],
               [40, 30, 5, 5, 2, 3, 3, 3, 3, 2, 3, 1])
    scheme = "https" if r.random() < 0.88 else "http"
    return f"{scheme}://{sub}{name}.{tld}{safe_path(r)}{safe_query(r)}"


# -------------------------------------------------------------- PHISHING links
def evil_domain(r, risky_share=0.55):
    name = site_name(r)
    if r.random() < risky_share:
        tld = r.choice(RISKY_TLDS)
    else:
        tld = pick(r, ["com", "net", "org"], [60, 25, 15])
    return f"{name}.{tld}"


def phish_path(r, brand=None):
    kw = r.choice(KEYWORDS)
    k = r.random()
    if k < 0.18:
        return f"/{kw}"
    if k < 0.36:
        return f"/{kw}/{hex_id(r, 10)}"
    if k < 0.52:
        return f"/{brand or r.choice(WORDS)}/{kw}.php"
    if k < 0.64:
        return f"/wp-content/plugins/{r.choice(WORDS)}/{kw}.php"
    if k < 0.72:
        return f"/~{r.choice(WORDS)}/{kw}.html"
    if k < 0.84:   # fake page hidden on a hacked blog (looks like an article)
        slug = "-".join(r.choice(WORDS) for _ in range(r.randint(3, 6)))
        extra = ("-" + kw) if r.random() < 0.4 else ""
        return f"/blog/{r.choice(['2022', '2023', '2024'])}/{r.randint(1, 12):02d}/{slug}{extra}"
    return f"/{kw}/index.php?id={hex_id(r, 12)}&session={hex_id(r, 20)}"


def phish_url(r):
    kind = pick(r, ["brand_sub", "brand_hyphen", "ip", "hacked_site", "typo", "at_trick",
                    "random_sub", "clean_look"],
                [20, 20, 7, 22, 10, 6, 9, 6])
    brand = r.choice(BRANDS)
    kw = r.choice(KEYWORDS)
    scheme = "https" if r.random() < 0.55 else "http"
    if kind == "brand_sub":
        host = r.choice([f"{brand}.{kw}.{evil_domain(r)}", f"{brand}.com.{evil_domain(r)}",
                         f"{kw}.{brand}.{evil_domain(r)}"])
        return f"{scheme}://{host}{phish_path(r, brand)}"
    if kind == "brand_hyphen":
        host = r.choice([f"{brand}-{kw}", f"secure-{brand}-{kw}{r.randint(1, 99)}",
                         f"{brand}-{r.choice(WORDS)}-{kw}"])
        tld = r.choice(RISKY_TLDS) if r.random() < 0.55 else pick(r, ["com", "net", "org"], [60, 25, 15])
        return f"{scheme}://{host}.{tld}{phish_path(r, brand)}"
    if kind == "ip":
        ip = ".".join(str(r.randint(1, 254)) for _ in range(4))
        return f"http://{ip}{phish_path(r, brand)}"
    if kind == "hacked_site":   # a normal-looking site that was broken into
        host = site_name(r) + "." + pick(r, ["com", "net", "org", "co"], [60, 20, 10, 10])
        return f"{scheme}://{pick(r, ['', 'www.'], [1, 1])}{host}{phish_path(r)}"
    if kind == "typo":
        typo = brand
        for old, new in [("l", "1"), ("o", "0"), ("a", "4"), ("e", "3"), ("i", "1"), ("s", "5")]:
            if old in brand:                 # swap the first letter we can
                typo = brand.replace(old, new, 1)
                break
        tld = pick(r, ["com", "net", "co"], [60, 25, 15])
        return f"{scheme}://{typo}.{tld}{phish_path(r, brand)}"
    if kind == "at_trick":
        return f"http://{brand}.com@{evil_domain(r)}{phish_path(r)}"
    if kind == "random_sub":
        host = f"{rand_name(r, 10)}.{rand_name(r, 6)}.{evil_domain(r, 0.7)}"
        return f"{scheme}://{host}{phish_path(r)}"
    # clean_look: almost no warning signs at all (hard cases)
    host = site_name(r) + "." + pick(r, ["com", "net", "org"], [60, 25, 15])
    return f"https://www.{host}/{r.choice(PATH_WORDS)}/{r.choice(WORDS)}"


def build(n, maker, r, seen):
    rows = []
    while len(rows) < n:
        u = maker(r)
        if u not in seen:          # no duplicate links
            seen.add(u)
            rows.append(u)
    return rows


def main():
    r = random.Random(SEED)
    seen = set()
    safe = build(N_SAFE, safe_url, r, seen)
    phish = build(N_PHISH, phish_url, r, seen)
    rows = [(u, 0) for u in safe] + [(u, 1) for u in phish]
    r.shuffle(rows)
    DATA.parent.mkdir(exist_ok=True)
    with open(DATA, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "label"])
        w.writerows(rows)
    print(f"Wrote {len(rows)} links to {DATA}  (safe={len(safe)}, phishing={len(phish)})")


if __name__ == "__main__":
    main()