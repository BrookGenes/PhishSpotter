"""
attacks.py - the ATTACKER's tricks. Each function takes a phishing link and
rewrites it so it looks less suspicious to our model.

These only change TEXT. They are used on our own made-up data, in our own lab.
Nothing here touches a real website.
"""
import re
from urllib.parse import urlsplit, urlunsplit

# Trick 2: swap scary words for calm words.
CALM_WORDS = {"login": "home", "signin": "start", "verify": "check", "secure": "safe",
              "account": "profile", "update": "news", "confirm": "review",
              "banking": "money", "password": "key", "billing": "pay",
              "wallet": "bag", "recover": "help"}

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def https_trick(url):
    """Trick 1: put a padlock (https) on the link. Free certificates make this easy."""
    return re.sub(r"^http://", "https://", url)


def calm_words(url):
    """Trick 2: replace words like 'login' or 'verify' with harmless words."""
    for scary, calm in CALM_WORDS.items():
        url = url.replace(scary, calm)
    return url


def tidy_host(url):
    """Trick 3: remove hyphens and digits from the website name."""
    p = urlsplit(url)
    userinfo, at, hostport = p.netloc.rpartition("@")
    host = hostport.split(":")[0]
    if IP_RE.match(host):
        return url                       # an IP address cannot be tidied
    clean = re.sub(r"[-0-9]", "", host)
    return urlunsplit((p.scheme, userinfo + at + hostport.replace(host, clean), p.path, p.query, p.fragment))


def camouflage(url):
    """Trick 4 (HELD OUT - the defense never sees this one in training):
    hide the fake page under a normal-looking blog path and drop the query."""
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "/blog/2024/05/welcome-to-our-community-page", "", ""))


def attack_three(url):
    """Tricks 1 + 2 + 3 together (these are the ones the defense trains on)."""
    return tidy_host(calm_words(https_trick(url)))


def attack_all_four(url):
    """All four tricks together: the strongest attacker."""
    return camouflage(attack_three(url))


SINGLE_ATTACKS = {"https_trick": https_trick, "calm_words": calm_words, "tidy_host": tidy_host,
                  "camouflage (unseen)": camouflage}
COMBO_ATTACKS = {"tricks 1+2+3": attack_three, "all four tricks": attack_all_four}
