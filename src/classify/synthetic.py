"""SYNTHETIC data for smoke tests and the text model. NOT real-world data.

Everything here is made-up strings. Nothing is ever fetched. Results measured on this data
show that the pipeline works, not how well it detects real phishing. Reports built from it
are stamped SYNTHETIC.

Two uses:
  1. `python -m src.classify.train --synthetic` : pipeline runs even without the raw datasets.
  2. Text model: we have no real email-text corpus, so wording samples are generated here.
"""
from __future__ import annotations

import random
from pathlib import Path
from typing import List, Tuple

from . import brands as B
from .data import _BENIGN_PATHS, _WORDS, _fill

_SYL = ["ka", "lo", "mi", "ra", "ten", "vo", "su", "bel", "dar", "no", "fi", "gan", "hal", "ju", "pex",
        "qui", "zen", "mar", "tor", "lin", "sol", "bri", "cay", "dun", "evo", "fra", "gol", "hip"]
_BENIGN_TLDS = ["com", "com", "com", "org", "net", "in", "co.in", "io", "edu", "gov.in", "co.uk", "de", "info"]
_PHISH_TLDS = ["xyz", "top", "club", "online", "site", "icu", "buzz", "work", "click", "live", "shop", "vip",
               "cfd", "sbs", "com", "net", "info", "in", "tk"]
_KW = ["login", "verify", "secure", "account", "update", "confirm", "kyc", "wallet", "support", "billing", "alert", "otp"]


def _word(rng: random.Random, n: int = 3) -> str:
    return "".join(rng.choice(_SYL) for _ in range(rng.randint(2, n)))


def _benign_host(rng: random.Random) -> str:
    host = f"{_word(rng)}.{rng.choice(_BENIGN_TLDS)}"
    r = rng.random()
    if r < 0.08:  # hard benign: hyphenated name
        host = f"{_word(rng)}-{_word(rng)}.{rng.choice(_BENIGN_TLDS)}"
    elif r < 0.12:  # hard benign: odd TLD
        host = f"{_word(rng)}.{rng.choice(['xyz', 'online', 'site', 'shop'])}"
    elif r < 0.30:
        host = f"{rng.choice(['www', 'blog', 'shop', 'news', 'mail', 'docs'])}.{host}"
    return host


def _official_benign(rng: random.Random) -> str:
    brand = rng.choice(list(B.BRANDS))
    dom = sorted(B.BRANDS[brand])[0]
    sub = rng.choice(["www", "accounts", "login", "secure", "support", "mail", "help"])
    return f"{sub}.{dom}"


def synthetic_phish_url(rng: random.Random) -> str:
    brand = rng.choice(list(B.BRANDS))
    kw1, kw2 = rng.choice(_KW), rng.choice(_KW)
    tld = rng.choice(_PHISH_TLDS)
    path = rng.choice([f"/{kw1}", f"/{kw1}/{kw2}.php", f"/{kw1}?id={rng.randint(1, 9999)}", f"/{brand}/{kw1}",
                       f"/wp-content/{kw1}/index.html", f"/{kw1}-{kw2}/", "/", f"/{_word(rng)}/{kw1}.html"])
    kind = rng.random()
    if kind < 0.20:
        host = f"{brand}-{kw1}-{kw2}.{tld}"
    elif kind < 0.34:
        host = f"{brand}.{kw1}.{_word(rng)}.{tld}"
    elif kind < 0.44:
        host = f"{brand}.com.{kw1}-{_word(rng)}.{tld}"
    elif kind < 0.54:
        host = f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    elif kind < 0.64:
        host = f"{brand}-{kw1}.{rng.choice(['weebly.com', 'web.app', 'pages.dev', 'blogspot.com', 'netlify.app'])}"
    elif kind < 0.72:
        swapped = brand.replace("a", "4", 1).replace("o", "0", 1) if rng.random() < .5 else brand.replace("l", "1", 1).replace("i", "1", 1)
        host = f"{swapped}-{kw1}.{tld}"
    elif kind < 0.78:
        host = f"{brand}.com@{_word(rng)}-{kw1}.{tld}"
    elif kind < 0.90:
        host = f"{_word(rng, 4)}{rng.randint(10, 9999)}.{tld}"
    else:  # hard phish: plain-looking domain, login-ish path
        host = f"{_word(rng)}.{rng.choice(['com', 'net', 'in', 'org'])}"
    scheme = rng.choice(["http", "https"])
    return f"{scheme}://{host}{path}"


def synthetic_benign_url(rng: random.Random) -> str:
    host = _official_benign(rng) if rng.random() < 0.07 else _benign_host(rng)
    return f"{rng.choice(['http', 'https', 'https', 'https'])}://{host}{_fill(rng.choice(_BENIGN_PATHS), rng)}"


def synthetic_urls(n_phish: int = 4000, n_benign: int = 4000, seed: int = 42) -> Tuple[List[str], List[str]]:
    rng = random.Random(seed)
    return ([synthetic_phish_url(rng) for _ in range(n_phish)], [synthetic_benign_url(rng) for _ in range(n_benign)])


# ---------------------------------------------------------------------------
# Message wording (for the text model). English only for now; Hindi/Marathi samples are a bonus.
# ---------------------------------------------------------------------------
_PH_OPEN = ["Dear customer,", "Dear user,", "Hello,", "Attention:", "Important notice:", "Dear account holder,",
            "Security team here.", "Hi,", "Notice from your bank:"]
_PH_ISSUE = ["we detected unusual activity on your account", "your account will be suspended within 24 hours",
             "your KYC verification is pending", "your password expires today", "a payment of Rs 49,999 was attempted",
             "your parcel could not be delivered", "your mailbox storage is full", "your UPI access has been limited",
             "your tax refund is ready to claim", "your card has been temporarily blocked",
             "a new device signed in to your account", "your invoice is overdue"]
_PH_ACT = ["Scan the QR code below to verify your identity immediately.", "Scan the attached QR code to restore access.",
           "Verify now to avoid permanent closure.", "Confirm your details using the secure link.",
           "Scan this QR code with your phone to continue.", "Click the link and sign in to keep your account active.",
           "Update your credentials immediately.", "Re-validate your account within 12 hours."]
_PH_SOFT = ["Please scan the QR code to review the updated document.", "Scan the code to confirm your delivery slot.",
            "Use the QR code to sign the pending agreement.", "Scan to access the shared file from your manager.",
            "Scan to complete the mandatory security check."]
_PH_END = ["Failure to act will result in suspension.", "Thank you, Account Security Team.", "This is an automated message.",
           "Do not ignore this message.", "", "Regards, Support Desk"]

_BN_OPEN = ["Hi team,", "Hello all,", "Dear colleagues,", "Hi,", "Good morning,", "Dear students,", "Hello,"]
_BN_BODY = ["the weekly project update is attached, please review before Thursday.",
            "the meeting is moved to 3 pm in the main conference room.",
            "your order has shipped and will arrive in 3 to 5 days.",
            "here are the notes from yesterday's planning call.",
            "thank you for your payment, your receipt is attached for your records.",
            "the library will be closed on Saturday for maintenance.",
            "please find the agenda for the club meeting next week.",
            "our newsletter this month covers new features and upcoming events.",
            "your password was changed successfully, no further action is needed.",
            "reminder: never share your OTP or password with anyone, including our staff.",
            "the lab report deadline has been extended to Friday.",
            "lunch is planned at 1 pm, let me know if you can join.",
            "your appointment is confirmed for Monday at 10 am.",
            "your monthly statement is now available in the app, no action needed.",
            "we have scheduled the security awareness session for next Tuesday.",
            "the quarterly invoice has been paid, thank you for your business."]
_BN_END = ["Thanks,", "Regards,", "Best wishes,", "See you soon.", "", "Cheers,"]


def synthetic_text(label: int, rng: random.Random) -> str:
    if label == 1:
        act = rng.choice(_PH_SOFT) if rng.random() < 0.2 else rng.choice(_PH_ACT)
        parts = [rng.choice(_PH_OPEN), rng.choice(_PH_ISSUE) + ".", act, rng.choice(_PH_END)]
        if rng.random() < 0.2:
            parts.pop(1)
    else:
        parts = [rng.choice(_BN_OPEN), rng.choice(_BN_BODY), rng.choice(_BN_END)]
        if rng.random() < 0.08:  # hard benign: legitimate notice mentioning accounts / QR codes
            parts.insert(2, rng.choice(["Scan the QR code at the venue entrance to check in.",
                                        "Your account statement is in the portal.",
                                        "Visit the official website to update your profile when convenient."]))
    return " ".join(p for p in parts if p)


def synthetic_text_corpus(n_per_class: int = 1500, seed: int = 42) -> List[Tuple[str, int]]:
    rng = random.Random(seed)
    rows = [(synthetic_text(1, rng), 1) for _ in range(n_per_class)] + [(synthetic_text(0, rng), 0) for _ in range(n_per_class)]
    rng.shuffle(rows)
    return rows


# ---------------------------------------------------------------------------
# Mimic raw files (same formats as the real downloads) for smoke tests of the REAL loaders.
# ---------------------------------------------------------------------------
def write_mimic_raw(root: Path, n_phish: int = 1500, n_domains: int = 3000, n_uci: int = 400, seed: int = 42) -> dict:
    """Write tiny fake PhishTank / Tranco / UCI-ARFF files under `root` with the real column layout."""
    import csv
    import numpy as np

    root = Path(root)
    (root / "tranco").mkdir(parents=True, exist_ok=True)
    (root / "uci_phishing").mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)

    pt = root / "phishtank_online-valid.csv"
    with open(pt, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["phish_id", "url", "phish_detail_url", "submission_time", "verified", "verification_time", "online", "target"])
        for i in range(n_phish):
            w.writerow([1000 + i, synthetic_phish_url(rng), f"hxxp://detail.example/{i}", "2026-12-01T00:00:00+00:00",
                        "yes", "2026-12-01T01:00:00+00:00", "yes", "Other"])

    tr = root / "tranco" / "top-1m.csv"
    seen, rows = set(), []
    while len(rows) < n_domains:
        h = _benign_host(rng)
        d = h.split(".", 1)[1] if h.startswith(("www.", "blog.", "shop.", "news.", "mail.", "docs.")) else h
        if d not in seen:
            seen.add(d)
            rows.append(d)
    with open(tr, "w", newline="", encoding="utf-8") as fh:
        for i, d in enumerate(rows, 1):
            fh.write(f"{i},{d}\n")

    uci_names = ["having_IP_Address", "URL_Length", "Shortining_Service", "having_At_Symbol", "double_slash_redirecting",
                 "Prefix_Suffix", "having_Sub_Domain", "SSLfinal_State", "Domain_registeration_length", "Favicon", "port",
                 "HTTPS_token", "Request_URL", "URL_of_Anchor", "Links_in_tags", "SFH", "Submitting_to_email",
                 "Abnormal_URL", "Redirect", "on_mouseover", "RightClick", "popUpWidnow", "Iframe", "age_of_domain",
                 "DNSRecord", "web_traffic", "Page_Rank", "Google_Index", "Links_pointing_to_page", "Statistical_report"]
    nrng = np.random.default_rng(seed)
    ar = root / "uci_phishing" / "Training Dataset.arff"
    with open(ar, "w", encoding="utf-8") as fh:
        fh.write("@relation Phishing\n\n")
        for n in uci_names:
            fh.write(f"@attribute {n} {{-1,1,0}}\n")
        fh.write("@attribute Result {-1,1}\n\n@data\n")
        for _ in range(n_uci):
            y = int(nrng.choice([-1, 1]))
            row = [int(np.clip(round(nrng.normal(0.4 * y if j % 3 else 0, 0.9)), -1, 1)) for j in range(30)]
            fh.write(",".join(map(str, row + [y])) + "\n")
    return {"phishtank": pt, "tranco": tr, "uci": ar}
