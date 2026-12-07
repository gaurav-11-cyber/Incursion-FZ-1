"""Static word lists used by the URL features. Hand-written, small, and documented.

Limitation: the brand list is short and India-focused plus a few global names.
A brand missing from this list is simply not detected by the brand features.
"""

# brand word -> set of official registered domains. A brand word found in a link whose
# registered domain is NOT in this set is the "brand in the wrong place" signal.
BRANDS = {
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "gpay": {"google.com"},
    "googlepay": {"google.com"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "sbicard.com", "sbi.bank.in", "sbilife.co.in"},
    "hdfc": {"hdfcbank.com", "hdfc.com", "hdfcsec.com", "hdfclife.com"},
    "icici": {"icicibank.com", "icicidirect.com", "icicilombard.com", "iciciprulife.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "pnb": {"pnbindia.in"},
    "irctc": {"irctc.co.in"},
    "uidai": {"uidai.gov.in"},
    "aadhaar": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca", "amazonaws.com"},
    "flipkart": {"flipkart.com"},
    "google": {"google.com", "google.co.in", "googleapis.com", "gstatic.com", "googleusercontent.com"},
    "gmail": {"gmail.com", "google.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com", "office365.com"},
    "office365": {"office365.com", "office.com", "microsoft.com"},
    "outlook": {"outlook.com", "office.com", "live.com"},
    "sharepoint": {"sharepoint.com", "microsoft.com"},
    "apple": {"apple.com", "icloud.com"},
    "icloud": {"icloud.com", "apple.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com", "whatsapp.net"},
    "linkedin": {"linkedin.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "usps": {"usps.com"},
    "airtel": {"airtel.in", "airtel.com"},
    "jio": {"jio.com"},
    "zoom": {"zoom.us"},
    "github": {"github.com", "github.io"},
}

# Brand words this short must match a whole token (split on . - _), not a substring.
SHORT_BRAND_LEN = 4

# Words that show up in credential-theft links.
SUSPICIOUS_WORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security", "account",
    "update", "confirm", "banking", "wallet", "kyc", "otp", "password", "passwd", "auth",
    "validate", "suspend", "suspended", "unlock", "recover", "billing", "invoice", "refund",
    "reward", "claim", "support", "helpdesk", "alert", "webscr", "ebayisapi", "credential",
]

SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "online", "site", "icu", "buzz", "work", "click", "link", "live",
    "shop", "vip", "cfd", "sbs", "rest", "cyou", "monster", "gq", "tk", "ml", "ga", "cf",
    "support", "loan", "zip", "mov", "country", "stream", "download", "review", "men",
    "date", "win", "bid", "fit", "life", "space", "fun", "store", "cam", "bond",
}

# Reserved fixture TLDs (RFC 2606 / 6761). Treated as an ordinary neutral TLD so fixture
# phishing and fixture benign mail are separated by the OTHER features, not by the TLD.
RESERVED_TLDS = {"test", "example", "invalid", "localhost"}

COMMON_TLDS = {"com", "org", "net", "edu", "gov", "info", "io", "co", "biz", "app", "dev", "ai", "me", "tv"}

# Public suffixes with two parts (kept small and offline; no tldextract, no network).
MULTI_SUFFIXES = {
    "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "res.in", "nic.in", "firm.in", "ind.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.br", "co.jp", "co.za", "com.cn", "com.mx", "co.nz", "com.sg", "com.my", "com.pk",
    "com.bd", "com.np", "com.tr", "com.ar", "co.id", "com.hk", "co.kr", "com.ng", "com.ph",
    "com.vn", "com.ua", "com.eg", "co.ke", "com.sa", "com.co", "com.pe", "com.ve",
}

# Free hosting / site-builder suffixes. A page here belongs to whoever made the subdomain.
FREE_HOSTING = {
    "blogspot.com", "weebly.com", "wixsite.com", "github.io", "web.app", "firebaseapp.com",
    "pages.dev", "workers.dev", "netlify.app", "vercel.app", "herokuapp.com", "glitch.me",
    "000webhostapp.com", "repl.co", "azurewebsites.net", "cloudfront.net", "godaddysites.com",
    "sites.google.com", "wordpress.com", "webflow.io", "carrd.co", "framer.app", "my.canva.site",
    "yolasite.com", "jimdofree.com", "mystrikingly.com", "ipfs.io", "r2.dev", "s3.amazonaws.com",
}

# Well-known public URL shorteners (static list; never resolved over the network).
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "bl.ink", "lnkd.in", "s.id", "v.gd", "qr.net",
    "tr.im", "x.co", "adf.ly", "bitly.com", "short.io", "soo.gd", "clck.ru", "u.to", "urlz.fr",
}

REDIRECT_PARAMS = ("url=", "redirect=", "redirect_uri=", "next=", "goto=", "return=", "dest=", "link=", "continue=")
SCRIPT_EXTENSIONS = (".php", ".html", ".htm", ".asp", ".aspx", ".jsp", ".cgi", ".shtml")
