"""Varied, realistic-looking paths for the benign training links.

Tranco gives domains only, so every benign link needs a made-up path. The first version used about 28
fixed shapes, and the model learned that "an unusual path means phishing" (for example /canteen-menu
scored 0.975). Here paths have open vocabulary, random depth, slugs, ids, file endings and query strings,
so no single shape separates the classes. Deterministic for a given random.Random.
"""
from __future__ import annotations

import random
import string

_WORDS = """about access account activities admin agenda album alerts annual answers apply archive article assets
award bakery banking basics benefits billing biology blog board booking branch budget bulletin business cafe calendar
campus canteen careers catalog center charity chemistry circular classes clinic club coaching collection community
company compliance conference contact content contract coupons courses culture customers dashboard deals delivery
department design details developer diary directory discount district download drivers education electronics employee
energy engineering enquiry entertainment equipment events exams exhibition facilities faculty fashion feedback finance
fitness food forecast forms forum gallery gardening gifts glossary grants guide handbook health history holidays
homepage hostel hotels housing images industry insights insurance internship interviews inventory invoices jobs journal
kitchen laboratory language launch learning lectures legal library lifestyle lists loans locations lunch magazine
manual maps market materials media meetings members membership menu messages news notice notes offers office online
orders orientation overview packages parking partners payments people photos plans platform policy portfolio posters
pricing printing products profile programs projects property publications quizzes rates reading receipts recipes
records reference refunds registration reports requests research reservations resources results returns reviews
roadmap safety salary sales schedule scholarships schools science security seminar services settings shipping showroom
sitemap solutions speakers sports staff standards statement status stories students subscribe summary supplies support
survey syllabus tables teachers technology tenders terms tickets timetable tips tools tourism tracking training transfer
transport travel tutorials university updates uploads vacancies vendors video visitors volunteer warranty weather
webinar weekly wellness workshop yearbook""".split()
_SYL = ["ka", "lo", "mi", "ra", "ten", "vo", "su", "bel", "dar", "no", "fi", "gan", "hal", "ju", "pex", "qui",
        "zen", "mar", "tor", "lin", "sol", "bri", "cay", "dun", "evo", "fra", "gol", "hip", "ani", "shre", "van"]
_EXT = [".html", ".html", ".htm", ".php", ".aspx", ".jsp", ".pdf", ".pdf", ".jpg", ".png", ".css", ".js", ".xml", ""]
_KEYS = ["id", "q", "page", "ref", "utm_source", "utm_medium", "lang", "v", "sort", "tab", "cat", "year", "s", "p"]
_LANG = ["en", "en-in", "hi", "mr", "de", "fr", "en-gb"]


def _word(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.75:
        return rng.choice(_WORDS)
    if r < 0.9:
        return "".join(rng.choice(_SYL) for _ in range(rng.randint(2, 3)))
    return rng.choice(_WORDS) + str(rng.randint(1, 99))


def _slug(rng: random.Random) -> str:
    n = rng.choices([1, 2, 3, 4], weights=[40, 35, 18, 7])[0]
    sep = rng.choices(["-", "_", ""], weights=[82, 14, 4])[0]
    s = sep.join(_word(rng) for _ in range(n))
    return s.title() if rng.random() < 0.06 else s


def _id(rng: random.Random) -> str:
    r = rng.random()
    if r < 0.55:
        return str(rng.randint(1, 10 ** rng.randint(1, 7)))
    n = rng.choice([8, 12, 16, 24, 32])
    return "".join(rng.choice(string.hexdigits.lower()[:16]) for _ in range(n))


def _query(rng: random.Random) -> str:
    n = rng.choices([1, 2, 3, 4], weights=[50, 30, 15, 5])[0]
    parts = []
    for key in rng.sample(_KEYS, n):
        value = _id(rng) if key in ("id", "p", "s", "v") else (rng.choice(_LANG) if key == "lang" else _word(rng))
        parts.append(f"{key}={value}")
    return "?" + "&".join(parts)


def benign_path(rng: random.Random) -> str:
    """One path (and maybe query) for a benign link."""
    r = rng.random()
    if r < 0.12:
        return "/"
    depth = rng.choices([1, 2, 3, 4, 5], weights=[30, 33, 22, 10, 5])[0]
    segs = []
    for i in range(depth):
        kind = rng.random()
        segs.append(_slug(rng) if kind < 0.55 else _id(rng) if kind < 0.7 else
                    str(rng.randint(2012, 2026)) if kind < 0.8 else rng.choice(_LANG) if kind < 0.87 and i == 0 else
                    _word(rng))
    path = "/" + "/".join(segs)
    ending = rng.random()
    if ending < 0.45:
        path += rng.choice(_EXT)
    elif ending < 0.6:
        path += "/"
    if rng.random() < 0.35:
        path += _query(rng)
    return path
