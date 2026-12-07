"""Build the Phase 1 fixtures. Fully offline and deterministic.

    python scripts/make_fixtures.py

Writes into data/fixtures/: email JSON/.eml files, QR images, one PDF,
short_links.json (mock shortener table) and expected.json (answer key for tests).
All domains are reserved (.example / .test), so nothing here points at a live site.
"""
import json
import sys
from email.message import EmailMessage
from pathlib import Path

import cv2
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.common.defang import defang  # noqa: E402

OUT = ROOT / "data" / "fixtures"
EMAILS = OUT / "emails"
EMAILS.mkdir(parents=True, exist_ok=True)


# ---------- QR image helpers ----------
def qr_matrix(payload: str, scale: int = 8, border_modules: int = 4) -> np.ndarray:
    params = cv2.QRCodeEncoder.Params()
    params.correction_level = cv2.QRCODE_ENCODER_CORRECT_LEVEL_M if hasattr(
        cv2, "QRCODE_ENCODER_CORRECT_LEVEL_M") else 1
    enc = cv2.QRCodeEncoder.create(params)
    m = enc.encode(payload)
    m = cv2.resize(m, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)
    b = border_modules * scale
    return cv2.copyMakeBorder(m, b, b, b, b, cv2.BORDER_CONSTANT, value=255)


def rotate(img: np.ndarray, angle: float) -> np.ndarray:
    h, w = img.shape[:2]
    M = cv2.getRotationMatrix2D((w / 2, h / 2), angle, 1.0)
    cos, sin = abs(M[0, 0]), abs(M[0, 1])
    nw, nh = int(h * sin + w * cos), int(h * cos + w * sin)
    M[0, 2] += nw / 2 - w / 2
    M[1, 2] += nh / 2 - h / 2
    return cv2.warpAffine(img, M, (nw, nh), borderValue=255)


def side_by_side(a: np.ndarray, b: np.ndarray, gap: int = 60) -> np.ndarray:
    h = max(a.shape[0], b.shape[0])
    def padh(x):
        return cv2.copyMakeBorder(x, 0, h - x.shape[0], 0, 0, cv2.BORDER_CONSTANT, value=255)
    spacer = np.full((h, gap), 255, dtype=np.uint8)
    return np.hstack([padh(a), spacer, padh(b)])


def save_png(name: str, img: np.ndarray):
    cv2.imwrite(str(EMAILS / name), img)


# ---------- fixtures ----------
fixtures = []   # (message dict, expected list)


def add_json(msg_id, recipient, sender, subject, body, attachments, label, received, expected):
    msg = {"id": msg_id, "received_at": received, "recipient": recipient, "sender": sender,
           "subject": subject, "body_text": body, "attachments": attachments, "label": label}
    (EMAILS / f"{msg_id}.json").write_text(json.dumps(msg, indent=2), encoding="utf-8")
    fixtures.append((msg_id, expected))


def exp(source, raw, ptype="url", short=False, via="none", resolved=None):
    return {"source": source, "raw_value": raw, "payload_type": ptype,
            "is_shortener": short, "resolved_via": via, "resolved_url": resolved}


U1 = "http://paytm-verify-login.example/a?id=1"
U2 = "http://sbi-kyc-update.example/verify?u=042"
U3 = "http://hdfc-netbank-secure.example/login"
U4 = "http://upi-refund-claim.example/r/9"
U5A = "http://hr-payroll-update.example/p1"
U5B = "http://hr-benefits-portal.example/p2"
U6 = "http://invoice-pay-now.example/inv/7731"
UPI = "upi://pay?pa=merchant@examplebank&pn=Test%20Shop&am=1&cu=INR"
TEL = "tel:+910000000000"
WIFI = "WIFI:T:WPA;S:CorpGuest;P:notarealpass;;"
SHORT_QR = "http://s.shrt.test/x7Kq"
SHORT_TEXT = "http://s.shrt.test/zzzz"
SHORT_TARGET = "http://bank-alerts-secure.example/login?ref=qr"

# msg-001: the hero demo - plain QR, no link in the body (a text-only scanner sees nothing)
save_png("qr_verify.png", qr_matrix(U1))
add_json("msg-001", "user042@corp.test", "support@bank-alerts.test", "Verify your account",
         "Dear user, your account will be suspended in 24 hours. Scan the QR code attached to verify your identity.",
         ["qr_verify.png"], "phish_qr", "2026-12-10T10:02:00+05:30", [exp("qr_image", U1)])

# msg-002: rotated 25 degrees
save_png("qr_rotated.png", rotate(qr_matrix(U2), 25))
add_json("msg-002", "user011@corp.test", "kyc@sbi-alerts.test", "KYC update required",
         "Your KYC is expiring. Scan the attached code now.", ["qr_rotated.png"], "phish_qr",
         "2026-12-10T11:15:00+05:30", [exp("qr_image", U2)])

# msg-003: blurred
save_png("qr_blurred.png", cv2.GaussianBlur(qr_matrix(U3, scale=6), (0, 0), 3.2))
add_json("msg-003", "user023@corp.test", "alerts@netbank-secure.test", "Unusual sign-in blocked",
         "Scan to unlock your net banking.", ["qr_blurred.png"], "phish_qr",
         "2026-12-10T12:40:00+05:30", [exp("qr_image", U3)])

# msg-004: tiny (about 2 pixels per module)
save_png("qr_tiny.png", qr_matrix(U4, scale=2, border_modules=2))
add_json("msg-004", "user031@corp.test", "refunds@upi-help.test", "Your refund is ready",
         "Scan the small code to claim your refund.", ["qr_tiny.png"], "phish_qr",
         "2026-12-10T13:05:00+05:30", [exp("qr_image", U4)])

# msg-005: two QR codes in ONE image
save_png("qr_pair.png", side_by_side(qr_matrix(U5A, scale=7), qr_matrix(U5B, scale=7)))
add_json("msg-005", "user058@corp.test", "hr@corp-payroll.test", "Payroll and benefits update",
         "Scan the left code for payroll and the right code for benefits.", ["qr_pair.png"], "phish_qr",
         "2026-12-10T14:20:00+05:30", [exp("qr_image", U5A), exp("qr_image", U5B)])

# msg-006: QR inside a PDF
save_png("_pdf_qr_tmp.png", qr_matrix(U6, scale=6))
from reportlab.lib.pagesizes import A4  # noqa: E402
from reportlab.lib.utils import ImageReader  # noqa: E402
from reportlab.pdfgen import canvas  # noqa: E402
c = canvas.Canvas(str(EMAILS / "invoice.pdf"), pagesize=A4)
c.setFont("Helvetica-Bold", 18); c.drawString(72, 780, "INVOICE #7731 - PAYMENT OVERDUE")
c.setFont("Helvetica", 12); c.drawString(72, 750, "Scan the code below to pay immediately.")
c.drawImage(ImageReader(str(EMAILS / "_pdf_qr_tmp.png")), 72, 450, width=250, height=250)
c.save()
(EMAILS / "_pdf_qr_tmp.png").unlink()
add_json("msg-006", "user064@corp.test", "billing@invoice-center.test", "Invoice 7731 overdue",
         "See the attached invoice.", ["invoice.pdf"], "phish_qr", "2026-12-10T15:00:00+05:30",
         [exp("qr_pdf", U6)])

# msg-007: QR codes that are NOT web links (UPI, phone, Wi-Fi)
save_png("qr_upi.png", qr_matrix(UPI))
save_png("qr_tel.png", qr_matrix(TEL))
save_png("qr_wifi.png", qr_matrix(WIFI))
add_json("msg-007", "user070@corp.test", "desk@corp-it.test", "Office codes",
         "Codes for the payment desk, helpdesk phone and guest Wi-Fi.",
         ["qr_upi.png", "qr_tel.png", "qr_wifi.png"], "qr_nonurl", "2026-12-10T15:30:00+05:30",
         [exp("qr_image", UPI, "upi"), exp("qr_image", TEL, "phone"), exp("qr_image", WIFI, "wifi")])

# msg-008: shortened links (QR one is in the local table, the text one is not)
save_png("qr_short.png", qr_matrix(SHORT_QR))
add_json("msg-008", "user042@corp.test", "security@bank-alerts.test", "Action needed",
         f"Scan the QR code. If it fails use {SHORT_TEXT} instead.", ["qr_short.png"], "phish_qr",
         "2026-12-10T16:00:00+05:30",
         [exp("plain_text", SHORT_TEXT, short=True, via="unresolved"),
          exp("qr_image", SHORT_QR, short=True, via="mock_table", resolved=SHORT_TARGET)])
(OUT / "short_links.json").write_text(json.dumps({
    "_comment": "Mock URL-shortener table. Shorteners are NEVER resolved over the network; they are looked up here only.",
    SHORT_QR: SHORT_TARGET,
}, indent=2), encoding="utf-8")

# msg-010: benign, no links at all
add_json("msg-010", "user042@corp.test", "hr@corp.test", "Team lunch on Friday",
         "Hi all, team lunch is on Friday at 1 PM. Please reply with your food choice.",
         [], "benign", "2026-12-10T09:00:00+05:30", [])

# msg-011: benign, one link and an image that has no QR in it
rng = np.random.default_rng(7)
noise = (rng.random((200, 300)) * 120 + 100).astype(np.uint8)
save_png("logo_no_qr.png", noise)
add_json("msg-011", "user019@corp.test", "it@corp.test", "Updated handbook",
         "The new handbook is at https://docs.example/handbook.pdf. Logo attached.",
         ["logo_no_qr.png"], "benign", "2026-12-10T09:30:00+05:30",
         [exp("plain_text", "https://docs.example/handbook.pdf")])


# ---------- .eml fixtures ----------
def write_eml(msg_id, recipient, sender, subject, text, html, attach, label, date, expected):
    em = EmailMessage()
    em["From"], em["To"], em["Subject"], em["Date"] = sender, recipient, subject, date
    em["X-Fixture-Id"], em["X-Fixture-Label"] = msg_id, label
    em.set_content(text)
    if html:
        em.add_alternative(html, subtype="html")
    for name, data in attach:
        em.add_attachment(data, maintype="image", subtype="png", filename=name)
    (EMAILS / f"{msg_id}.eml").write_bytes(bytes(em))
    fixtures.append((msg_id, expected))


# msg-009: links in plain text AND in HTML href (no QR)
L9 = "http://acct-verify-now.example/login?id=77"
T9 = "http://tracking.example/u?x=1"
write_eml("msg-009", "user042@corp.test", "no-reply@acct-verify.test", "Confirm your login",
          f"Please confirm your login: {L9} . Thank you.",
          f'<html><body><p>Please confirm:</p><a href="{L9}">Verify now</a> <a href="{T9}">unsubscribe</a></body></html>',
          [], "phish_link", "Thu, 10 Dec 2026 10:30:00 +0530",
          [exp("plain_text", L9), exp("html_href", L9), exp("html_href", T9)])

# msg-012: real .eml with a QR image attached
U12 = "http://office365-login-secure.example/m?id=012"
ok, png = cv2.imencode(".png", qr_matrix(U12))
write_eml("msg-012", "user017@corp.test", "it-support@mail-office.test", "Mailbox storage full",
          "Your mailbox is full. Scan the attached code to expand storage.", None,
          [("scan_me.png", png.tobytes())], "phish_qr", "Thu, 10 Dec 2026 17:10:00 +0530",
          [exp("qr_image", U12)])

# ---------- answer key ----------
expected = {mid: e for mid, e in sorted(fixtures)}
for mid, items in expected.items():
    for it in items:
        it["defanged"] = defang(it["raw_value"])
(OUT / "expected.json").write_text(json.dumps(expected, indent=2), encoding="utf-8")
print(f"Wrote {len(expected)} fixture messages to {EMAILS}")
