"""Build the Hindi and Marathi demo fixtures. Offline and deterministic.

    python scripts/make_multilingual_fixtures.py

Synthetic wording, invented sender, reserved domains only. Written to
data/fixtures/multilingual/ so the 12 original fixtures and their metrics stay unchanged.
"""
import json
from pathlib import Path

import cv2

OUT = Path(__file__).resolve().parents[1] / "data" / "fixtures" / "multilingual"

FIXTURES = [
    ("msg-101", "user081", "support@bank-alerts.test", "खाता सत्यापन आवश्यक",
     "प्रिय ग्राहक, आपका खाता चौबीस घंटे में निलंबित हो जाएगा। पहचान सत्यापित करने के लिए संलग्न QR कोड स्कैन करें।",
     "http://demobank-verify-login.example/a?id=101", "phish_qr", "11:00"),
    ("msg-102", "user082", "kyc@bank-alerts.test", "केवायसी अद्ययावत करा",
     "प्रिय ग्राहक, तुमचे खाते चोवीस तासांत निलंबित होईल. ओळख पडताळण्यासाठी सोबतचा QR कोड स्कॅन करा.",
     "http://demobank-kyc-update.example/verify?u=102", "phish_qr", "11:20"),
    ("msg-103", "user083", "desk@corp.test", "कैंटीन का साप्ताहिक मेनू",
     "इस हफ़्ते का मेनू देखने के लिए संलग्न QR कोड स्कैन करें।",
     "https://docs.example/canteen-menu", "benign", "11:40"),
    ("msg-104", "user084", "hr@corp.test", "शुक्रवारची बैठक",
     "शुक्रवारी दुपारी तीन वाजता बैठक आहे. कृपया वेळेवर उपस्थित रहा.",
     None, "benign", "12:00"),
]


def qr_png(payload: str, scale: int = 8, border: int = 4):
    matrix = cv2.QRCodeEncoder.create().encode(payload)
    matrix = cv2.resize(matrix, None, fx=scale, fy=scale, interpolation=cv2.INTER_NEAREST)
    pad = border * scale
    return cv2.copyMakeBorder(matrix, pad, pad, pad, pad, cv2.BORDER_CONSTANT, value=255)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for msg_id, user, sender, subject, body, url, label, clock in FIXTURES:
        attachments = []
        if url:
            name = f"qr_{msg_id}.png"
            cv2.imwrite(str(OUT / name), qr_png(url))
            attachments.append(name)
        message = {"id": msg_id, "received_at": f"2026-12-10T{clock}:00+05:30",
                   "recipient": f"{user}@corp.test", "sender": sender, "subject": subject,
                   "body_text": body, "attachments": attachments, "label": label}
        (OUT / f"{msg_id}.json").write_text(json.dumps(message, indent=2, ensure_ascii=False) + "\n",
                                            encoding="utf-8")
    print(f"Wrote {len(FIXTURES)} fixtures to {OUT}")


if __name__ == "__main__":
    main()
