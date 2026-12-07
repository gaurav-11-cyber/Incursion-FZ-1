"""Offline QR decoding. Reads pixels only; it never opens the decoded link.

Several decoders are tried on several cleaned-up copies of the image and the
results are combined (union). OpenCV is always available; pyzbar and zxing-cpp
are used automatically if installed.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Dict, Iterator, List, Tuple

import cv2
import numpy as np

from src.common.config import MAX_IMAGE_SIDE, TARGET_MIN_SIDE

log = logging.getLogger(__name__)

try:  # optional, needs native zbar
    from pyzbar import pyzbar as _pyzbar
except Exception:  # pragma: no cover
    _pyzbar = None
try:  # optional
    import zxingcpp as _zxing
except Exception:  # pragma: no cover
    _zxing = None


@dataclass
class DecodedQR:
    payload: str
    decoders: Tuple[str, ...]


def available_decoders() -> List[str]:
    names = ["opencv", "opencv_multi", "opencv_aruco"]
    if _pyzbar is not None:
        names.append("pyzbar")
    if _zxing is not None:
        names.append("zxingcpp")
    return names


def _to_gray(img: np.ndarray) -> np.ndarray:
    if img.ndim == 2:
        return img
    if img.shape[2] == 4:  # drop transparency by compositing on white
        alpha = img[:, :, 3:4].astype(np.float32) / 255.0
        rgb = img[:, :, :3].astype(np.float32)
        img = (rgb * alpha + 255.0 * (1 - alpha)).astype(np.uint8)
    return cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)


def _variants(gray: np.ndarray) -> Iterator[Tuple[str, np.ndarray]]:
    h, w = gray.shape
    longest = max(h, w)
    if longest > MAX_IMAGE_SIDE:
        f = MAX_IMAGE_SIDE / longest
        gray = cv2.resize(gray, None, fx=f, fy=f, interpolation=cv2.INTER_AREA)
        h, w = gray.shape
        longest = max(h, w)

    def pad(g):
        return cv2.copyMakeBorder(g, 30, 30, 30, 30, cv2.BORDER_CONSTANT, value=255)

    base = pad(gray)
    yield "orig", base

    up = base
    if longest < TARGET_MIN_SIDE:
        f = int(np.ceil(TARGET_MIN_SIDE / longest))
        up = cv2.resize(base, None, fx=f, fy=f, interpolation=cv2.INTER_CUBIC)
        yield "upscaled", up

    _, otsu = cv2.threshold(up, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    yield "otsu", otsu

    blur = cv2.GaussianBlur(up, (0, 0), 3)
    sharp = cv2.addWeighted(up, 2.2, blur, -1.2, 0)
    yield "sharpened", sharp

    _, otsu_sharp = cv2.threshold(sharp, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    yield "sharp_otsu", otsu_sharp

    for name, code in (("rot90", cv2.ROTATE_90_CLOCKWISE),
                       ("rot180", cv2.ROTATE_180),
                       ("rot270", cv2.ROTATE_90_COUNTERCLOCKWISE)):
        yield name, cv2.rotate(up, code)


def _run_decoders(img: np.ndarray, detectors: dict) -> List[Tuple[str, str]]:
    found: List[Tuple[str, str]] = []

    def add(name, value):
        value = (value or "").strip()
        if value:
            found.append((name, value))

    try:
        add("opencv", detectors["single"].detectAndDecode(img)[0])
    except Exception as e:  # keep going if one decoder misbehaves
        log.debug("opencv single failed: %s", e)
    try:
        ok, vals, _, _ = detectors["single"].detectAndDecodeMulti(img)
        if ok:
            for v in vals:
                add("opencv_multi", v)
    except Exception as e:
        log.debug("opencv multi failed: %s", e)
    if detectors.get("aruco") is not None:
        try:
            ok, vals, _, _ = detectors["aruco"].detectAndDecodeMulti(img)
            if ok:
                for v in vals:
                    add("opencv_aruco", v)
        except Exception as e:
            log.debug("opencv aruco failed: %s", e)
    if _pyzbar is not None:
        try:
            for r in _pyzbar.decode(img):
                if r.type == "QRCODE":
                    add("pyzbar", r.data.decode("utf-8", "replace"))
        except Exception as e:
            log.debug("pyzbar failed: %s", e)
    if _zxing is not None:
        try:
            for r in _zxing.read_barcodes(img):
                if "QR" in str(r.format):
                    add("zxingcpp", r.text)
        except Exception as e:
            log.debug("zxing failed: %s", e)
    return found


def decode_array(img: np.ndarray) -> List[DecodedQR]:
    """Decode every QR code we can find in one image (numpy array)."""
    gray = _to_gray(img)
    detectors = {"single": cv2.QRCodeDetector()}
    try:
        detectors["aruco"] = cv2.QRCodeDetectorAruco()
    except Exception:  # older OpenCV builds
        detectors["aruco"] = None

    seen: Dict[str, set] = {}
    order: List[str] = []
    for _name, variant in _variants(gray):
        for decoder, value in _run_decoders(variant, detectors):
            if value not in seen:
                seen[value] = set()
                order.append(value)
            seen[value].add(decoder)
    return [DecodedQR(v, tuple(sorted(seen[v]))) for v in order]


def decode_bytes(data: bytes) -> List[DecodedQR]:
    """Decode QR codes from the raw bytes of an image file. Returns [] if not an image."""
    arr = np.frombuffer(data, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)
    if img is None:
        return []
    return decode_array(img)


def classify_payload(payload: str) -> str:
    """What kind of thing is inside the QR? url | upi | phone | wifi | email | sms | other"""
    p = payload.strip()
    low = p.lower()
    if low.startswith(("http://", "https://")):
        return "url"
    if low.startswith("upi://"):
        return "upi"
    if low.startswith("tel:"):
        return "phone"
    if low.startswith("wifi:"):
        return "wifi"
    if low.startswith("mailto:"):
        return "email"
    if low.startswith(("sms:", "smsto:")):
        return "sms"
    return "other"
