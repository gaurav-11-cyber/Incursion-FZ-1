"""Turn a PDF into images so the QR decoder can read codes inside it. Offline only.

Preferred when installed (optional extra): PyMuPDF renders every page. Default: pypdf pulls out the images that
are embedded in the PDF (works for the usual "QR pasted into a PDF" case).
"""
from __future__ import annotations

import logging
from typing import List

from src.common.config import PDF_RENDER_DPI

log = logging.getLogger(__name__)


def is_pdf(data: bytes) -> bool:
    return data[:5] == b"%PDF-"


def pdf_to_images(data: bytes) -> List[bytes]:
    """Return PNG/JPEG bytes for each page (PyMuPDF) or each embedded image (pypdf)."""
    try:
        try:
            import pymupdf as fitz  # PyMuPDF (optional, AGPL-3.0), new import name
        except ImportError:
            import fitz  # older PyMuPDF releases

        images: List[bytes] = []
        with fitz.open(stream=data, filetype="pdf") as doc:
            for page in doc:
                pix = page.get_pixmap(dpi=PDF_RENDER_DPI)
                images.append(pix.tobytes("png"))
        return images
    except ImportError:
        log.info("PyMuPDF not installed; falling back to pypdf embedded-image extraction")
    except Exception as e:
        log.warning("PyMuPDF failed (%s); falling back to pypdf", e)

    try:
        import io
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(data))
        images = []
        for page in reader.pages:
            for img in page.images:
                images.append(img.data)
        return images
    except Exception as e:
        log.warning("Could not read PDF images: %s", e)
        return []
