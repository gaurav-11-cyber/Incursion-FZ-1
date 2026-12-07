"""Run the Phase 1 reader over every fixture:  python -m src.ingest"""
import json
import sys

from src.common.config import REPORTS_DIR
from src.common.defang import defang
from src.ingest.pipeline import ingest_folder
from src.ingest import qr_decoder


def main() -> int:
    print("QR decoders in use:", ", ".join(qr_decoder.available_decoders()))
    print("Network calls made: 0 (decoding is pixel work; shorteners use a local table)\n")
    rows, total = [], 0
    for msg, links, ms in ingest_folder():
        total += len(links)
        print(f"{msg.id}  to={msg.recipient}  label={msg.label}  ({ms:.0f} ms)")
        if not links:
            print("    (no links found)")
        for l in links:
            extra = ""
            if l.resolved_via == "mock_table":
                extra = f"  -> {defang(l.resolved_url)}"
            elif l.resolved_via == "unresolved":
                extra = "  (shortener, not in local table)"
            print(f"    [{l.source:10s}] [{l.payload_type:5s}] {l.defanged}{extra}")
        rows.append({"message": msg.to_dict(), "links": [l.to_dict() for l in links],
                     "ms": round(ms, 1)})
    REPORTS_DIR.mkdir(exist_ok=True)
    out = REPORTS_DIR / "phase1_ingest.json"
    out.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\n{len(rows)} messages, {total} links. Saved: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
