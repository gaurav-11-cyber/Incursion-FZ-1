# Architecture (Phase 1 view)

```
message fixture (.json / .eml)
        |
   email_parser  ---> body text, HTML, attachment bytes
        |
   url_extractor ---> plain_text and html_href links
   pdf_reader    ---> PDF pages as images
   qr_decoder    ---> several decoders x several cleaned copies of each image, union of results
        |
   shortener     ---> local mock table only (never the network)
        |
   defang        ---> safe display string
        v
   list[ExtractedLink]
```

## Phase 1 extras added to ExtractedLink (both optional, with defaults)
- `payload_type`: url | upi | phone | wifi | email | sms | other
- `resolved_url`: destination from the local mock shortener table, else null

## QR decoding approach
Decoders: OpenCV `QRCodeDetector` (single and multi), OpenCV `QRCodeDetectorAruco`;
pyzbar and zxing-cpp are used automatically when installed.
Image copies tried: original with white border, upscaled (small images), Otsu threshold,
sharpened, sharpened plus threshold, and 90/180/270 degree rotations. Results are
combined and de-duplicated.
