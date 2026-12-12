"""Make `pip install -r requirements.txt` enough for a fresh clone. Safe to run more than once."""
from pathlib import Path

PATH = Path(__file__).resolve().parents[1] / "requirements.txt"
BEGIN, END = "# phase7:begin", "# phase7:end"
BODY = """# Needed to load the saved models. The version must match models/classifier_meta.json.
scikit-learn==1.9.1
joblib>=1.3
pandas>=2.0"""


def main() -> None:
    text = PATH.read_text(encoding="utf-8")
    block = f"{BEGIN}\n{BODY}\n{END}"
    if BEGIN in text and END in text:
        head, rest = text.split(BEGIN, 1)
        text = head + block + rest.split(END, 1)[1]
    else:
        text = text.rstrip("\n") + "\n\n" + block + "\n"
    PATH.write_text(text, encoding="utf-8")
    print("updated requirements.txt")


if __name__ == "__main__":
    main()
