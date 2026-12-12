from src.classify import multilingual as ml
from src.classify.multilingual_samples import HELDOUT, TRAIN


def _texts(split):
    return [t for kinds in split.values() for texts in kinds.values() for t in texts]


def test_heldout_is_separate_from_training():
    assert not set(_texts(TRAIN)) & set(_texts(HELDOUT))


def test_samples_carry_no_links_or_addresses():
    for text in _texts(TRAIN) + _texts(HELDOUT):
        assert "http" not in text.lower() and "@" not in text and "www." not in text


def test_vowel_signs_stay_inside_ngrams():
    analyze = ml.get_model().named_steps["tfidf"].build_analyzer()
    assert " खाता" in analyze("खाता")


def test_language_routing():
    assert ml.is_devanagari("आपका खाता बंद होगा, QR स्कैन करें")
    assert not ml.is_devanagari("Please verify your account today")
    assert not ml.is_devanagari("")


def test_scores_are_deterministic_and_ordered():
    phish = "तुरंत QR स्कैन करके अपना खाता सत्यापित करें"
    benign = "कल सुबह टीम की बैठक है"
    assert ml.score_text(phish) == ml.score_text(phish)
    assert ml.score_text(phish) > ml.score_text(benign)


def test_contributions_return_words_from_the_message():
    text = "आपका खाता बंद कर दिया जाएगा, तुरंत सत्यापन करें"
    words = [w for w, _ in ml.word_contributions(text)]
    assert words and all(w in text for w in words)


def test_report_covers_both_languages():
    report = ml.evaluate()
    assert set(report["languages"]) == {"hi", "mr"}
    for row in report["languages"].values():
        assert row["tp"] + row["fp"] + row["fn"] + row["tn"] == row["n"]
