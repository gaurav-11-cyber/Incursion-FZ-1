import random

from src.classify import stress
from src.classify.benign_paths import benign_path
from src.classify.data import build_benign_urls


def test_paths_are_deterministic_and_varied():
    a = [benign_path(random.Random(3)) for _ in range(1)]
    b = [benign_path(random.Random(3)) for _ in range(1)]
    assert a == b
    rng = random.Random(11)
    paths = [benign_path(rng) for _ in range(2000)]
    assert len(set(paths)) > 1500
    assert any("?" in p for p in paths) and any(p.endswith(".pdf") for p in paths)
    assert max(p.count("/") for p in paths) >= 4


def test_builder_keeps_login_like_shapes_and_old_mode():
    domains = [f"site{i}.test" for i in range(600)]
    new = build_benign_urls(domains, 600, seed=1)
    old = build_benign_urls(domains, 600, seed=1, varied=False)
    assert new != old and len(new) == len(old) == 600
    assert any("/login" in u or "/signin" in u for u in new)
    assert build_benign_urls(domains, 600, seed=1) == new


def test_stress_file_is_text_links_only():
    urls = stress.load_urls()
    assert len(urls) >= 70 and all(u.startswith("http") for u in urls)
    assert len(set(urls)) == len(urls)
