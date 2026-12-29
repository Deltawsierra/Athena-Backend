"""The versions this repository pins, read from its two requirement files by name and number.

Each library below had published flaws in the version pinned before. The number beside it is the
first release in which every one of those that has a cure is cured. A pin may move up and never
back below it."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from packaging.version import Version

ROOT = Path(__file__).resolve().parent.parent
CURED = {
    "brotli": "1.2.1", "certifi": "2026.10.18", "cryptography": "50.0.0", "django": "5.2.20",
    "djangorestframework": "3.18.2", "fonttools": "4.60.2", "idna": "3.15", "lxml": "6.1.0", "pillow": "13.0.0", "pyjwt": "2.15.0",
    "requests": "2.33.0", "signxml": "4.0.4", "sqlparse": "0.6.1", "urllib3": "2.8.0", "weasyprint": "70.0",
}
#: Nothing here imports these, and nothing that is pinned asks for them.
LEFT = {
    "aiohappyeyeballs", "aiohttp", "aiosignal", "attrs", "beautifulsoup4", "click", "frozenlist", "joblib",
    "multidict", "nltk", "optional-django", "pipeline", "propcache", "react", "regex", "scikit-learn", "scipy",
    "setuptools", "soupsieve", "tailwind", "threadpoolctl", "tqdm", "yarl",
}


def _lines(name: str) -> list[str]:
    lines = (line.split(" #")[0].strip() for line in (ROOT / name).read_text(encoding="utf-8").splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def _pins(name: str) -> dict[str, str]:
    found = (re.fullmatch(r"([A-Za-z0-9_.-]+)==([0-9][^\s;]*)", line) for line in _lines(name))
    return {re.sub(r"[-_.]+", "-", match[1]).lower(): match[2] for match in found if match}


@pytest.mark.parametrize("library", sorted(CURED))
def test_a_library_is_pinned_at_or_above_the_version_that_cures(library):
    production, light = _pins("requirements.txt"), _pins("requirements-dev.txt")
    assert Version(production[library]) >= Version(CURED[library]), production[library]
    if library in light:
        assert light[library] == production[library], "the tests run another version than production"


def test_the_two_files_pin_one_version_of_what_both_name():
    production, light = _pins("requirements.txt"), _pins("requirements-dev.txt")
    both = set(production) & set(light)
    assert {"django", "djangorestframework", "pyjwt", "requests", "cryptography"} <= both
    assert {name: light[name] for name in both} == {name: production[name] for name in both}


def test_production_names_a_version_of_everything_and_nothing_that_left():
    production = _pins("requirements.txt")
    others = [line for line in _lines("requirements.txt") if not re.fullmatch(r"[A-Za-z0-9_.-]+==[0-9]\S*", line)]
    # gunicorn has a version too, and does not run on Windows.
    assert [line.split()[0] for line in others] == ["gunicorn==26.2.0", "mythos-core"], others
    assert not LEFT & set(production)
