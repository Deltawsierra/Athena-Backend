"""A body longer than this service is told to take is refused, whatever kind of body it is, and
one whose declared charset is none of text is a bad request and no error."""

from __future__ import annotations

import io

import pytest
from django.test import override_settings
from rest_framework.exceptions import ParseError
from rest_framework.test import APIClient

from assurance import legal_api
from assurance.economics import api as economics_api

SIGN_IN = "/api/token/"


@pytest.mark.django_db
@pytest.mark.parametrize("kind, said", [
    ("application/json", b'{"username": "nobody", "password": "x", "note": "%s"}'),
    ("application/x-www-form-urlencoded", b"username=nobody&password=x&note=%s"),
], ids=["json", "a form"])
def test_a_body_past_the_limit_is_refused_and_one_within_it_is_read(kind, said):
    with override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=10_000):
        within = APIClient().generic("POST", SIGN_IN, said % (b"a" * 5_000), content_type=kind)
        past = APIClient().generic("POST", SIGN_IN, said % (b"a" * 20_000), content_type=kind)
    assert within.status_code == 401
    assert past.status_code in (400, 413), past.status_code


@pytest.mark.parametrize("parser", [economics_api.StrictJSONParser, legal_api.StrictJSONParser], ids=["exposure", "obligations"])
def test_a_charset_that_is_none_of_text_is_a_bad_request(parser):
    with pytest.raises(ParseError):
        parser().parse(io.BytesIO(b"{}"), "application/json", {"encoding": "rot13"})
