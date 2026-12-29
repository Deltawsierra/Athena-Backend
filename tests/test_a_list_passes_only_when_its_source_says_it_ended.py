"""A posture check passes only on a list that ended by the source's own word.

A source that said nothing of the end of its list, and an empty list from an account that
may not see the entries, both read as a pass. Now each reads unknown and says why, a field
that is not there, not readable and not asked for are three words, and a source whose read
was cut must be read anew until one whole read of it has succeeded. SYNTHETIC.
"""

from __future__ import annotations

import pytest
from rest_framework.test import APIClient

from assurance.models import PostureBinding
from assurance.views import DeploymentViewSet
from tests.test_assurance_posture_wiring import _cloud_binding, _put_config, deployment, with_key  # noqa: F401
from tests.test_a_posture_answer_that_is_part_of_the_whole_never_passes import WHOLE, _Answer, _read

pytestmark = pytest.mark.django_db
ENDPOINTS = "cloud_public_exposure"
CLEAN = {"principals": [{"name": "svc", "wildcard_actions": False, "admin": False}]}


def _exposure(answer):
    return _read("cloud", "public_exposure", answer)[0][ENDPOINTS]


def test_silence_about_the_end_and_an_empty_list_nobody_vouches_for_do_not_pass():
    silent = _read("cloud", "iam", _Answer(CLEAN))[0]["cloud_iam_wildcard"]
    assert silent["status"] == "unknown" and "did not say whether its list ended" in silent["detail"]
    assert _read("cloud", "iam", _Answer({**CLEAN, "complete": True}))[0]["cloud_iam_wildcard"]["status"] == "pass"

    empty = _exposure(_Answer({"public_endpoints": [], "complete": True}))
    assert empty["status"] == "unknown" and "may see what would be in it" in empty["detail"]
    shown = _exposure(_Answer({"public_endpoints": [], "complete": True, "field_access": "readable"}))
    assert shown["status"] == "pass"


def test_not_there_not_readable_and_not_asked_are_three_words():
    said = {
        "not_there": _Answer({"complete": True}),
        "not_readable": _Answer({}, status_code=403),
        "not_asked": _Answer({"complete": True, "field_access": {"public_endpoints": "not_asked"}}),
        "not_read": _Answer({}, status_code=404),
    }
    for word, answer in said.items():
        finding = _exposure(answer)
        assert (finding["field_state"], finding["status"]) == (word, "unknown")
    rows = [{"name": "a", "admin": False}, {"name": "b", "admin": False, "field_access": {"wildcard_actions": "not_readable"}}]
    detail = _read("cloud", "iam", _Answer({"principals": rows, "complete": True}))[0]["cloud_iam_wildcard"]["detail"]
    assert "1 of 2 rows did not hold the field" in detail and "1 of 2 rows held a field this account may not read" in detail


def test_a_source_with_ever_new_marks_and_the_same_rows_is_not_gone_round():
    findings, fetcher = _read("cloud", "iam", always=lambda n: _Answer({**CLEAN, "NextToken": f"t-{n}"}))
    assert findings["cloud_iam_wildcard"]["status"] == "unknown"
    assert [resource for resource, _ in fetcher.asked].count("iam") == 2


@with_key
def test_a_source_whose_read_was_cut_must_be_read_anew_until_a_whole_read(deployment, monkeypatch):  # noqa: F811
    binding = _cloud_binding(deployment)
    client = APIClient()
    client.force_authenticate(deployment.owner)
    base = f"/api/assurance/deployments/{deployment.uuid}"
    whole = {**WHOLE["cloud"]["storage"], "complete": True}

    class Source:
        storage = _Answer(whole)

        def fetch(self, resource, *, params=None):
            return self.storage if resource == "storage" else _Answer({**WHOLE["cloud"][resource], "complete": True})

    monkeypatch.setattr(DeploymentViewSet, "_posture_fetcher_for", lambda self, _binding: Source())

    def read(answer):
        Source.storage = answer
        report = client.get(f"{base}/cloud-posture/").json()
        return next(row for row in report["reading"] if row["resource"] == "storage")

    def listed():
        return next(d for d in client.get(f"{base}/posture/").json()["domains"] if d["name"] == "cloud")["reading"]

    assert listed()["standing_words"] == "how much was read is not known"
    assert read(_Answer(whole))["standing"] == "whole" and listed()["standing"] == "whole"
    cut = read(_Answer({**whole, "complete": False}))
    assert cut["standing"] == "must_be_read_anew" and cut["read_anew_since"]
    silent = read(_Answer(WHOLE["cloud"]["storage"]))
    assert (silent["standing"], silent["read_anew_since"]) == ("must_be_read_anew", cut["read_anew_since"])
    # Another credential opens no gap of its own and closes none.
    _put_config(deployment.owner, deployment, "cloud", {"secret": "another"})  # pragma: allowlist secret
    assert listed()["standing"] == "must_be_read_anew"
    assert read(_Answer(whole))["standing"] == "whole" and listed()["standing"] == "whole"
    assert "assets" not in str(PostureBinding.objects.get(pk=binding.pk).last_read)
