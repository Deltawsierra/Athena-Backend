"""A retest check serves the engine's shared word beside its verdict, and says "finding closed
on retest" only where the engine did.

``closed`` alone says that the retest did not report the finding again. Whether ordinary work
still succeeded is the other half, and it is said in ``scan_verdict`` or not at all.
"""

import pytest
from mythos_core import scan_verdict as words

from assurance.models import RetestCheck
from assurance.repair_states import _retest
from assurance.retest_checks import scan_verdict_of
from assurance.serializers import RetestCheckSerializer


def _check(verdict, said=None):
    raw = {"verdict": verdict} | ({} if said is None else {"scan_verdict": said})
    return RetestCheck(engine_run_id="r1", twin_id=1, twin_run_id="s1", verdict=verdict, verdict_known=True, raw=raw)


def _said(answer, work):
    return words.of_retest(answer, looked=True, ordinary_work=work)


def test_ordinary_work_that_was_not_checked_reads_audit_incomplete_beside_closed():
    check = _check("closed", _said("not_reported_again", "not_checked"))
    served = RetestCheckSerializer(check).data
    assert served["verdict"] == "closed"
    assert served["scan_verdict"] == _retest(check)["scan_verdict"] == {
        "word": "audit_incomplete", "label": "Audit incomplete",
        "causes": [{"cause": "ordinary_work_not_checked", "says": words.CAUSES["ordinary_work_not_checked"]}],
    }


@pytest.mark.parametrize(("verdict", "said", "word"), [
    ("closed", _said("not_reported_again", "succeeded"), "finding_closed_on_retest"),
    ("closed", None, None),  # the engine did not say it then
    ("closed", {"word": "no_finding_in_checks_run"}, "audit_incomplete"),  # no word of a retest
    ("closed", ["finding_closed_on_retest"], "audit_incomplete"),
    ("still_open", {"word": "finding_closed_on_retest"}, "finding_open"),
    ("inconclusive", {"word": "finding_closed_on_retest"}, "audit_incomplete"),
])
def test_no_word_says_more_than_the_verdict_beside_it(verdict, said, word):
    read = scan_verdict_of(_check(verdict, said))
    assert (None if read is None else read["word"]) == word
