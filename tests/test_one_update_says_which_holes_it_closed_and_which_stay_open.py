"""One update, several holes (``assurance.advisories.updates``): for a part whose version changed,
each advisory that affected it reads closed, open or not known, and a hole is closed only by a
newer reading that says so.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from assurance.advisories import readings
from assurance.advisories.updates import updates
from tests import test_a_component_list_and_an_advisory_copy_are_kept_as_they_came as kept
from tests.test_a_component_list_and_an_advisory_copy_are_kept_as_they_came import _keep, _list
from tests.test_an_advisory_copy_is_read_within_its_bounds_or_refused import _affected
from tests.test_an_ai_stack_is_told_from_what_is_on_record import _recent

pytestmark = pytest.mark.django_db
deployment, folder, typed = kept.deployment, kept.folder, kept.typed


def _hole(name, fixed):
    return _recent(id=name, aliases=[], affected=[_affected(name="litellm", events=[("introduced", "0"), ("fixed", fixed)])])


def test_an_update_that_closes_one_hole_says_which_three_stay_open(folder, deployment):
    now = timezone.now()
    _keep([_hole("MADEUP-1", "2.0"), *(_hole(f"MADEUP-{n}", "9.0") for n in (2, 3, 4))], fetched_at=now)
    _list(deployment, [("litellm", "1.0"), ("kelp", "1.0")])
    list(readings.read_lists(as_of=now))
    assert updates(deployment, now=now)["places"] == [], "one list says nothing of an update"
    _list(deployment, [("litellm", "2.0"), ("kelp", "1.0")])

    [place] = updates(deployment, now=now)["places"]
    assert place["counts"] == {"closed": 0, "open": 0, "not_known": 4, "new": 0}, "nobody has read the newer list yet"
    list(readings.read_lists(as_of=now))
    [place] = updates(deployment, now=now)["places"]
    [part] = place["parts"]
    assert (part["name"], part["from"], part["to"]) == ("litellm", "1.0", "2.0")
    assert [one["advisory_ids"] for one in part["closed"]] == [["MADEUP-1"]]
    assert sorted(one["advisory_ids"][0] for one in part["open"]) == ["MADEUP-2", "MADEUP-3", "MADEUP-4"]
    # An old reading can still say that a hole is open. It closes none.
    [place] = updates(deployment, now=now + timedelta(days=30))["places"]
    assert place["counts"] == {"closed": 0, "open": 3, "not_known": 1, "new": 0}
