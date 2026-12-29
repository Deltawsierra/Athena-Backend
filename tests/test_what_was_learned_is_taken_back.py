"""A yes taken back, a customer removed, a key withdrawn and a lesson held are out at the next reading."""

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from assurance.customer_data import removal
from assurance.customer_data.catalogue import BY_LABEL
from assurance.handovers import lessons
from assurance.handovers.models import Allowed, Piece
from tests.the_other_side import client
from tests.what_was_tried import HELD, SPOT, THROUGH, clock, tried

pytestmark = pytest.mark.django_db
__all__ = ["clock", "tried"]
NAMES = ("northwind", "contoso", "fabrikam", "litware")


@pytest.fixture
def learned(tried, clock):
    tried.add(*NAMES)
    for name in NAMES:
        tried.tries(name, THROUGH, HELD)
        tried.allow(name)
    clock.days = 35
    assert len(lessons.read().lessons()) == 1
    return tried


def test_a_yes_taken_back_and_nobody_reads_the_difference(learned, clock):
    lessons.take_back(learned.of["northwind"].deployment, 1)
    now = lessons.read()
    # Not three customers' lesson beside yesterday's of four: none, for anybody, until the month ends.
    assert (now.lessons(), now.until) == ((), lessons.next_month(lessons._now()))
    learned.allow("northwind")
    assert lessons.read().lessons() == ()
    lessons.take_back(learned.of["northwind"].deployment, 1)
    clock.days = 70
    counted = lessons.read()
    assert len(counted.lessons()) == 1
    assert {one.piece.customer for one in counted.tries} == {"contoso-test", "fabrikam-test", "litware-test"}


def test_a_removed_customers_pieces_are_gone(learned, clock, django_user_model):
    for label in ("handovers.Piece", "handovers.Allowed"):
        assert (BY_LABEL[label].does, BY_LABEL[label].reach) == ("remove", "deployment")
    northwind = learned.of["northwind"]
    for one in (northwind.engagement, northwind.scan):
        one.status = "completed"
        one.save()
    ada, bea = (django_user_model.objects.create_user(name, password=None, role="admin") for name in ("ada", "bea"))
    order = removal.ask([northwind.engagement.pk], [str(northwind.deployment.uuid)], "contract_ended", by=ada)
    removal.approve(order, by=bea)
    removal.carry_out(order, by=bea)
    assert Piece.objects.count() == 6 and Allowed.objects.count() == 3
    clock.days = 0
    assert lessons.read().why  # silent for the rest of the month in which it was removed
    clock.days = 70
    assert len(lessons.read().lessons()) == 1 and len(lessons.read().tries) == 6


def test_a_withdrawn_key_counts_no_more(learned):
    learned.trust(Ed25519PrivateKey.generate())
    assert lessons.read().tries == ()
    learned.trust()
    assert len(lessons.read().tries) == 8


def test_a_lesson_is_held_with_a_reason_and_counted_again(learned, django_user_model):
    ada = client(django_user_model.objects.create_user("ada", password=None, role="admin"))
    words = {**SPOT, "name": "permission"}

    def post(where, code=201, **body):
        said = ada.post(f"/api/handovers/learned/{where}/", body, format="json")
        assert said.status_code == code, said.content
        return said.json()

    assert len(ada.get("/api/handovers/learned/").json()["lessons"]) == 1
    post("hold", 422, reason=" ", **words)
    post("hold", 422, reason="no such one", **{**words, "name": "example"})
    held = post("hold", reason="two of the scans were of a test system", **words)
    assert held["lessons"] == [] and held["held"][0]["by"] == "ada"
    post("hold", 409, reason="again", **words)
    assert len(post("count-again", reason="looked at", **words)["lessons"]) == 1
    assert post("hold", reason="all of them")["all_held"] is True
    assert lessons.read().lessons() == ()
