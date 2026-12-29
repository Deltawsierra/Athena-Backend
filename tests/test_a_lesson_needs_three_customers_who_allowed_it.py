"""A lesson takes three customers whose contract allows it, and none of them outweighs the others."""

from datetime import timedelta

import pytest
from django.utils import timezone
from mythos_core import handover as ho

from assurance.handovers import lessons
from assurance.handovers.models import Piece
from tests.what_was_tried import HELD, SPOT, THROUGH, clock, tried

pytestmark = pytest.mark.django_db
__all__ = ["clock", "tried"]


def test_three_customers_with_a_yes_and_from_the_next_month_on(tried, clock):
    tried.add("northwind", "contoso", "fabrikam")
    # A second system of a customer is no second customer.
    tried.add("contoso-two", tenant="contoso-test")
    for name in tried.of:
        tried.tries(name, THROUGH, HELD)
    assert Piece.objects.count() == 8 and tried.make("northwind") == 0
    clock.days = 35
    assert lessons.read().lessons() == ()  # nobody allowed it: also not for what was there before
    tried.allow("northwind", "contoso")
    clock.days = 70
    assert len(lessons.read().tries) == 6 and lessons.read().lessons() == ()  # two give none
    tried.allow("fabrikam")
    assert lessons.read().lessons() == ()  # it counts with whatever else the month brings
    clock.days = 105
    (lesson,) = lessons.read().lessons()
    assert (lesson.name, lesson.tries, lesson.worked, lesson.customers) == ("permission", 5, 3, 3)


def test_one_customer_with_500_tries_does_not_outweigh_four_with_5():
    now = timezone.now()

    def tries(name, number, worked):
        piece = ho.Piece(name, *SPOT.values(), "tool_narrowed", worked)
        return [lessons.Try(now - timedelta(days=60, minutes=n), piece, now) for n in range(number)]

    small = [one for name in "abcd" for one in tries(name, 5, False)]
    (alone,) = lessons.Learned(now, tuple(small)).lessons()
    (both,) = lessons.Learned(now, (*small, *tries("large", 500, True))).lessons()
    # Told in steps, and never as "none of them" or "all of them".
    assert (alone.tries, alone.worked, alone.customers) == (20, 4, 3)
    assert (both.tries, both.customers) == (20, 5) and both.worked / both.tries <= 0.6
    few = [*tries("a", 1, True), *tries("b", 1, True), *tries("large", 500, True)]
    assert lessons.Learned(now, tuple(few)).lessons() == ()
