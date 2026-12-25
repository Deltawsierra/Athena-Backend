"""Read every deployment's newest component lists against the advisory copies held.

    manage.py read_owned_lists

Run it after a list or a copy came in, and on a schedule: a reading says what was known when
it was made. It records one reading for each list (:mod:`assurance.advisories.readings`),
sends nothing, and changes no finding, claim or decision. Ended part way, it leaves the
readings it made, and each is whole.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError
from django.utils import timezone

from assurance.advisories import holdings


class Command(BaseCommand):
    help = "Read each deployment's newest component lists against the advisory copies held, and record what they say."

    def handle(self, *args, **options):
        # The core's rule loads when it is used, and not when a command is looked up.
        from assurance.advisories import readings

        try:
            holdings.directory()
        except holdings.NoDirectory as refused:
            raise CommandError(f"nothing was read: {refused}") from None
        made, unmade = 0, []
        try:
            for held, row in readings.read_lists(as_of=timezone.now()):
                if row is None:
                    unmade.append(str(held.uuid))
                    continue
                made += 1
                said = ", ".join(f"{answer} {count}" for answer, count in row.counts.items() if count)
                self.stdout.write(f"reading {row.uuid} of list {held.uuid}: {said or 'no component'}")
        except OperationalError:
            raise CommandError(f"the database was busy after {made} reading(s); run the command again") from None
        self.stdout.write(f"{made} list(s) read")
        if unmade:
            raise CommandError(
                f"{len(unmade)} list(s) have no new reading, because more is said of them than one record holds: "
                f"{', '.join(unmade)}. Send each in parts, one place for each."
            )
