"""Print the promised fixes that are overdue, and those whose day to look again has come.

    manage.py list_due_promises

One line for each: the promise, its deployment, how it stands and since when. It exits
non-zero while any is overdue, so that a scheduler says so. It names no product, sends no
mail and no request, and writes nothing (:mod:`assurance.advisories.watch`).
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from assurance.advisories import watch


class Command(BaseCommand):
    help = "Print the promised fixes that are overdue or due a look; exits non-zero while any is overdue."

    def handle(self, *args, **options):
        overdue = 0
        for row, reading in watch.due(timezone.now()):
            line = f"promise {row.uuid} of deployment {row.deployment.uuid}: {reading['state']}"
            if reading["state"] == watch.OVERDUE:
                overdue += 1
                line += f" by {reading['days_overdue']} day(s), promised for {reading['present_date']}"
                if reading["nobody_looked_since"]:
                    line += ", and nobody has looked since"
            else:
                line += f", since {reading['look_again_on']}"
            self.stdout.write(line)
        self.stdout.write(f"{overdue} promise(s) overdue")
        if overdue:
            raise CommandError(f"{overdue} promised fix(es) are overdue")
