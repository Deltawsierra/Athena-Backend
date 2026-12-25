"""Shows the operator's limits on costly work and what was taken from them.

One line for each limit of this service and each it is counted for: what is taken in the span
that counts now, of how much, and how often work was served although it went over. Read this
before the limits are enforced (``ATHENA_LIMITS_ENFORCE=1``): what is over now would be refused
then. It changes nothing but the rows of spans that count no more, which it removes.
"""

import os
import time

from django.core.management.base import BaseCommand, CommandError

from safety import work_limits
from safety.models import WorkTaken


class Command(BaseCommand):
    help = "Shows the limits on costly work, what was taken, and how often it went over."

    def handle(self, *args, **options):
        try:
            limits = work_limits.LimitsFile().limits()
        except work_limits.LimitsFileError as exc:
            raise CommandError(f"The limits file gives no limits: {exc}") from None
        if not limits:
            self.stdout.write("No limit on costly work of this service is set.")
            return
        enforced = os.environ.get(work_limits.ENFORCE_ENV, "").strip() == "1"
        self.stdout.write("Enforced." if enforced else "Watching only: nothing is refused.")
        now = time.time()
        WorkTaken.objects.filter(until__lt=int(now)).delete()
        for limit in limits:
            window = int(now // limit.window_s)
            counted = {}
            for row in WorkTaken.objects.filter(limit=limit.id, window__in=(window - 1, window)):
                if row.key == work_limits._key(limit, row.who):
                    taken, over = counted.get(row.who, (0, 0))
                    counted[row.who] = (taken + row.taken, over + row.over)
            if not counted:
                self.stdout.write(f"{limit.id}: nothing taken of {limit.most} {limit.unit}")
            for who, (taken, over) in sorted(counted.items()):
                self.stdout.write(
                    f"{limit.id}, {who}: {taken} of {limit.most} {limit.unit} in {limit.window_s} s"
                    + (f", went over {over} time(s)" if over else "")
                )
