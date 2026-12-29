"""Fetch what the other side of every pair has handed over, once, and end
(:mod:`assurance.handovers.fetch`). For a timer of the operator, about every five minutes. Exit 0 when
every pair was read or no pair is named, 1 when one was not.

After :data:`assurance.handovers.fetch.LONGEST_S` the process ends wherever it is. What it had not
written by then is not there, and the next run reads it."""

import os
import signal
import sys

from django.core.management.base import BaseCommand

from assurance.handovers.fetch import LONGEST_S, AlreadyFetching, fetch
from assurance.handovers.pairs import NoPairs, PairsNotRead


def _time_is_up(*_):
    os.write(2, b"not read: the time was up\n")
    os._exit(1)


class Command(BaseCommand):
    help = "Fetch what the other side of every pair has handed over."

    def handle(self, *args, **options):
        signal.signal(signal.SIGALRM, _time_is_up)
        signal.setitimer(signal.ITIMER_REAL, LONGEST_S)
        try:
            done = fetch()
        except (AlreadyFetching, NoPairs) as exc:
            self.stdout.write(f"nothing was done: {exc or 'another run is still fetching'}")
            return
        except PairsNotRead as exc:
            self.stderr.write(f"nothing was read: {exc}")
            sys.exit(1)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        self.stdout.write(
            f"took in {done.taken} documents and {done.results} signed results, refused {done.refused}, "
            f"wrote {done.drafted} drafts")
        for one in done.not_done:
            self.stderr.write(f"not read: {one}")
        if done.not_done:
            sys.exit(1)
