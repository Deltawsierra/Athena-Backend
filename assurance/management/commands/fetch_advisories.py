"""Fetch the public advisory files and take them in, from a schedule.

    manage.py fetch_advisories [PyPI npm Go crates.io]

Off as delivered: it sends nothing unless ``ATHENA_ADVISORY_FETCH`` is ``on``. It asks one
address for the whole file of each ecosystem named, every one that is read where none is, and
names no component to anybody (:mod:`assurance.advisories.fetch`). Run it once a day, and
``read_owned_lists`` after it. It exits non-zero when a file did not arrive or was refused; the
copy in force is then as it was.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError

from assurance.advisories import fetch, holdings, osv


class Command(BaseCommand):
    help = "Fetch the public advisory files (off unless ATHENA_ADVISORY_FETCH is on) and take them in."

    def add_arguments(self, parser):
        parser.add_argument("ecosystems", nargs="*", metavar="ECOSYSTEM", help=f"any of {', '.join(osv.ECOSYSTEMS)}")

    def handle(self, *args, **options):
        asked = list(dict.fromkeys(options["ecosystems"])) or list(osv.ECOSYSTEMS)
        if any(one not in osv.ECOSYSTEMS for one in asked):
            raise CommandError(f"nothing was sent: an ecosystem is one of {', '.join(osv.ECOSYSTEMS)}")
        refused = []
        try:
            for row in fetch.fetch(asked):
                if row.state == row.WHOLE:
                    self.stdout.write(
                        f"{row.ecosystem}: {row.records} record(s), newest change {row.newest_change:%Y-%m-%d}, "
                        f"sha256 {row.sha256}"
                    )
                else:
                    refused.append(row.ecosystem)
                    self.stdout.write(f"{row.ecosystem}: refused, {row.why}: {holdings.REFUSALS[row.why]}")
        except (fetch.SwitchedOff, holdings.NoDirectory) as said:
            raise CommandError(str(said)) from None
        except OSError as exc:
            raise CommandError(f"a file could not be kept ({exc.strerror}); the copies in force are as they were") from None
        except OperationalError:
            raise CommandError("the database was busy; run the command again") from None
        if refused:
            raise CommandError(f"{len(refused)} file(s) not taken in: {', '.join(refused)}. The copies in force are as they were.")
