"""Take in one downloaded OSV file that a person carried here.

    manage.py load_advisory_copy <file> --ecosystem PyPI --as <username>

The file is an ecosystem's ``all.zip``. It is read to its end within the reader's bounds, or
refused, and a refused one is recorded with why and leaves the copy in force as it was
(:mod:`assurance.advisories.holdings`). It is kept in the directory ``ATHENA_ADVISORY_DIR``
names. Nothing here sends a request.

``--fetched-at`` is when it was downloaded, where that was not now. The copy's age is counted
from that or from the newest change inside it, whichever is older. ``--accept-fewer`` takes a
file that holds far fewer records than the one in force, once somebody has looked at why.
"""

from __future__ import annotations

from datetime import UTC, datetime

from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError
from django.utils import timezone

from assurance.advisories import holdings, osv
from assurance.management.commands.raise_source_trust import _signed_in


def _instant(value: str | None) -> datetime:
    now = timezone.now()
    if value is None:
        return now
    try:
        read = datetime.fromisoformat(value)
    except ValueError:
        raise CommandError("refused, nothing was written: --fetched-at is not a day or an instant") from None
    read = read if read.tzinfo is not None else read.replace(tzinfo=UTC)
    if read > now:
        raise CommandError("refused, nothing was written: --fetched-at is after now")
    return read


class Command(BaseCommand):
    help = "Take in a downloaded OSV file for one ecosystem, as an admin whose password you type."

    def add_arguments(self, parser):
        parser.add_argument("path", help="The file: an ecosystem's all.zip.")
        parser.add_argument("--ecosystem", required=True, choices=tuple(osv.ECOSYSTEMS))
        parser.add_argument("--fetched-at", default=None, help="When it was downloaded (UTC unless it says). Default: now.")
        parser.add_argument("--accept-fewer", action="store_true", help="Take a file with far fewer records than before.")
        parser.add_argument("--as", dest="as_user", required=True, help="The admin who carried it in.")

    def handle(self, *args, **options):
        fetched_at = _instant(options["fetched_at"])
        try:
            holdings.directory()
            with open(options["path"], "rb") as handle:
                account = _signed_in((options["as_user"] or "").strip())
                if not account.is_admin:
                    raise CommandError("refused, nothing was written: only an admin takes in an advisory copy")
                row = holdings.keep(
                    handle,
                    options["ecosystem"],
                    fetched_at=fetched_at,
                    brought_by="person",
                    by_ref=f"user:{account.pk}",
                    accept_fewer=options["accept_fewer"],
                )
        except holdings.NoDirectory as refused:
            raise CommandError(f"refused, nothing was written: {refused}") from None
        except OSError as exc:
            raise CommandError(f"the file could not be read or kept ({exc.strerror}); nothing was recorded") from None
        except OperationalError:
            raise CommandError("the database was busy and nothing was recorded; run the command again") from None
        if row.state != row.WHOLE:
            raise CommandError(
                f"the copy was refused, and recorded as refused: {row.why}: {holdings.REFUSALS[row.why]}. "
                "The copy in force is as it was."
            )
        self.stdout.write(
            f"copy {row.uuid} for {row.ecosystem}: {row.records} record(s), newest change {row.newest_change:%Y-%m-%d}, "
            f"sha256 {row.sha256}"
        )
