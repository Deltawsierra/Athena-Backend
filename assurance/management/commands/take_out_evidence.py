"""Take out everything this service holds about one customer, in an open form.

    manage.py take_out_evidence --engagement <id> [--engagement <id>] [--system <uuid>] --out <new file.zip>

It writes one zip, readable by its owner alone, and never over a file that is there: a line
of JSON for each record, the report files, the signed papers as they were signed, a manifest
with the digest of every file, and ``check_evidence.py``, with which the customer checks all
of it on a machine that has Python and none of our services. It only reads the record.

It prints the digest of the manifest. Give that number to the customer another way than the
file: it is what shows that the evidence is the one that was made here.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError

from assurance.customer_data.evidence import take_out
from assurance.customer_data.holdings import CustomerDataRefused, find

from .customer_holdings import named


class Command(BaseCommand):
    help = "Write everything held about one customer to a zip that can be checked without this service."

    def add_arguments(self, parser):
        named(parser)
        parser.add_argument("--out", required=True, help="A new file, whose folder is there.")

    def handle(self, *args, **options):
        try:
            made = take_out(find(options["engagement"], options["system"]), options["out"])
        except CustomerDataRefused as refused:
            raise CommandError(f"refused, nothing was written: {refused}") from None
        except FileExistsError:
            raise CommandError("nothing was written: a file of that name is there. Name a new one") from None
        except OSError as exc:
            raise CommandError(f"nothing is left of it: the file could not be written ({type(exc).__name__})") from None
        records = sum(table["rows"] for table in made["tables"])
        self.stdout.write(f"{records} records, {len(made['files'])} files, {len(made['signed_papers'])} signed papers")
        for name in made["not_readable"]:
            self.stdout.write(f"not in it, because the file could not be read: {name}")
        self.stdout.write(f"digest of the manifest: {made['digest']}")
        self.stdout.write("The customer checks it with: python check_evidence.py FILE.zip --digest THAT_NUMBER")
