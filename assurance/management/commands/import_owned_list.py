"""Record what a deployment is built from, from a list its owner's own tool printed.

    manage.py import_owned_list <file> --format npm --deployment <uuid> --place "agent host" --as <username>

``--formats`` prints the formats and, for each, the command a customer runs. The file is read
by :mod:`assurance.advisories.lists`: whole or not at all, with no path of the customer's
machine and no address in it kept. The newest list of a place is the one that is read against
the advisories (``read_owned_lists``), and the ones before it stay on record.

``--as`` names the admin the list is recorded under, whose password is typed at the terminal,
as ``raise_source_trust`` asks for it. A refusal names its code and records nothing.
"""

from __future__ import annotations

import uuid

from django.core.management.base import BaseCommand, CommandError
from django.db import OperationalError

from assurance.advisories import intake, lists, packing
from assurance.management.commands.raise_source_trust import _signed_in
from assurance.models import Deployment

COMMANDS = {
    "pip": "pip list --format=json",
    "npm": "npm ls --all --json",
    "dpkg": lists.DPKG_COMMAND,
    "rpm": lists.RPM_COMMAND,
    "cyclonedx": "a CycloneDX bill of materials, JSON",
    "spdx": "an SPDX 2 bill of materials, JSON",
}


class Command(BaseCommand):
    help = "Record a deployment's component list from a file, as an admin whose password you type."

    def add_arguments(self, parser):
        parser.add_argument("path", nargs="?", help="The file that holds the list.")
        parser.add_argument("--formats", action="store_true", help="Print the formats and what prints each, and stop.")
        parser.add_argument("--format", dest="form", choices=lists.FORMATS)
        parser.add_argument("--deployment", help="The deployment's uuid.")
        parser.add_argument("--place", help='What the list is of, on one line: "agent host", "gateway image".')
        parser.add_argument("--distribution", help="For dpkg and rpm: whose packages they are (debian, ubuntu, redhat).")
        parser.add_argument(
            "--whole", choices=("yes", "no"), help="Whether the list is all there is in that place. Left out: not said."
        )
        parser.add_argument("--as", dest="as_user", help="The admin the list is recorded under.")

    def handle(self, *args, **options):
        if options["formats"]:
            for form, command in COMMANDS.items():
                self.stdout.write(f"{form}: {command}")
            return
        for name in ("path", "form", "deployment", "place", "as_user"):
            if not (options[name] or "").strip():
                raise CommandError("refused, nothing was written: a file, --format, --deployment, --place and --as are needed")
        try:
            wanted = uuid.UUID(options["deployment"])
        except ValueError:
            raise CommandError("refused, nothing was written: --deployment is not a uuid") from None
        try:
            with open(options["path"], "rb") as handle:
                raw = handle.read(lists.MAX_BYTES + 1)
        except OSError as exc:
            raise CommandError(f"the file could not be read ({exc.strerror}); nothing was written") from None
        account = _signed_in(options["as_user"].strip())
        if not account.is_admin:
            raise CommandError("refused, nothing was written: only an admin records a component list")
        deployment = Deployment.objects.filter(uuid=wanted).first()
        if deployment is None:
            raise CommandError("refused, nothing was written: there is no such deployment")
        try:
            row = intake.record(
                raw,
                options["form"],
                deployment=deployment,
                place=options["place"],
                by_ref=f"user:{account.pk}",
                whole=options["whole"] or "not_said",
                distribution=options["distribution"],
            )
        except lists.ListRefused as refused:
            raise CommandError(f"refused, nothing was written: {refused.code}: {refused}") from None
        except packing.TooLarge:
            raise CommandError("refused, nothing was written: the list is more than one record holds") from None
        except intake.PlaceRefused as refused:
            raise CommandError(f"refused, nothing was written: {refused}") from None
        except OperationalError:
            raise CommandError("the database was busy and nothing was written; run the command again") from None
        self.stdout.write(
            f"recorded list {row.uuid}: {row.total} component(s), {row.unread} row(s) that could not be read, "
            f"{row.passed_over} passed over as not installed or no component"
        )
        guessed = sum(1 for one in row.components() if one["id_basis"] != "exact")
        if guessed:
            self.stdout.write(f"{guessed} of them are not known to be the public package of that name; ask about those")
