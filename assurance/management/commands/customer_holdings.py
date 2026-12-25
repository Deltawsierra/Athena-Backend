"""What this service holds about one customer: kinds, counts and what would happen to each.

    manage.py customer_holdings --engagement <id> [--engagement <id>] [--system <uuid>] [--json]

It only reads. A customer is what is named: permissions to test by id, systems by uuid. It
prints counts, run ids and fixed sentences, never a name, a host or a finding. ``--json``
prints the same as one JSON object.
"""

from __future__ import annotations

import json

from django.core.management.base import BaseCommand, CommandError

from assurance.customer_data.holdings import (
    CustomerDataRefused,
    counted,
    engine_runs,
    find,
    in_the_way,
    others_with_a_host_of,
)


def named(parser) -> None:
    parser.add_argument("--engagement", type=int, action="append", default=[], help="A permission to test, by its id.")
    parser.add_argument("--system", action="append", default=[], help="A system, by its uuid.")


def lines_of(kinds: list[dict]) -> list[str]:
    said = []
    for line in kinds:
        if not line.get("rows") and not line.get("say_a_name_or_host"):
            continue
        text = f"  {line['kind']}: "
        text += f"{line['rows']} ({line['does']})" if "rows" in line else f"({line['does']})"
        if line.get("say_a_name_or_host"):
            text += f"; {line['say_a_name_or_host']} rows hold a name or a host of the customer's"
        said.append(text)
    return said


class Command(BaseCommand):
    help = "Count what this service holds about one customer, named by permission or system. Only reads."

    def add_arguments(self, parser):
        named(parser)
        parser.add_argument("--json", action="store_true", help="Print one JSON object.")

    def handle(self, *args, **options):
        try:
            customer = find(options["engagement"], options["system"])
        except CustomerDataRefused as refused:
            raise CommandError(str(refused)) from None
        held = {
            "named": customer.named, "kinds": counted(customer), "engine_runs": engine_runs(customer),
            "in_the_way_of_a_removal": in_the_way(customer),
            "other_permissions_with_a_host_of_theirs": others_with_a_host_of(customer),
        }
        if options["json"]:
            self.stdout.write(json.dumps(held, indent=2))
            return
        self.stdout.write(f"permissions {customer.named['engagements']}, systems {customer.named['systems']}")
        for line in lines_of(held["kinds"]) or ["  nothing"]:
            self.stdout.write(line)
        self.stdout.write(f"  runs the engines know: {len(held['engine_runs'])}")
        for sentence in held["in_the_way_of_a_removal"]:
            self.stdout.write(f"in the way of a removal: {sentence}")
        if held["other_permissions_with_a_host_of_theirs"]:
            self.stdout.write(
                f"permissions not named that list a host of theirs: {held['other_permissions_with_a_host_of_theirs']}"
            )
