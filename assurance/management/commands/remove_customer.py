"""Take one customer out of this service: asked by one administrator, approved by another.

    manage.py remove_customer ask --engagement <id> [--system <uuid>] --reason <why> --as <username>
    manage.py remove_customer approve <order uuid> --as <username>
    manage.py remove_customer run <order uuid> --as <username>
    manage.py remove_customer withdraw <order uuid> --as <username>
    manage.py remove_customer show <order uuid>

``ask`` and ``approve`` remove nothing. ``approve`` is refused to the one who asked, and
``run`` to anyone but those two. The account's password is typed at the terminal and read
from nowhere else, as ``raise_source_trust`` does it. An order lapses after seven days.

``run`` refuses while a scan of the customer may still run, while a Stop is still owed, or
while a permission to test is open, and says what to end first. It removes a few rows at a
time and holds nothing between two, so a stop never waits for it. Ctrl+C ends it after the
rows in hand; the same order goes on when ``run`` is given again. At its end it prints the
list of what was removed, what stays without its content, what could not be read, and what is
kept and why. ``show`` prints it again. It is in this service alone: the list names the run
ids that the engines keep their own records under.
"""

from __future__ import annotations

import json
import uuid

from django.core.management.base import BaseCommand, CommandError
from django.db import IntegrityError, OperationalError

from assurance.customer_data import removal
from assurance.customer_data.holdings import CustomerDataRefused, counted, find
from assurance.customer_data.models import CustomerRemovalOrder

from .customer_holdings import lines_of, named

ACTIONS = ("ask", "approve", "run", "withdraw", "show")


def _order(value: str | None) -> CustomerRemovalOrder:
    try:
        found = CustomerRemovalOrder.objects.filter(uuid=uuid.UUID(str(value))).first()
    except ValueError:
        raise CommandError(f"{value!r} is not an order's uuid") from None
    if found is None:
        raise CommandError(f"no order {value}")
    return found


class Command(BaseCommand):
    help = "Remove what this service holds about one customer, on the order of two administrators."

    def add_arguments(self, parser):
        parser.add_argument("action", choices=ACTIONS)
        parser.add_argument("order", nargs="?", help="The order's uuid, for every action but ask.")
        named(parser)
        parser.add_argument("--reason", choices=[code for code, _said in CustomerRemovalOrder.REASONS])
        parser.add_argument("--as", dest="as_user", help="The administrator; the password is typed at the terminal.")

    def handle(self, *args, **options):
        action = options["action"]
        if (options["order"] is None) != (action == "ask"):
            raise CommandError("ask names permissions or systems, and every other action names an order")
        if action != "ask" and (options["engagement"] or options["system"] or options["reason"]):
            raise CommandError("--engagement, --system and --reason go with ask only")
        if action == "show":
            order = _order(options["order"])
            said = removal.list_of(order)
            state = f"order {order.uuid} is {removal.state_of(order)}"
            self.stdout.write(json.dumps(said, indent=2) if said else state)
            return
        try:
            self._act(action, options)
        except CustomerDataRefused as refused:
            raise CommandError(f"refused, nothing was removed: {refused}") from None
        except IntegrityError:
            if action == "run":
                raise CommandError(
                    "a row of the customer's was written while others were removed: run the same order again"
                ) from None
            raise CommandError("another step of this order was recorded at the same moment: see show") from None
        except OperationalError:
            raise CommandError("the database was busy: run the same command again") from None

    def _act(self, action, options) -> None:
        from ..signed_in import signed_in as _signed_in

        username = (options["as_user"] or "").strip()
        if not username:
            raise CommandError("--as names the administrator")
        if action == "ask":
            if options["reason"] is None:
                raise CommandError("--reason goes with ask")
            self._say_what_is_named(options["engagement"], options["system"])
            order = removal.ask(options["engagement"], options["system"], options["reason"], by=_signed_in(username))
            self.stdout.write(f"order {order.uuid} is asked for: nothing is removed. Another administrator approves it")
            return
        order = _order(options["order"])
        if action == "withdraw":
            removal.withdraw(order, by=_signed_in(username))
            self.stdout.write(f"order {order.uuid} is withdrawn; nothing was removed")
        elif action == "approve":
            self._say_what_is_named(order.named["engagements"], order.named["systems"])
            removal.approve(order, by=_signed_in(username))
            self.stdout.write(f"order {order.uuid} is approved. Nothing is removed until it is run.")
        else:
            said = removal.carry_out(order, by=_signed_in(username))
            self.stdout.write(json.dumps(said, indent=2))

    def _say_what_is_named(self, engagements, systems) -> None:
        customer = find(engagements, systems)
        self.stdout.write(f"permissions {customer.named['engagements']}, systems {customer.named['systems']} hold:")
        for line in lines_of(counted(customer)) or ["  nothing"]:
            self.stdout.write(line)
