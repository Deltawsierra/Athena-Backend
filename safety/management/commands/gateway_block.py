"""Let the gateway block again after somebody turned blocking off, as an admin, from the
operator's shell.

    manage.py gateway_block --as <username>

``--as`` names the account it is recorded under, and the operator proves they hold it: its
password is typed at a terminal, never given as an argument or through a pipe. It takes away
the press and nothing else: where ``DEFENDER_MONITOR_ONLY`` is on, the gateway goes on watching.
No route does this.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from claimsfile.management.commands.record_claims_file import _signed_in
from safety import gateway


class Command(BaseCommand):
    help = "Let the gateway block again, as an admin whose password you type, after blocking was turned off."

    def add_arguments(self, parser):
        parser.add_argument("--as", dest="as_user", required=True,
                            help="The admin account it is recorded under; its password is asked for at the terminal.")

    def handle(self, *args, **options):
        from safety.models import GatewayModeChange

        account = _signed_in(options["as_user"])
        if not (account.is_superuser or getattr(account, "is_admin", False)):
            raise CommandError("refused, nothing was recorded: only an admin lets the gateway block")
        now = gateway.SHADOW if gateway.watches_by_setting() else gateway.ENFORCING
        GatewayModeChange(at=timezone.now(), before=gateway.SHADOW, mode=now, why="turned_on", by_pk=account.pk,
                          by_username=account.get_username()[:150]).save()
        if now == gateway.SHADOW:
            self.stdout.write("Recorded. The setting DEFENDER_MONITOR_ONLY is on, so the gateway goes on watching.")
        else:
            self.stdout.write("Recorded. Every process that serves blocks again within about a second. "
                              "One person did this; no record says that a second one approved it.")
