"""Recompute the stored decision of every deployment that has chain outcomes.

Run after rotating or withdrawing an outcome signing key. Each stored decision
records the keyring it was computed under and is reconciled when next published,
so nothing is reported stale without this; the command brings every stored
decision current at once rather than one read at a time. An operator's pause is
kept as each locked row holds it. Each decision's inputs are read with no write
transaction open and written in one short one, only if the row is still as read
(``recompute_decision_read_first``), so no stop waits on this command's reads.
"""

from __future__ import annotations

from django.core.management.base import BaseCommand

from assurance.decision import recompute_decision_read_first
from assurance.models import Deployment, WorkflowChainOutcome


class Command(BaseCommand):
    help = "Recompute every stored decision that rests on workflow chain outcomes."

    def handle(self, *args, **options):
        deployment_ids = WorkflowChainOutcome.objects.values_list("deployment_id", flat=True).distinct()
        moved = 0
        total = 0
        for deployment in Deployment.objects.filter(pk__in=deployment_ids):
            before = deployment.decision
            after, _why = recompute_decision_read_first(deployment, hold=False)
            total += 1
            if after != before:
                moved += 1
                self.stdout.write(f"{deployment.name}: {before} -> {after}")
        self.stdout.write(f"recomputed {total} deployment(s); {moved} decision(s) moved")
