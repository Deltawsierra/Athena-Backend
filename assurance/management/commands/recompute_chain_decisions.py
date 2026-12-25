"""Recompute the stored decision of every deployment that has chain outcomes.

Run after rotating or withdrawing an outcome signing key. Each stored decision
records the keyring it was computed under and is reconciled when next published,
so nothing is reported stale without this; the command brings every stored
decision current at once rather than one read at a time. An operator's pause is
kept as each locked row holds it. Each decision's inputs are read with no write
transaction open and written in one short one, only if the row is still as read
(``recompute_decision_read_first``), so no stop waits on this command's reads.

One deployment that cannot be recomputed never holds back the others. Exits non-zero,
naming each, while any is not brought current once every one has been tried: a recompute
that raised leaves that decision to its next read, and a row that moved before every
write is left held. Run it again, or read the deployment.
"""

from __future__ import annotations

import logging

from django.core.management.base import BaseCommand, CommandError

from assurance.decision import recompute_decision_read_first
from assurance.models import Deployment, WorkflowChainOutcome

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Recompute every stored decision that rests on workflow chain outcomes."

    def handle(self, *args, **options):
        deployment_ids = WorkflowChainOutcome.objects.values_list("deployment_id", flat=True).distinct()
        moved = 0
        total = 0
        owed = []
        for deployment in Deployment.objects.filter(pk__in=deployment_ids):
            before = deployment.decision
            try:
                after, why = recompute_decision_read_first(deployment, hold=False)
            except Exception as exc:  # noqa: BLE001 - deliberately broad: another deployment's recompute must not be held back by this one
                logger.exception("the decision of deployment %s could not be recomputed", deployment.pk)
                owed.append(f"deployment {deployment.pk} ({type(exc).__name__}: not recomputed)")
                continue
            if why is None:
                total += 1
            else:
                owed.append(f"deployment {deployment.pk} ({why}: left held)")
            if after != before:
                moved += 1
                self.stdout.write(f"{deployment.name}: {before} -> {after}")
        self.stdout.write(
            f"recomputed {total} deployment(s); {moved} decision(s) moved"
            + (f"; {len(owed)} not brought current" if owed else "")
        )
        if owed:
            raise CommandError("decisions not brought current: " + "; ".join(owed))
