"""An ingest cut off before its end is taken up again.

A completed scan's findings are recorded after the scan itself has committed, and a large
scan's in many short transactions (:mod:`assurance.ingest`). A process that ends in
between leaves them unrecorded, or recorded in part. The scan keeps the engine's answer,
and says since when its findings are owed (``ingest_began_at``) and whether they are in
(``ingested_at``), so nothing is lost: this takes up what was begun and did not end.

Taken up, an ingest starts from its beginning and writes the same rows again: a finding is
known by its fingerprint. No finding's dispatch is asked for twice: none is asked for
before the last transaction has committed, and a scan that has it is not taken up.

It runs on a thread of its own, started by the sweeper of owed dispatches, so that neither
those nor an owed Stop wait for it."""

from __future__ import annotations

import logging
import threading
from datetime import timedelta

from django.conf import settings
from django.db import connections
from django.db.models import F
from django.utils import timezone

logger = logging.getLogger(__name__)

#: How long an ingest may run before another process takes it for cut off. One that is still
#: running then is ingested twice at once, which writes the same rows.
TAKEN_UP_AFTER_SECONDS = 300.0

THREAD = "athena-unfinished-ingests"
_ONE_AT_A_TIME = threading.Lock()


def take_up(now=None) -> list:
    """Ingest again each scan whose ingest was begun and has not ended in time. Each is
    taken by one conditional write, so that of any number of processes one has it. Returns
    the scans taken up. One that fails is logged, and tried again until it has had
    :data:`assurance.ingest.MOST_TRIES`."""
    if not getattr(settings, "ASSURANCE_INGEST_ON_COMPLETE", True):
        return []
    from .ingest import MOST_TRIES, being_ingested, ingest_scan

    now = now or timezone.now()
    before = now - timedelta(seconds=TAKEN_UP_AFTER_SECONDS)
    taken = []
    for pk, began in list(being_ingested().filter(ingest_began_at__lte=before).order_by("ingest_began_at")
                          .values_list("pk", "ingest_began_at")):
        if not being_ingested().filter(pk=pk, ingest_began_at=began).update(
            ingest_began_at=timezone.now(), ingest_tries=F("ingest_tries") + 1
        ):
            continue  # another process has it, or it ended
        taken.append(pk)
        scan = being_ingested().model.objects.get(pk=pk)
        logger.warning("the ingest of scan %s was cut off before its end and is taken up again (%d of %d)",
                       pk, scan.ingest_tries, MOST_TRIES)
        try:
            ingest_scan(scan)
        except Exception:  # noqa: BLE001 - the next scan's is taken up whatever this one met
            logger.exception(
                "the ingest of scan %s failed again; %s", pk,
                "it is taken up again" if scan.ingest_tries < MOST_TRIES
                else "it is given up: its deployment's findings are not whole until it is scanned again",
            )
    return taken


def start() -> bool:
    """:func:`take_up` on a thread of its own, unless one is at it in this process.
    Returns whether one was started. Never waits and never raises."""
    if not _ONE_AT_A_TIME.acquire(blocking=False):
        return False

    def run():
        try:
            take_up()
        except Exception:  # noqa: BLE001 - the next sweep asks again
            logger.exception("the ingests that were cut off could not be read")
        finally:
            connections.close_all()
            _ONE_AT_A_TIME.release()

    try:
        threading.Thread(target=run, name=THREAD, daemon=True).start()
    except RuntimeError:  # no thread to be had: the next sweep asks again
        _ONE_AT_A_TIME.release()
        logger.warning("no thread could be started for the ingests that were cut off")
        return False
    return True
