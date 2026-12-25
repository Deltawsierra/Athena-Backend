"""One order by two administrators takes a customer out of this service, and its list says
what went, what stays without its content, what could not be read, and what is kept and why.

Two customers stand in every table (``tests/customer_worlds.py``). What must hold is that no
word of the one is left in a table the order removes, that every row of the other is as it
was, that a record of a stop stays, and that nothing a stop needs is in the way of it.
"""

from __future__ import annotations

import io
import json

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.files.storage import default_storage
from django.core.management import CommandError, call_command
from django.db import connection, transaction
from django.utils import timezone

from assurance import short_writes
from assurance.customer_data import holdings, removal
from assurance.customer_data.catalogue import CATALOGUE, KEEP, PART, REMOVE, SHARED, UNTOLD
from assurance.customer_data.holdings import CustomerDataRefused, find, in_the_way, model_of, rows_of
from assurance.customer_data.models import CustomerRemovalOrder, CustomerRemovalStep
from assurance.decision import recompute_decision
from assurance.models import DecisionDispatchDue, DecisionTransition, Deployment, Finding
from audit.models import AuditLog
from claimsfile.models import ClaimsFileVersion
from pentest.models import Engagement, PentestScan
from tests.customer_worlds import World

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def quick(monkeypatch, settings, tmp_path):
    settings.MEDIA_ROOT = str(tmp_path / "media")
    settings.ASSURANCE_INGEST_ON_COMPLETE = False
    monkeypatch.setattr(short_writes, "GAP_SECONDS", 0)


@pytest.fixture
def people():
    make = get_user_model().objects.create_user
    return make("first", password=None, role="admin"), make("second", password=None, role="admin")


@pytest.fixture
def worlds(people):
    owner = get_user_model().objects.create_user("owner", password=None, role="analyst")
    return World("leaving", owner), World("staying", owner)


def _approved(world, people):
    order = removal.ask([world.engagement.pk], [str(world.system.uuid)], "customer_asked", by=people[0])
    removal.approve(order, by=people[1])
    return order


def _rows(world) -> dict:
    """Every row of every kind that is ``world``'s, column by column."""
    customer = find([world.engagement.pk], [str(world.system.uuid)])
    return {
        kind.label: sorted(map(repr, rows_of(kind, customer).values())) for kind in CATALOGUE
        if kind.reach or kind.label in ("pentest.Engagement", "pentest.PentestScan", "assurance.Deployment")
    }


def _holding(mark: str) -> set[str]:
    """The tables a row of which holds ``mark``, read past the ORM."""
    found = set()
    with connection.cursor() as cursor:
        for table in connection.introspection.table_names(cursor):
            columns = [each.name for each in connection.introspection.get_table_description(cursor, table)]
            asked = " OR ".join(f'CAST("{name}" AS TEXT) LIKE %s' for name in columns)
            cursor.execute(f'SELECT COUNT(*) FROM "{table}" WHERE {asked}', [f"%{mark}%"] * len(columns))
            if cursor.fetchone()[0]:
                found.add(table)
    return found


def _line(said: dict, label: str) -> dict:
    return next(line for line in said["kinds"] if line["table"] == label)


# ------------------------------------------------------------------------ the catalogue
def test_every_table_of_this_service_is_in_the_catalogue():
    listed = [kind.label for kind in CATALOGUE]
    assert len(listed) == len(set(listed))
    assert {model._meta.label for model in apps.get_models()} - set(listed) == set()
    for kind in CATALOGUE:
        assert kind.does in (REMOVE, PART, KEEP, SHARED, UNTOLD), kind
        assert kind.why or kind.does in (REMOVE, SHARED), f"{kind.label} stays and says no reason"


def test_every_table_that_goes_with_a_system_is_removed_with_it():
    """What Django's own cascade would take from a system is what the catalogue removes, and
    the one table that keeps a system is kept."""
    taken, grew = {Deployment}, True
    while grew:
        grew = False
        for model in apps.get_models():
            points = [f for f in model._meta.concrete_fields if f.is_relation and f.related_model in taken]
            if model not in taken and any(f.remote_field.on_delete.__name__ == "CASCADE" for f in points):
                taken.add(model)
                grew = True
    named = {model_of(kind) for kind in CATALOGUE if kind.does in (REMOVE, PART)} - {PentestScan}
    assert taken == named


def test_the_order_of_the_tables_has_every_row_before_the_one_it_points_at():
    kinds, emptied = removal._in_order(kind for kind in CATALOGUE if kind.does == REMOVE)
    place = {model_of(kind): at for at, kind in enumerate(kinds)}
    first = {(model_of(kind), name) for kind, name in emptied}
    for model, at in place.items():
        for field in model._meta.concrete_fields:
            if field.is_relation and field.related_model in place and (model, field.name) not in first:
                assert at < place[field.related_model], f"{model.__name__}.{field.name}"


# -------------------------------------------------------------------------- the removal
def test_one_customer_goes_and_the_other_is_as_it_was(worlds, people):
    leaving, staying = worlds
    before = _rows(staying)
    assert len(_holding(leaving.mark)) > 50, "the world was not filled, so its absence would show nothing"
    files = [leaving.scan.pdf_file.name, leaving.stopped.pdf_file.name, staying.scan.pdf_file.name]
    assert all(default_storage.exists(name) for name in files)

    said = removal.carry_out(_approved(leaving, people), by=people[1])

    assert _rows(staying) == before
    # Kept, and the list says why: the permission, and the signed-in log of who did what.
    assert _holding(leaving.mark) == {Engagement._meta.db_table}
    assert [default_storage.exists(name) for name in files] == [False, False, True]
    assert said["complete_for_this_service"] is True and said["open_ends"] == []
    assert not Deployment.objects.filter(pk=leaving.system.pk).exists()
    for kind in CATALOGUE:
        if kind.does == REMOVE:
            line = _line(said, kind.label)
            assert (line["removed"], line["kept"]) == (line["before"], 0), line
            assert line["before"] >= 1 or kind.label == "assurance.DecisionDispatchDue", f"{kind.label} is not filled"
    kept = _line(said, "pentest.Engagement")
    assert kept["kept"] == 1 and "allowed" in kept["why"]
    assert leaving.mark not in json.dumps(said), "the list repeats a word of the customer's"
    assert {leaving.scan.engine_run_id, leaving.stopped.engine_run_id} < set(said["engine_runs"])


def test_a_scan_that_was_asked_to_stop_keeps_its_stop_and_nothing_else(worlds, people):
    leaving, _staying = worlds
    asked_at = leaving.stopped.stop_requested_at
    said = removal.carry_out(_approved(leaving, people), by=people[0])
    row = PentestScan.objects.get(pk=leaving.stopped.pk)
    assert (row.stop_requested_at, row.status, row.engine_run_id) == (asked_at, "stopped", "run-leaving-2")
    assert (row.target_url, row.engine_response, row.error_message, row.recipient_email) == ("", None, None, None)
    assert not row.pdf_file
    assert not PentestScan.objects.filter(pk=leaving.scan.pk).exists()
    line = _line(said, "pentest.PentestScan")
    assert (line["before"], line["removed"], line["kept_without_content"], line["kept"]) == (2, 1, 1, 0)
    assert "stop" in line["why"] and line["report_files_removed"] == 2


def test_a_paused_system_keeps_its_row_and_its_pause(people):
    owner = people[0]
    paused = World("paused", owner, paused=True)
    said = removal.carry_out(_approved(paused, people), by=people[1])
    row = Deployment.objects.get(pk=paused.system.pk)
    assert row.decision == Deployment.Decision.PAUSED
    assert paused.mark not in f"{row.name}{row.description}{row.check_coverage}" and row.owner is None
    assert _line(said, "assurance.Deployment")["kept_without_content"] == 1
    changes = DecisionTransition.objects.filter(deployment=row).count()
    assert _line(said, "assurance.DecisionTransition")["kept"] == changes >= 1
    assert _holding(paused.mark) <= {Engagement._meta.db_table}


def test_a_signed_claims_file_keeps_its_system_and_never_reads_ready(worlds, people):
    leaving, _staying = worlds
    ClaimsFileVersion.objects.create(
        subject=f"deployment:{leaving.system.uuid}", deployment=leaving.system, version=1, digest="sha256:" + "a" * 64,
        payload=b"{}", envelope="{}", key_id="k", recorded_by_pk=1, recorded_by_username="first",
    )
    said = removal.carry_out(_approved(leaving, people), by=people[1])
    assert _line(said, "claimsfile.ClaimsFileVersion")["kept"] == 1
    row = Deployment.objects.get(pk=leaving.system.pk)
    assert row.decision is None and not Finding.objects.filter(deployment=row).exists()


def test_a_report_file_that_cannot_be_removed_leaves_its_row_and_the_list_open(worlds, people, monkeypatch):
    leaving, _staying = worlds
    name = leaving.scan.pdf_file.name
    storage = type(leaving.scan.pdf_file.storage._wrapped)
    really = storage.delete

    def delete(self, asked):
        if asked == name:
            raise PermissionError("not this one")
        return really(self, asked)

    monkeypatch.setattr(storage, "delete", delete)
    said = removal.carry_out(_approved(leaving, people), by=people[1])
    assert said["complete_for_this_service"] is False and any("report file" in each for each in said["open_ends"])
    assert _line(said, "pentest.PentestScan")["not_readable"] == 1
    assert PentestScan.objects.get(pk=leaving.scan.pk).pdf_file.name == name


def test_a_row_that_names_no_customer_is_counted_and_left_for_a_person(worlds, people):
    from detection.models import ThreatDetection

    leaving, _staying = worlds
    ThreatDetection.objects.create(file_name=f"{leaving.mark}.example.log", owner=people[0])
    AuditLog.objects.create(recipient="x", subject="x", message=f"scan of {leaving.mark}.example")
    said = removal.carry_out(_approved(leaving, people), by=people[1])
    assert _line(said, "detection.ThreatDetection")["say_a_name_or_host"] == 1
    assert _line(said, "audit.AuditLog")["say_a_name_or_host"] == 1
    assert said["complete_for_this_service"] is False
    assert ThreatDetection.objects.count() == 1 and AuditLog.objects.filter(message__contains=leaving.mark).exists()


# ------------------------------------------------------------------------- the two people
def test_nothing_is_removed_before_a_second_administrator_said_yes(worlds, people):
    leaving, _staying = worlds
    order = removal.ask([leaving.engagement.pk], [], "contract_ended", by=people[0])
    before = _rows(leaving)
    for refused, code in (
        (lambda: removal.carry_out(order, by=people[0]), "not_approved"),
        (lambda: removal.approve(order, by=people[0]), "second_person_required"),
        (lambda: removal.approve(order, by=leaving.owner), "not_an_administrator"),
    ):
        with pytest.raises(CustomerDataRefused) as said:
            refused()
        assert said.value.code == code
    removal.approve(order, by=people[1])
    third = get_user_model().objects.create_user("third", password=None, role="admin")
    with pytest.raises(CustomerDataRefused, match="not_one_of_the_two"):
        removal.carry_out(order, by=third)
    assert _rows(leaving) == before


def test_an_order_lapses_and_a_withdrawn_one_is_never_carried_out(worlds, people, monkeypatch):
    leaving, _staying = worlds
    order = _approved(leaving, people)
    removal.withdraw(order, by=people[0])
    with pytest.raises(CustomerDataRefused, match="withdrawn"):
        removal.carry_out(order, by=people[1])
    late = _approved(leaving, people)
    monkeypatch.setattr(removal.timezone, "now", lambda: late.asked_at + removal.LIVES * 2)
    with pytest.raises(CustomerDataRefused, match="lapsed"):
        removal.carry_out(late, by=people[1])


# --------------------------------------------------------------- the borders, and the stop
def test_what_another_customer_shares_is_refused_and_never_half_taken(worlds, people):
    leaving, staying = worlds
    with pytest.raises(CustomerDataRefused, match="of_another_permission"):
        find([leaving.engagement.pk], [str(staying.system.uuid)])
    Finding._base_manager.filter(deployment=leaving.system).update(scan=staying.scan)
    with pytest.raises(CustomerDataRefused, match="fed_by_another_permission"):
        find([leaving.engagement.pk], [])
    with pytest.raises(CustomerDataRefused, match="in_another_system"):
        find([staying.engagement.pk], [])
    with pytest.raises(CustomerDataRefused, match="nothing_named"):
        find([], [])


def test_what_may_still_run_and_what_a_stop_still_owes_stands_in_the_way(worlds, people):
    leaving, _staying = worlds
    order = _approved(leaving, people)
    customer = find([leaving.engagement.pk], [])
    assert in_the_way(customer) == []
    scans = PentestScan._base_manager.filter(pk=leaving.scan.pk)
    for change, says in (
        ({"status": "pending"}, "may still run"),
        ({"stop_requested_at": timezone.now(), "stop_delivered_at": None}, "a Stop is still owed"),
        ({"ingest_began_at": timezone.now(), "ingested_at": None}, "still being recorded"),
    ):
        was = scans.values(*change).get()
        scans.update(**change)
        with pytest.raises(CustomerDataRefused, match=says):
            removal.carry_out(order, by=people[1])
        scans.update(**was)
    due = DecisionDispatchDue.objects.create(deployment=leaving.system, owed_since=timezone.now())
    with pytest.raises(CustomerDataRefused, match="not sent yet"):
        removal.carry_out(order, by=people[1])
    due.delete()
    Engagement.objects.filter(pk=leaving.engagement.pk).update(status="running")
    with pytest.raises(CustomerDataRefused, match="still open"):
        removal.carry_out(order, by=people[1])
    assert not CustomerRemovalStep.objects.filter(kind="began").exists() and Finding.objects.count() == 2


def test_nothing_is_held_between_two_parts_and_a_stop_lands_there(worlds, people, monkeypatch):
    """The other side silent: the removal waits, and a scan's Stop is written meanwhile."""
    leaving, staying = worlds
    seen = []

    def gap():
        assert not connection.in_atomic_block
        with transaction.atomic():
            PentestScan.objects.filter(pk=staying.scan.pk).update(stop_requested_at=timezone.now())
        seen.append(1)

    monkeypatch.setattr(short_writes, "let_a_stop_in", gap)
    monkeypatch.setattr(short_writes, "AT_ONCE", 1)
    removal.carry_out(_approved(leaving, people), by=people[1])
    assert len(seen) > 50
    assert PentestScan.objects.get(pk=staying.scan.pk).stop_requested_at is not None


def test_a_stop_or_a_pause_that_comes_while_it_removes_keeps_its_record(worlds, people, monkeypatch):
    """Both land after the removal read what it is about to remove."""
    leaving, _staying = worlds
    order, came = _approved(leaving, people), []

    def gap():
        if came:
            return
        came.append(1)
        PentestScan.objects.filter(pk=leaving.scan.pk).update(
            stop_requested_at=timezone.now(), stop_delivered_at=timezone.now()
        )
        recompute_decision(Deployment.objects.get(pk=leaving.system.pk), paused=True)

    monkeypatch.setattr(short_writes, "let_a_stop_in", gap)
    said = removal.carry_out(order, by=people[1])
    scan, system = PentestScan.objects.get(pk=leaving.scan.pk), Deployment.objects.get(pk=leaving.system.pk)
    assert scan.stop_requested_at is not None and (scan.target_url, scan.engine_response) == ("", None)
    assert system.decision == Deployment.Decision.PAUSED and leaving.mark not in system.name
    assert said["complete_for_this_service"] is True
    assert _line(said, "assurance.Deployment")["kept_without_content"] == 1


def test_a_run_ended_half_way_says_so_and_the_same_order_goes_on(worlds, people, monkeypatch):
    leaving, staying = worlds
    order, before = _approved(leaving, people), _rows(staying)
    parts = []

    def gap():
        parts.append(1)
        if len(parts) == 20:
            raise KeyboardInterrupt

    monkeypatch.setattr(short_writes, "let_a_stop_in", gap)
    with pytest.raises(KeyboardInterrupt):
        removal.carry_out(order, by=people[1])
    halfway = removal.list_of(order)
    assert halfway["complete_for_this_service"] is False and any("again" in each for each in halfway["open_ends"])
    assert removal.state_of(order) == "begun" and Deployment.objects.filter(pk=leaving.system.pk).exists()
    said = removal.carry_out(order, by=people[0])
    assert said["complete_for_this_service"] is True and removal.state_of(order) == "finished"
    assert all(_line(said, k.label)["removed"] == _line(said, k.label)["before"] for k in CATALOGUE if k.does == REMOVE)
    assert _holding(leaving.mark) == {Engagement._meta.db_table} and _rows(staying) == before


def test_no_stop_loads_any_of_this_but_its_tables():
    import subprocess
    import sys

    code = (
        "import os, sys, django; os.environ['DJANGO_SETTINGS_MODULE'] = 'tests.settings_test'; django.setup();"
        "import safety.stops, safety.revoke, pentest.views, failsafe.views, assurance.views;"
        "print([m for m in sys.modules if m.startswith('assurance.customer_data.')])"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=300)
    assert out.stdout.strip().endswith("['assurance.customer_data.models']"), out.stdout + out.stderr


def test_going_back_before_the_orders_is_refused_while_one_is_recorded(worlds, people):
    from django.db.migrations.exceptions import IrreversibleError
    from django.db.migrations.loader import MigrationLoader

    from assurance import signals

    (name, tables), = signals.ORDER_TABLES.items()
    step = MigrationLoader(None, ignore_no_migrations=True).get_migration("assurance", name)
    assert {each.name for each in step.operations if type(each).__name__ == "CreateModel"} == set(tables)
    sender = apps.get_app_config("assurance")
    signals.refuse_a_reverse_that_drops_an_assurance_record(sender, plan=[(step, True)], using="default")
    _approved(worlds[0], people)
    with pytest.raises(IrreversibleError, match="CustomerRemovalOrder"):
        signals.refuse_a_reverse_that_drops_an_assurance_record(sender, plan=[(step, True)], using="default")


def test_the_database_is_asked_to_write_over_what_goes():
    assert removal._overwrite_what_goes() is (True if connection.vendor == "sqlite" else None)


# --------------------------------------------------------------------------- the commands
def test_the_commands_count_ask_approve_and_carry_out(worlds, people, monkeypatch):
    from assurance.management.commands import raise_source_trust

    leaving, _staying = worlds
    monkeypatch.setattr(
        raise_source_trust, "_signed_in", lambda name: get_user_model().objects.get(username=name)
    )

    def run(name, *args):
        out = io.StringIO()
        call_command(name, *args, stdout=out)
        return out.getvalue()

    held = run("customer_holdings", "--engagement", str(leaving.engagement.pk))
    assert "findings" not in leaving.mark and "finding: 1 (remove)" in held and leaving.mark not in held
    as_json = json.loads(run("customer_holdings", "--engagement", str(leaving.engagement.pk), "--json"))
    assert as_json["named"] == {"engagements": [leaving.engagement.pk], "systems": [str(leaving.system.uuid)]}
    run("remove_customer", "ask", "--engagement", str(leaving.engagement.pk), "--reason", "other", "--as", "first")
    order = CustomerRemovalOrder.objects.get()
    with pytest.raises(CommandError, match="second_person_required"):
        run("remove_customer", "approve", str(order.uuid), "--as", "first")
    run("remove_customer", "approve", str(order.uuid), "--as", "second")
    assert run("remove_customer", "show", str(order.uuid)).strip().endswith("is approved")
    said = json.loads(run("remove_customer", "run", str(order.uuid), "--as", "second"))
    assert said["complete_for_this_service"] is True
    assert json.loads(run("remove_customer", "show", str(order.uuid))) == said
    with pytest.raises(CommandError, match="no permission to test"):
        run("customer_holdings", "--engagement", "999999")
    assert holdings.find([leaving.engagement.pk], []).systems == ()
