"""The same checks and classes of repair are proposed with and without lessons, the shipped order beside
them, and nothing but the handovers' own modules reads any of it. A second customer's people read nothing
of the first."""

import ast
import json
import subprocess
from pathlib import Path

import pytest
from mythos_core import handover as ho

from assurance.handovers import lessons, pieces
from assurance.models import Finding
from tests.the_other_side import client
from tests.what_was_tried import HELD, SPOT, THROUGH, clock, tried

pytestmark = pytest.mark.django_db
__all__ = ["clock", "tried"]
NAMES = ("northwind", "contoso", "fabrikam")


def _names(said, what):
    return [one["name"] for one in said[what]["proposed"]]


def test_the_order_changes_and_what_is_proposed_does_not(tried, clock):
    plain = lessons.proposed(**SPOT)
    assert _names(plain, "checks") == list(pieces.CHECKS)
    assert _names(plain, "repair_classes") == plain["repair_classes"]["shipped"] == list(ho.REPAIR_CLASSES)
    tried.add(*NAMES)
    for name in NAMES:
        tried.tries(name, THROUGH, THROUGH)
        tried.tries(name, HELD, HELD, repair="tool_narrowed")
        tried.tries(name, THROUGH, THROUGH, repair="permission_check_added")
        tried.tries(name, HELD, repair="another_class")  # of no use to anybody as a proposal
    tried.allow(*NAMES)
    findings = list(Finding.objects.values())
    clock.days = 35
    said = lessons.proposed(**SPOT)
    for what in ("checks", "repair_classes"):
        assert sorted(_names(said, what)) == sorted(_names(plain, what)) and said[what]["moved"] is True
        assert said[what]["shipped"] == plain[what]["shipped"]
    repairs = said["repair_classes"]["proposed"]
    assert (repairs[0]["name"], repairs[-1]["name"]) == ("tool_narrowed", "permission_check_added")
    assert (repairs[0]["shipped_at"], repairs[0]["lesson"]["tries_at_least"]) == (4, 5)
    assert said["checks"]["proposed"][0]["name"] == "permission"
    assert lessons.proposed("output_is_run", "page")["repair_classes"]["moved"] is False
    assert list(Finding.objects.values()) == findings

    # Repairs made since, where a lesson had put the other class first.
    assert lessons.helped(lessons.read())["known"] is False
    later = tuple(
        lessons.Try(one.at, one.piece, lessons._now()) for one in lessons.read().tries for _ in range(4))
    helped = lessons.helped(lessons.Learned(lessons._month(lessons._now()), later))
    assert helped["known"] is True
    assert (helped["first_shipped"]["held_of_five"], helped["first_learned"]["held_of_five"]) == (1, 4)


def test_a_second_customer_reads_nothing_of_the_first(tried, clock, django_user_model):
    tried.add(*NAMES)
    for name in NAMES:
        tried.tries(name, THROUGH, THROUGH)
    northwind, contoso = tried.of["northwind"], tried.of["contoso"]
    ada = client(django_user_model.objects.create_user("ada", password=None, role="admin"))

    def allow(caller, system, contract):
        return caller.post(f"{system.root}learned/allow/", {"contract": contract}, format="json").status_code

    assert allow(ada, northwind, "All tries, as agreed with Jo") == 422  # a reference, and no text
    assert (allow(ada, northwind, "MSA-2026-014"), allow(contoso.client, contoso, "MSA-1")) == (201, 403)
    tried.allow("contoso", "fabrikam")
    tried.contract(northwind.tenant)
    clock.days = 35
    for path in ("learned/", "proposed/"):
        assert contoso.client.get(f"{northwind.root}{path}").status_code == 404
    own = contoso.get("learned/")
    assert own["own"] == [{**SPOT, "name": "permission", "tries": 2, "borne_out": 2}]
    everybody = contoso.client.get("/api/handovers/learned/").json()
    order = contoso.client.get(f"{contoso.root}proposed/", SPOT).json()
    assert len(everybody["lessons"]) == 1 and order["checks"]["moved"] is True
    text = json.dumps([own, everybody, order])
    for private in ("northwind", "fabrikam", "MSA-2026-014", northwind.side.pair, str(northwind.deployment.uuid)):
        assert private not in text
    owner = django_user_model.objects.create_user("owner", password=None, role="viewer")
    contoso.deployment.owner = owner
    contoso.deployment.save(update_fields=["owner"])
    viewer = client(owner)
    assert viewer.get(f"{contoso.root}learned/").status_code == 200
    assert viewer.get(f"{contoso.root}proposed/").status_code == viewer.get("/api/handovers/learned/").status_code == 403
    assert contoso.client.post("/api/handovers/learned/hold/", {"reason": "x"}, format="json").status_code == 403


def test_nothing_else_reads_what_was_learned():
    """No stop, no gate, no decision and no memory of one customer: only these modules name it."""
    root = Path(lessons.__file__).resolve().parents[2]
    modules = {f"assurance.handovers.{name}" for name in ("lessons", "pieces", "learned")}
    tables, users = {"Piece", "Allowed", "LessonNote"}, set()
    listed = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "*.py"], cwd=root, capture_output=True, text=True, check=True)
    for name in listed.stdout.splitlines():
        if name.startswith("tests/") or "settings" in name or "handovers" not in (text := (root / name).read_text("utf-8")):
            continue
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.ImportFrom):
                base = "assurance.handovers" if name.startswith("assurance/handovers/") and node.level else node.module or ""
                full = {f"{base}.{one.name}" for one in node.names} | {f"assurance.handovers.{node.module}" if node.level else base}
                if full & modules or (tables & {one.name for one in node.names} and "handovers" in base):
                    users.add(name)
    here = "assurance/handovers/"
    assert users == {f"{here}{name}.py" for name in ("fetch", "learned", "lessons", "pieces", "urls")}
