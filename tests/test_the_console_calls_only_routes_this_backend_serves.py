"""
Every API path the console in ``frontend/`` names is one this backend routes.

Three of its pages and its news ticker read paths no URL pattern matches, and read the 404
as an empty answer: the views showed zeros for work nobody had counted. A page can only be
as true as the route behind it, so a path with no route fails here.
"""

from __future__ import annotations

import inspect
import re
import uuid
from pathlib import Path

from django.urls import Resolver404, resolve

SOURCE = Path(__file__).resolve().parent.parent / "frontend" / "src"
#: An API path written as a literal, up to where a value is put into it or its query begins.
_PATH = re.compile(r"""(["'`])(/api/[^"'`$?\s]*)(\$\{[^}]*\}[^"'`?\s]*)?""")


def _named():
    """``{path: the files that name it}``, a value put into a path read as ``1``."""
    named: dict[str, set[str]] = {}
    for path in sorted(SOURCE.rglob("*.ts*")):
        if ".test." in path.name:
            continue
        for match in _PATH.finditer(path.read_text(encoding="utf-8")):
            asked = match.group(2) + re.sub(r"\$\{[^}]*\}", "1", match.group(3) or "")
            named.setdefault(asked, set()).add(str(path.relative_to(SOURCE)))
    return named


def _routed(path: str) -> bool:
    asked_for = {path, path if path.endswith("/") else f"{path}/"}
    # A value put into a path may be a number or a scan's id.
    asked_for |= {asked.replace("/1/", f"/{uuid.UUID(int=1)}/") for asked in asked_for}
    for asked in asked_for:
        try:
            resolve(asked)
        except Resolver404:
            continue
        return True
    return False


def test_every_api_path_the_console_names_is_routed():
    named = _named()
    assert "/api/pentest/scan/" in named and "/api/accounts/users/1/" in named, sorted(named)
    assert {path: sorted(files) for path, files in named.items() if not _routed(path)} == {}


def test_every_field_the_scan_launch_sends_is_one_the_route_reads():
    """A field the route ignores is a control that does nothing: the page offered a scan
    type and a page limit, and a scan ran the same whatever they said."""
    from pentest import views

    built = (SOURCE / "lib" / "scan-request.ts").read_text(encoding="utf-8")
    sent = set(re.findall(r"^      (\w+):", built[built.index("    request: {"):], flags=re.MULTILINE))
    assert {"url", "consent", "engagement_id"} <= sent, sent
    # Read from the module: the view itself is the decorator's wrapper.
    route = inspect.getsource(views).split("\ndef run_pentest_scan(", 1)[1].split("\n@api_view", 1)[0]
    assert {field for field in sent if f'request.data.get("{field}"' not in route} == set()
