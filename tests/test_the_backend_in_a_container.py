"""The image and the run file (``deploy/``), read as files, and the two small programs in them, run.

No Docker ran here: that the image builds and starts was not shown. What is held is that each promise
of the run file is a line in it, that a stop's own needs are met, and that what the files name exists.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import yaml

from deploy import health, start

ROOT = Path(__file__).resolve().parent.parent
IMAGE = (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")
RUN = (ROOT / "deploy" / "compose.yaml").read_text(encoding="utf-8")
SERVE = (ROOT / "serve.sh").read_text(encoding="utf-8")
STACK = yaml.safe_load(RUN)
BACKEND = STACK["services"]["backend"]
MOUNTS = {one["target"]: one for one in BACKEND["volumes"] if isinstance(one, dict)}


def _steps(text: str) -> list[str]:
    """The instructions of an image file, one line each, without its comments."""
    said = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
    return [" ".join(step.split()) for step in "\n".join(said).replace("\\\n", " ").splitlines()]


def _variables() -> dict[str, str]:
    env = next(step for step in _steps(IMAGE) if step.startswith("ENV "))
    return dict(pair.split("=", 1) for pair in env.split()[1:])


# ------------------------------------------------------------------ the stop first
def test_the_run_file_leaves_a_stop_its_way():
    assert BACKEND["ports"] == ["127.0.0.1:8000:8000"]
    assert STACK["networks"]["inside"] == {"name": "athena-inside", "external": True}
    assert BACKEND["networks"] == {"inside": {"aliases": ["athena-backend"]}, "outside": None}
    # It is up where it can be, `docker stop` reaches it, and requests get the time serve.sh gives them.
    assert BACKEND["restart"] == "unless-stopped"
    assert BACKEND["init"] is True and "STOPSIGNAL SIGTERM" in _steps(IMAGE)
    given = int(re.search(r"--graceful-timeout (\d+)", SERVE)[1])
    assert int(BACKEND["stop_grace_period"].removesuffix("s")) >= given + 10
    # No bound holds a stop's thread.
    assert BACKEND["cpu_shares"] == 1024 and not {"cpus", "cpu_quota", "cpuset"} & set(BACKEND)
    assert BACKEND["pids_limit"] >= 1024 and BACKEND["ulimits"]["nofile"] == {"soft": 4096, "hard": 4096}
    assert BACKEND["ulimits"]["nofile"]["soft"] > 2 * int(re.search(r"--worker-connections (\d+)", SERVE)[1])
    assert BACKEND["mem_limit"] == BACKEND["memswap_limit"] == "2g" and BACKEND["oom_score_adj"] < 0
    # The database, where a pause is a row, is a mount apart from reports, and Docker's log has an end.
    database = MOUNTS[os.path.dirname(_variables()["DJANGO_DB_PATH"])]
    assert database["type"] == "bind" and database["bind"] == {"create_host_path": False}
    assert database["source"].startswith("${ATHENA_BACKEND_DATABASE:?")
    named = [one for one in BACKEND["volumes"] if isinstance(one, str)]
    assert named == ["media:/srv/athena-backend/media"] and set(STACK["volumes"]) == {"media"}
    assert BACKEND["logging"] == {"driver": "json-file", "options": {"max-size": "50m", "max-file": "5"}}


OK, AWAY = {"status": "ok"}, {"status": "unknown"}


@pytest.mark.parametrize(
    ("code", "read", "well"),
    [
        (200, {"the database": OK, "the engine": OK, "Mythos-Core": OK}, True),
        (503, {"the database": OK, "the engine": AWAY, "Mythos-Core": OK}, True),  # a pause is still taken
        (503, {"the database": AWAY, "the engine": OK, "Mythos-Core": OK}, False),
        (503, {"the database": OK, "the engine": OK, "Mythos-Core": AWAY}, False),
        (200, {}, False),
    ],
)
def test_healthy_means_that_a_stop_could_be_taken(code, read, well, monkeypatch):
    monkeypatch.setenv("DJANGO_ALLOWED_HOSTS", "console.example, athena-backend")
    asked = {}

    class Says(BaseHTTPRequestHandler):
        def do_GET(self):
            asked.update(self.headers)
            self.send_response(code)
            self.end_headers()
            self.wfile.write(json.dumps({"dependencies": read}).encode())

        def log_message(self, *_):
            pass

    with HTTPServer(("127.0.0.1", 0), Says) as server:
        threading.Thread(target=server.handle_request, daemon=True).start()
        assert (health.why_not(f"http://127.0.0.1:{server.server_port}/") is None) is well
    assert asked["Host"] == "console.example" and asked["X-Forwarded-Proto"] == "https"
    check = next(step for step in _steps(IMAGE) if step.startswith("HEALTHCHECK "))
    assert check.endswith('CMD ["python", "deploy/health.py"]')


@pytest.mark.django_db
def test_the_check_reads_the_words_the_service_says(client):
    path = health.WHERE.removeprefix("http://127.0.0.1:8000")
    said = client.get(path, secure=True).json()["dependencies"]
    assert set(health.A_STOP_NEEDS) <= set(said)


def test_nothing_answering_is_not_healthy():
    with HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as server:
        port = server.server_port
    assert health.why_not(f"http://127.0.0.1:{port}/")


# ------------------------------------------------------------------ no more than it needs
def test_the_run_file_gives_no_more_than_it_needs():
    assert BACKEND["user"] == "10001:10001" and BACKEND["read_only"] is True
    assert BACKEND["cap_drop"] == ["ALL"] and BACKEND["security_opt"] == ["no-new-privileges:true"]
    assert not {"cap_add", "privileged", "devices", "network_mode", "pid", "ipc", "env_file"} & set(BACKEND)
    assert "docker.sock" not in RUN and BACKEND["pull_policy"] == "never"
    assert BACKEND["tmpfs"] == ["/tmp:size=256m,mode=1777,noexec,nosuid,nodev"]
    files = MOUNTS[str(start.VALUES.parent)]
    assert files["type"] == "bind" and files["read_only"] is True and files["bind"] == {"create_host_path": False}
    assert files["source"].startswith("${ATHENA_BACKEND_FILES:?") and len(MOUNTS) == 2
    assert STACK["networks"]["outside"]["driver_opts"] == {"com.docker.network.bridge.name": "athena-be-out"}
    assert BACKEND["image"] in (ROOT / "README.md").read_text(encoding="utf-8")


def test_the_image_is_pinned_and_its_last_stage_has_few_tools():
    steps = _steps(IMAGE)
    froms = [n for n, step in enumerate(steps) if step.startswith("FROM ")]
    first, last = steps[: froms[1]], steps[froms[1] :]
    assert len(froms) == 2 and len({steps[n].split()[1] for n in froms}) == 1
    assert re.fullmatch(r"python:3\.12-slim-bookworm@sha256:[0-9a-f]{64}", steps[froms[0]].split()[1])
    assert not [step for step in last if re.search(r"\b(git|gcc|curl)\b", step)]
    drawn_with = "--no-install-recommends libharfbuzz-subset0 libpango-1.0-0 libpangoft2-1.0-0 "
    assert [drawn_with in step for step in last if "apt-get install" in step] == [True]
    assert any(re.fullmatch(r"RUN apt-get update && .* rm -rf /var/lib/apt/lists", step) for step in last)
    assert [step for step in last if step.startswith("COPY ")] == [
        "COPY --from=made /opt/athena-backend /opt/athena-backend",
        "COPY --from=made /srv/athena-backend /srv/athena-backend",
    ]
    made = next(step for step in last if step.startswith("RUN groupadd --system --gid 10001 athena "))
    for part in (
        "useradd --system --uid 10001 --gid 10001",
        "--owner 10001 --group 10001 --mode 0700 /srv/athena-backend/media /var/lib/athena-backend",
        "rm -rf /usr/local/bin/pip* ",
        "/usr/bin/apt* /usr/bin/dpkg* /usr/bin/perl* /bin/bash",
    ):
        assert part in made, part
    # Who it is, by a number, is the last word before what runs.
    assert last[-7:] == [
        "WORKDIR /srv/athena-backend",
        "USER 10001:10001",
        "EXPOSE 8000",
        last[-4],
        "STOPSIGNAL SIGTERM",
        'ENTRYPOINT ["python", "deploy/start.py"]',
        'CMD ["./serve.sh"]',
    ]
    # The core is fetched with a secret lent to one step, which names the file and nothing of what is in it.
    lent = [step for step in first if "mythos_core_token" in step]
    assert len(lent) == 1 and "--mount=type=secret,id=mythos_core_token,required=true" in lent[0]
    for part in (
        "python -m venv --without-pip /opt/athena-backend",
        "install --no-cache-dir --requirement requirements.txt",
        "freeze > /opt/athena-backend/what-was-installed.txt",
    ):
        assert part in lent[0], part
    assert any(step.endswith("install --yes --no-install-recommends ca-certificates git") for step in first)
    assert {"WORKDIR /srv/athena-backend", "COPY requirements.txt ./", "COPY . ./"} <= set(first)
    prepared = next(step for step in first if step.startswith("RUN python -m compileall"))
    assert "chmod --recursive a+rX,go-w /srv/athena-backend /opt/athena-backend" in prepared


@pytest.mark.skipif(os.name == "nt" or not shutil.which("git"), reason="the build's own step, in its own shell")
def test_the_token_is_lent_to_the_private_source_alone(tmp_path):
    (tmp_path / "token").write_text("lent-for-one-step\n", encoding="utf-8")
    lent = next(step for step in _steps(IMAGE) if "mythos_core_token" in step)
    exports = re.search(r"export (GIT_TERMINAL_PROMPT=0 .*?}; f')", lent)[1]
    exports = exports.replace("/run/secrets/mythos_core_token", str(tmp_path / "token"))

    def told(host: str) -> str:
        asked = f"export {exports} GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null; git credential fill"
        ran = subprocess.run(
            ["sh", "-c", asked],
            input=f"protocol=https\nhost={host}\n\n",
            capture_output=True,
            encoding="utf-8",
            check=False,
        )
        return ran.stdout

    assert "password=lent-for-one-step" in told("github.com")
    assert "lent-for-one-step" not in told("files.pythonhosted.org")


def test_what_the_build_may_see():
    seen = [
        line
        for line in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    ]
    let_in = [line[1:] for line in seen if line.startswith("!") and "*" not in line]
    folders = "accounts ai_engine assurance audit claimsfile config deployment detection failsafe idempotency pentest"
    files = "requirements.txt manage.py serve.sh advisories.toml deploy/start.py deploy/health.py"
    assert seen[0] == "*" and set(let_in) == set(f"{folders} safety templates tools {files}".split())
    assert all((ROOT / name).exists() for name in let_in)
    kept_out = "__pycache__ *.py[cod] .env* *.key *.pem *.p12 *.pfx *.sqlite3 *.sqlite3-* *.db *.log *.pdf logs"
    assert seen[len(let_in) + 1 :] == [
        *("config/*", "!config/*.py", "detection/ml_models"),
        *(f"**/{one}" for one in kept_out.split()),
    ]


def test_no_secret_and_no_address_stands_in_them():
    said = "\n".join(line for text in (IMAGE, RUN) for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert not re.search(r"(KEY|TOKEN|SECRET|PASSWORD)\w*\s*[:=]\s*[\"']?[\w/+]", said.replace("GIT_CONFIG_KEY_0", ""))
    assert not re.search(r"ce_(op|rs|rr)_|gh[ps]_|github_pat_|@[\w-]+\.(com|ai)", said)
    assert set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", said)) == {"127.0.0.1", "0.0.0.0"}


# ------------------------------------------------------------------ the start
def test_a_secret_is_read_from_its_file_and_never_shown(tmp_path):
    for name, value in {
        "DJANGO_SECRET_KEY": "a-secret-of-this-test\n",  # pragma: allowlist secret - this test's own
        "CYBERENGINE_OPERATOR_KEY": "\n",
        "DJANGO_DB_PATH": "/elsewhere",
        "LD_PRELOAD": "/tmp/x.so",
        "notes": "for people",
    }.items():
        (tmp_path / name).write_text(value, encoding="utf-8")
    environment = {"DJANGO_DB_PATH": "/as/the/image/says"}
    said = start.values_from_files(environment, tmp_path)
    assert environment == {
        "DJANGO_DB_PATH": "/as/the/image/says",
        "DJANGO_SECRET_KEY": "a-secret-of-this-test",  # pragma: allowlist secret - this test's own
    }
    # What could not be used is said, one line each, and the start goes on: a stop is given here.
    assert len(said) == 4 and any("CYBERENGINE_OPERATOR_KEY was passed over: it is empty" in line for line in said)
    assert "a-secret" not in "".join(said) and "/elsewhere" not in "".join(said)


def test_the_variables_in_the_files_are_the_ones_the_service_reads(tmp_path):
    variables = _variables()
    assert variables["HOME"] == "/tmp" and variables["PYTHONDONTWRITEBYTECODE"] == "1"
    assert variables["PYTHONUNBUFFERED"] == "1" and variables["PATH"].startswith("/opt/athena-backend/bin:")
    given = BACKEND["environment"]
    assert set(given) == {"DJANGO_ALLOWED_HOSTS", "ATHENA_BIND", "WEB_CONCURRENCY", "CYBERENGINE_URL"}
    assert given["DJANGO_ALLOWED_HOSTS"].startswith("${DJANGO_ALLOWED_HOSTS:?")
    assert "${ATHENA_BIND:-" in SERVE and given["ATHENA_BIND"] == "0.0.0.0:8000"
    assert "${WEB_CONCURRENCY:-" in SERVE and int(given["WEB_CONCURRENCY"]) >= 3
    # The other three are read as the service starts: a process of its own says what became of them.
    program = (
        "import django; django.setup()\n"
        "from django.conf import settings\n"
        "from django.db import connection\n"
        "from django.test import Client\n"
        "connection.cursor().execute('create table was_here (x)')\n"
        "assert settings.CYBERENGINE_URL == 'http://athena-engine:8099'\n"
        "asked = lambda host: Client().get('/api/health/', secure=True, HTTP_HOST=host).status_code\n"
        "assert (asked('athena-backend'), asked('elsewhere.example')) == (200, 400)\n"
    )
    database = tmp_path / "athena.sqlite3"
    environment = {k: v for k, v in os.environ.items() if not k.startswith(("DJANGO_", "CYBERENGINE_"))} | {
        "DJANGO_SETTINGS_MODULE": "config.settings",
        "DJANGO_SECRET_KEY": "only-for-this-test-" + "0123456789" * 5,  # pragma: allowlist secret - this test's own
        "DJANGO_DB_PATH": str(database),
        "DJANGO_ALLOWED_HOSTS": "athena-backend",
        "CYBERENGINE_URL": given["CYBERENGINE_URL"],
    }
    ran = subprocess.run(
        [sys.executable, "-B", "-c", program],
        cwd=ROOT,
        env=environment,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert ran.returncode == 0, ran.stderr[-2000:]
    with sqlite3.connect(database) as kept:
        assert kept.execute("select count(*) from sqlite_master where name = 'was_here'").fetchone() == (1,)
