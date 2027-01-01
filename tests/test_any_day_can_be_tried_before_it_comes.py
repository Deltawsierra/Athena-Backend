"""``tools/on_a_far_day.sh`` puts a command and everything it starts on another day, and leaves this machine's own
day, its waits and the command's own ending alone."""

import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "on_a_far_day.sh"
# A child with an emptied environment, as a suite starts many.
ASK = (
    "import subprocess, sys, time\n"
    "begun = time.monotonic(); time.sleep(0.05); waited = time.monotonic() - begun\n"
    "child = subprocess.run([sys.executable, '-c', 'import datetime; print(datetime.datetime.now(datetime.UTC).date())'],"
    " env={}, capture_output=True, text=True, check=True).stdout.strip()\n"
    "print(time.strftime('%Y-%m-%d', time.gmtime()), child, waited < 60)\n"
)


# The runner's tests are not root's, and it lets them be. Elsewhere nobody is asked for a password.
AS_ROOT = ["sudo", "-n"] if os.environ.get("GITHUB_ACTIONS") == "true" and sys.platform == "linux" and os.geteuid() != 0 else []


def _on(day, *command, first=AS_ROOT):
    return subprocess.run([*first, str(TOOL), day, *command], capture_output=True, text=True, timeout=120)


@pytest.mark.parametrize("day", ["2028-02-29", "2038-01-20"])
def test_a_command_and_its_children_are_on_that_day_and_this_machine_is_not(day):
    answer = _on(day, sys.executable, "-c", ASK)
    if answer.returncode == 97:
        pytest.skip("this machine does not let a run have a day of its own (Linux, root, gcc and unshare are needed)")
    assert answer.returncode == 0, answer.stderr
    assert answer.stdout.split() == [day, day, "True"]
    assert datetime.now(UTC).date().isoformat() != day
    assert _on(day, "false").returncode == 1, "the command's own ending is kept"


def test_where_a_day_cannot_be_set_it_says_so_and_nothing_runs(tmp_path):
    ran, without = tmp_path / "ran", tmp_path / "bin"
    without.mkdir()
    (without / "unshare").write_text("#!/bin/sh\necho 'unshare: unshare failed: Operation not permitted' >&2\nexit 1\n")
    (without / "unshare").chmod(0o755)
    answer = _on("2028-02-29", "touch", str(ran), first=["env", f"PATH={without}{os.pathsep}{os.environ['PATH']}"])
    assert answer.returncode == 97 and "needs Linux, root and unshare" in answer.stderr
    assert not ran.exists()


@pytest.mark.parametrize("day", ["tomorrow", "2027-02-30", "2028-02-29; true", ""])
def test_what_is_no_day_is_refused_and_nothing_runs(day, tmp_path):
    ran = tmp_path / "ran"
    assert _on(day, "touch", str(ran)).returncode == 97
    assert not ran.exists()
