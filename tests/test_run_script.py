"""scripts/run.sh is how a new install starts, so it gets its own check."""
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _install(tmp_path):
    """A copy of the repo's layout whose venv python is a link, as venv makes it."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "server").mkdir()
    (tmp_path / "venv" / "bin").mkdir(parents=True)
    shutil.copy(ROOT / "scripts" / "run.sh", tmp_path / "scripts" / "run.sh")
    system = tmp_path / "system-python"
    system.write_text('#!/bin/sh\necho "$0" "$@"\n')
    system.chmod(0o755)
    link = tmp_path / "venv" / "bin" / "python"
    link.symlink_to(system)
    return link


def _run(tmp_path, cwd, **env):
    base = {k: v for k, v in os.environ.items() if not k.startswith("COUCHDECK_")}
    return subprocess.run(["bash", str(tmp_path / "scripts" / "run.sh")], cwd=cwd,
                          env={**base, **env}, capture_output=True, text=True, timeout=20)


def test_run_uses_the_venv_python_not_what_it_links_to(tmp_path):
    link = _install(tmp_path)
    r = _run(tmp_path, "/")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split()[0] == str(link)
    assert "--host 127.0.0.1 --port 3320" in r.stdout


def test_run_takes_a_relative_python(tmp_path):
    link = _install(tmp_path)
    r = _run(tmp_path, tmp_path, COUCHDECK_PYTHON="venv/bin/python")
    assert r.returncode == 0, r.stderr
    assert r.stdout.split()[0] == str(link)
