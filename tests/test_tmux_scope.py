"""The first new-session of a fresh tmux server runs in its own systemd scope.

Otherwise the server forks inside couchdeck.service's cgroup, and restarting
couchdeck kills every tmux session.
"""
import subprocess

from conftest import load_app  # noqa: F401  (puts server/ on sys.path)
import importlib


envs = []


def _app(monkeypatch, server_running, have_systemd_run=True, scoped_rc=0):
    app = importlib.import_module("app")
    calls = []
    envs.clear()

    def fake_run(argv, **kw):
        calls.append(argv)
        envs.append(kw.get("env"))
        rc = scoped_rc if argv[0] == "systemd-run" else 0
        return subprocess.CompletedProcess(argv, rc, "", "bus down" if rc else "")

    monkeypatch.setattr(app, "_tmux_server_running", lambda: server_running)
    monkeypatch.setattr(app.shutil, "which", lambda n: "/usr/bin/systemd-run" if have_systemd_run else None)
    monkeypatch.setattr(app.subprocess, "run", fake_run)
    return app, calls


def test_no_server_starts_in_scope(monkeypatch):
    app, calls = _app(monkeypatch, server_running=False)
    app.tmux_new_session("-d", "-s", "x")
    assert len(calls) == 1
    argv = calls[0]
    assert argv[:4] == ["systemd-run", "--user", "--scope", "--quiet"]
    assert argv[-4:] == ["tmux", "new-session", "-d", "-s", "x"][-4:]
    assert argv[argv.index("tmux"):] == ["tmux", "new-session", "-d", "-s", "x"]


def test_running_server_is_not_wrapped(monkeypatch):
    app, calls = _app(monkeypatch, server_running=True)
    app.tmux_new_session("-d", "-s", "x")
    assert calls == [["tmux", "new-session", "-d", "-s", "x"]]


def test_no_systemd_run_falls_back(monkeypatch):
    app, calls = _app(monkeypatch, server_running=False, have_systemd_run=False)
    app.tmux_new_session("-d", "-s", "x")
    assert calls == [["tmux", "new-session", "-d", "-s", "x"]]


def test_scope_failure_retries_unwrapped(monkeypatch):
    app, calls = _app(monkeypatch, server_running=False, scoped_rc=1)
    r = app.tmux_new_session("-d", "-s", "x")
    assert calls[0][0] == "systemd-run"
    assert calls[1] == ["tmux", "new-session", "-d", "-s", "x"]
    assert r.returncode == 0


def test_service_settings_stay_out_of_the_tmux_server(monkeypatch):
    monkeypatch.setenv("COUCHDECK_TAILSCALE_USERS", "someone@example.com")
    monkeypatch.setenv("PROJECTS_ROOT", "/somewhere")
    for running in (False, True):
        app, _ = _app(monkeypatch, server_running=running)
        app.tmux_new_session("-d", "-s", "x")
        assert envs and all(e is not None for e in envs)
        for e in envs:
            assert "PROJECTS_ROOT" not in e
            assert not [k for k in e if k.startswith("COUCHDECK_")]
            assert "PATH" in e
