"""Sessions survive the tmux server: a reboot, a crash, `tmux kill-server`.

The list is written to a file while tmux is up. When the server it was taken
from is gone, those sessions are shown as saved, and opening one starts it
again in its directory with the agent's resume command.

No test here stops the real tmux server. A lost server is a changed server id,
so the merge is tested as a pure function and the endpoints against a state
file written by the test.
"""
import json
import os
import time
from pathlib import Path

import pytest

from conftest import SESSIONS_STATE, live_sessions, tmux

SID = "4bad872d-cae0-4348-9f89-866fdd30b9dc"


def app_module():
    import app
    return app


def entry(**over):
    e = {"created": 100, "activity": 200, "command": "claude", "path": "/x", "preview": ["hello"]}
    e.update(over)
    return e


def save(saved=None, live=None, server="1:1"):
    SESSIONS_STATE.write_text(json.dumps({"server": server, "live": live or {}, "saved": saved or {}}))


def state():
    return json.loads(SESSIONS_STATE.read_text())


def pane_text(name):
    # -J: a long line wraps at the pane width; read it back whole.
    return tmux("capture-pane", "-p", "-J", "-t", f"={name}:").stdout


@pytest.fixture
def fake_launchers(tmp_path, monkeypatch):
    """Launchers whose lines only echo, so a restore can be read off the pane."""
    path = tmp_path / "launchers.json"
    path.write_text(json.dumps([
        {"id": "both", "label": "Both", "template": "echo GDSTART-{name}",
         "resume": "echo GDRESUME-{session}-{name}", "continue": "echo GDCONT-{name}"},
        {"id": "cont", "label": "Continue only", "template": "echo GDSTART2", "continue": "echo GDCONT2"},
        {"id": "plain", "label": "Neither", "template": "echo GDPLAIN-{name}"},
        {"id": "shell", "label": "Shell only", "template": ""},
    ]))
    monkeypatch.setenv("COUCHDECK_LAUNCHERS", str(path))
    return path


# --- the merge ---------------------------------------------------------------

def test_a_session_closed_on_a_living_server_is_dropped_after_one_round():
    m = app_module()._merge_snapshot
    s = {"server": "1:1", "live": {"a": entry(), "b": entry()}, "saved": {}}
    s = m(s, "1:1", {"a": entry()}, 10)
    assert s["live"]["b"]["missing"] == 10, "kept one round, in case the server is going down"
    assert s["saved"] == {}
    s = m(s, "1:1", {"a": entry()}, 40)
    assert set(s["live"]) == {"a"} and s["saved"] == {}


def test_a_lost_server_moves_everything_to_saved():
    m = app_module()._merge_snapshot
    s = {"server": "1:1", "live": {"a": entry(), "b": entry(launcher="both")}, "saved": {}}
    s = m(s, None, {}, 50)
    assert s["server"] is None and s["live"] == {}
    assert set(s["saved"]) == {"a", "b"}
    assert s["saved"]["b"]["launcher"] == "both" and s["saved"]["b"]["lost"] == 50


def test_sessions_seen_vanishing_before_the_server_did_are_saved_too():
    """Shutdown looks like sessions closing one by one, then the server."""
    m = app_module()._merge_snapshot
    s = {"server": "1:1", "live": {"a": entry(), "b": entry()}, "saved": {}}
    s = m(s, "1:1", {"a": entry()}, 10)
    s = m(s, None, {}, 40)
    assert set(s["saved"]) == {"a", "b"}
    assert "missing" not in s["saved"]["b"]


def test_a_new_server_keeps_the_old_sessions_saved_and_lists_its_own():
    m = app_module()._merge_snapshot
    s = {"server": "1:1", "live": {"a": entry(), "main": entry(command="bash")}, "saved": {}}
    s = m(s, "2:9", {"main": entry(created=900, command="bash")}, 60)
    assert set(s["saved"]) == {"a"}, "main is running again, so it is not also saved"
    assert set(s["live"]) == {"main"} and s["server"] == "2:9"


def test_saved_sessions_outlive_later_snapshots():
    m = app_module()._merge_snapshot
    s = {"server": None, "live": {}, "saved": {"a": entry(lost=5)}}
    for now in (30, 60, 90):
        s = m(s, "2:9", {"other": entry()}, now)
    assert set(s["saved"]) == {"a"}


def test_launcher_is_carried_only_for_the_same_session():
    m = app_module()._merge_snapshot
    s = {"server": "1:1", "live": {"a": entry(launcher="both")}, "saved": {}}
    assert m(s, "1:1", {"a": entry()}, 1)["live"]["a"]["launcher"] == "both"
    reused = m(s, "1:1", {"a": entry(created=999)}, 1)["live"]["a"]
    assert "launcher" not in reused, "a new session under an old name is not that launcher"


def test_a_failed_capture_does_not_erase_the_last_status():
    m = app_module()._merge_snapshot
    s = {"server": "1:1", "live": {"a": entry(preview=["where we were"])}, "saved": {}}
    assert m(s, "1:1", {"a": entry(preview=[])}, 1)["live"]["a"]["preview"] == ["where we were"]


# --- reading the state file --------------------------------------------------

@pytest.mark.parametrize("body", ["", "not json", "[]", '{"saved": []}', '{"saved": {"ok": 3}}'])
def test_a_broken_state_file_reads_as_empty(client, body):
    SESSIONS_STATE.write_text(body)
    assert app_module()._read_sessions_state()["saved"] == {}
    assert client.get("/api/sessions").status_code == 200


def test_names_tmux_could_not_take_back_are_ignored():
    save(saved={"-rf": entry(), "$1": entry(), "fine": entry()})
    assert set(app_module()._read_sessions_state()["saved"]) == {"fine"}


# --- the snapshot against real tmux ------------------------------------------

def test_snapshot_records_a_running_session(client, session_name, projects_root, monkeypatch):
    m = app_module()
    monkeypatch.setattr(m, "_system_stopping", lambda: False)
    name = session_name()
    assert tmux("new-session", "-d", "-s", name, "-c", str(projects_root / "alpha")).returncode == 0
    m._snapshot_sessions()
    e = state()["live"][name]
    assert Path(e["path"]).resolve() == (projects_root / "alpha").resolve()
    assert e["command"] in m._SHELLS
    assert state()["server"]


def test_no_snapshot_while_the_machine_shuts_down(client, session_name, monkeypatch):
    m = app_module()
    monkeypatch.setattr(m, "_system_stopping", lambda: True)
    save(live={"keep": entry()})
    m._snapshot_sessions()
    assert set(state()["live"]) == {"keep"}


def test_claude_conversation_ids_come_from_live_processes_only(tmp_path, monkeypatch):
    m = app_module()
    d = tmp_path / "sessions"
    d.mkdir()
    (d / "1.json").write_text(json.dumps(
        {"pid": os.getpid(), "sessionId": SID, "tmux": "x:@1.%7", "startedAt": 5}))
    (d / "2.json").write_text(json.dumps(
        {"pid": 2 ** 22 + 12345, "sessionId": SID.replace("4", "5"), "tmux": "x:@1.%8", "startedAt": 5}))
    (d / "3.json").write_text(json.dumps(
        {"pid": os.getpid(), "sessionId": "x; rm -rf ~", "tmux": "x:@1.%9", "startedAt": 5}))
    (d / "4.json").write_text("garbage")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    assert m._claude_sessions_by_pane() == {"%7": SID}


# --- which launcher ----------------------------------------------------------

def test_launcher_is_inferred_from_the_pane_command(fake_launchers):
    m = app_module()
    fake_launchers.write_text(json.dumps([
        {"id": "claude", "label": "C", "template": "claude --remote-control {name}"},
        {"id": "grok-work", "label": "G", "template": "grok-work"},
        {"id": "cursor", "label": "Cu", "template": "env -u X cursor-agent"},
        {"id": "shell", "label": "S", "template": ""},
    ]))
    assert m._infer_launcher("claude")["id"] == "claude"
    assert m._infer_launcher("grok")["id"] == "grok-work", "a wrapper named after the program"
    assert m._infer_launcher("python3") is None
    assert m._infer_launcher("") is None


def test_one_program_behind_several_launchers_is_not_guessed(fake_launchers):
    """`wrap fast` and `wrap other` both run `wrap`. Picking the first would bring
    a conversation back on the wrong model."""
    m = app_module()
    fake_launchers.write_text(json.dumps([
        {"id": "a", "label": "A", "template": "wrap fast", "continue": "wrap fast --continue"},
        {"id": "b", "label": "B", "template": "wrap other", "continue": "wrap other --continue"},
        {"id": "codex", "label": "Codex", "template": "codex"},
    ]))
    assert m._infer_launcher("wrap") is None
    assert m._infer_launcher("codex")["id"] == "codex"
    # The launcher the deck recorded at creation is still used.
    assert m._saved_launcher(entry(command="wrap", launcher="b"))["id"] == "b"
    assert m._saved_launcher(entry(command="wrap")) is None


def test_a_wrapper_script_is_told_from_an_idle_shell(client, session_name, tmp_path, fake_launchers, monkeypatch):
    """`#!/usr/bin/env bash` wrappers show as `bash` in tmux, like a shell at
    its prompt. The foreground process says which, and its command line says
    which of two launchers sharing that wrapper it was."""
    m = app_module()
    monkeypatch.setattr(m, "_system_stopping", lambda: False)
    wrapper = tmp_path / "gdwrap"
    wrapper.write_text("#!/usr/bin/env bash\nsleep 300\n")
    wrapper.chmod(0o755)
    fake_launchers.write_text(json.dumps([
        {"id": "one", "label": "One", "template": f"{wrapper} one", "continue": f"{wrapper} one --continue"},
        {"id": "two", "label": "Two", "template": f"{wrapper} two", "continue": f"{wrapper} two --continue"},
    ]))
    busy, idle = session_name(), session_name()
    for n in (busy, idle):
        assert tmux("new-session", "-d", "-s", n).returncode == 0
    tmux("send-keys", "-t", f"={busy}:", f"{wrapper} two", "Enter")
    for _ in range(50):   # the shell may take a while to start on a busy machine
        time.sleep(0.2)
        m._snapshot_sessions()
        live = state()["live"]
        if live[busy].get("prompt") is False and live[busy].get("guess"):
            break
    assert live[busy]["command"] == "bash", "the case this is about"
    assert live[busy]["prompt"] is False and live[busy]["guess"] == "two"
    assert live[idle]["prompt"] is True and "guess" not in live[idle]
    assert m._saved_launcher(live[busy])["id"] == "two"
    assert m._saved_launcher(live[idle]) is None
    assert m._resume_command(busy, live[busy], m._saved_launcher(live[busy])) == f"{wrapper} two --continue"


def test_command_lines_are_matched_to_templates(fake_launchers):
    m = app_module()
    fake_launchers.write_text(json.dumps([
        {"id": "claude", "label": "C", "template": "claude --remote-control {name}"},
        {"id": "fast", "label": "V", "template": "wrap fast"},
        {"id": "two", "label": "Q", "template": "wrap fast-two"},
        {"id": "cursor", "label": "Cu", "template": 'env -u A -u B HOME2="$HOME/x" cursor-agent'},
        {"id": "shell", "label": "S", "template": ""},
    ]))
    g = m._guess_launcher
    assert g(["bash", "/opt/tools/wrap", "fast-two"]) == "two"
    assert g(["bash", "/opt/tools/wrap", "fast", "--continue"]) == "fast"
    assert g(["bash", "/opt/tools/wrap", "slow"]) is None, "an agent with no launcher"
    assert g(["claude", "--remote-control", "proj-claude", "--resume", SID]) == "claude"
    assert g(["/usr/bin/cursor-agent"]) == "cursor"
    assert g(["claude"]) is None, "shorter than the template; the command name decides later"
    assert g(["bash", "-c", "wrap fast"]) is None
    assert g([]) is None


def test_a_session_left_at_a_shell_has_no_launcher(fake_launchers):
    m = app_module()
    assert m._saved_launcher(entry(command="bash", launcher="both")) is None
    assert m._saved_launcher(entry(command="echo", launcher="both"))["id"] == "both"
    assert m._saved_launcher(entry(command="", launcher="both"))["id"] == "both"


# --- the deck's list ---------------------------------------------------------

def test_saved_sessions_are_listed_after_the_live_ones(client, session_name):
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    save(saved={"gdtest-gone": entry(preview=["last line"])})
    sessions = client.get("/api/sessions").json()["sessions"]
    names = [s["name"] for s in sessions]
    assert names.index(name) < names.index("gdtest-gone")
    gone = sessions[names.index("gdtest-gone")]
    assert gone["saved"] is True and gone["attached"] is False
    assert gone["preview"] == ["last line"] and gone["command"] == "claude"
    assert "saved" not in sessions[names.index(name)]


def test_a_saved_name_that_is_running_is_listed_once(client, session_name):
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    save(saved={name: entry()})
    names = [s["name"] for s in client.get("/api/sessions").json()["sessions"]]
    assert names.count(name) == 1


# --- restore -----------------------------------------------------------------

def restore(client, name, projects_root, **over):
    save(saved={name: entry(path=str(projects_root / "alpha"), **over)})
    r = client.post(f"/api/sessions/{name}/restore")
    time.sleep(0.4)
    return r


def test_restore_resumes_the_agents_own_conversation(client, session_name, projects_root, fake_launchers):
    name = session_name()
    r = restore(client, name, projects_root, command="echo", launcher="both", agent=SID)
    assert r.status_code == 200, r.text
    assert r.json() == {"ok": True, "name": name, "resumed": True, "pending": None}
    assert f"GDRESUME-{SID}-{name}" in pane_text(name)
    path = tmux("list-panes", "-t", f"={name}", "-F", "#{pane_current_path}").stdout.strip()
    assert Path(path).resolve() == (projects_root / "alpha").resolve()
    st = state()
    assert name not in st["saved"]
    assert st["live"][name]["launcher"] == "both", "so the next reboot can resume it again"


def test_restore_without_an_id_continues_the_latest(client, session_name, projects_root, fake_launchers):
    name = session_name()
    r = restore(client, name, projects_root, command="echo", launcher="both")
    assert r.json()["resumed"] is True
    text = pane_text(name)
    assert f"GDCONT-{name}" in text and "GDRESUME" not in text


def test_a_bad_conversation_id_is_never_typed(client, session_name, projects_root, fake_launchers):
    name = session_name()
    restore(client, name, projects_root, command="echo", launcher="both", agent="x; echo GDPWNED")
    text = pane_text(name)
    assert "GDPWNED" not in text and f"GDCONT-{name}" in text


def test_a_launcher_that_cannot_resume_waits_in_the_compose_box(client, session_name, projects_root, fake_launchers):
    name = session_name()
    r = restore(client, name, projects_root, command="echo", launcher="plain")
    body = r.json()
    assert body["resumed"] is False and body["pending"] == f"echo GDPLAIN-{name}"
    assert "GDPLAIN" not in pane_text(name), "returned for the compose box, not run"


def test_a_saved_shell_comes_back_as_a_shell(client, session_name, projects_root, fake_launchers):
    name = session_name()
    r = restore(client, name, projects_root, command="bash", launcher="both")
    assert r.json() == {"ok": True, "name": name, "resumed": False, "pending": None}
    assert "GD" not in pane_text(name)
    assert name in live_sessions()


def test_restore_refuses_a_directory_that_is_gone(client, session_name, projects_root, fake_launchers):
    name = session_name()
    save(saved={name: entry(path=str(projects_root / "no-such-dir"))})
    r = client.post(f"/api/sessions/{name}/restore")
    assert r.status_code == 409 and "gone" in r.json()["detail"]
    assert name not in live_sessions()
    assert name in state()["saved"], "still there to forget, or to resume once the directory is back"


@pytest.mark.parametrize("path", [None, 7, "", "relative/dir"])
def test_restore_survives_a_mangled_path(client, session_name, path):
    name = session_name()
    save(saved={name: entry(path=path)})
    r = client.post(f"/api/sessions/{name}/restore")
    assert r.status_code == 409
    assert name not in live_sessions()


def test_restore_of_an_unknown_name_starts_nothing(client):
    before = set(live_sessions())
    assert client.post("/api/sessions/gdtest-never/restore").status_code == 404
    assert client.post("/api/sessions/-bad/restore").status_code in (400, 404)
    assert set(live_sessions()) == before


def test_restore_of_one_already_running_leaves_it_alone(client, session_name, projects_root, fake_launchers):
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    save(saved={name: entry(path=str(projects_root / "alpha"), command="echo", launcher="both")})
    r = client.post(f"/api/sessions/{name}/restore")
    assert r.status_code == 200 and r.json()["resumed"] is False
    time.sleep(0.3)
    assert "GD" not in pane_text(name)
    assert name not in state()["saved"]


# --- forget, and names -------------------------------------------------------

def test_delete_forgets_a_saved_session(client):
    save(saved={"gdtest-gone": entry(), "gdtest-kept": entry()})
    assert client.delete("/api/sessions/gdtest-gone").status_code == 200
    assert set(state()["saved"]) == {"gdtest-kept"}
    assert client.delete("/api/sessions/gdtest-gone").status_code == 404


def test_a_killed_session_does_not_come_back(client, session_name, monkeypatch):
    m = app_module()
    monkeypatch.setattr(m, "_system_stopping", lambda: False)
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    m._snapshot_sessions()
    assert name in state()["live"]
    assert client.delete(f"/api/sessions/{name}").status_code == 200
    assert name not in state()["live"]
    # Even if the server were lost right now, it is not there to be saved.
    after = m._merge_snapshot(m._read_sessions_state(), None, {}, 1)
    assert name not in after["saved"]


def test_create_refuses_the_name_of_a_saved_session(client, session_name):
    name = session_name()
    save(saved={name: entry()})
    r = client.post("/api/sessions", json={"name": name, "launcher": "shell"})
    assert r.status_code == 409 and "saved" in r.json()["detail"]
    assert name not in live_sessions()


def test_create_records_the_launcher(client, session_name, fake_launchers):
    name = session_name()
    r = client.post("/api/sessions", json={"name": name, "project": "alpha", "launcher": "plain"})
    assert r.status_code == 200, r.text
    assert state()["live"][name]["launcher"] == "plain"
    bare = session_name()
    client.post("/api/sessions", json={"name": bare, "launcher": "shell"})
    assert "launcher" not in state()["live"][bare]


# --- launcher config ---------------------------------------------------------

def test_default_launchers_can_all_be_brought_back():
    for l in app_module().LAUNCHERS:
        if l["template"]:
            assert l.get("resume") or l.get("continue"), f"{l['id']} would come back as a bare shell"


def test_resume_lines_are_read_from_the_config(fake_launchers):
    by_id = {l["id"]: l for l in app_module().launchers()}
    assert by_id["both"]["resume"].startswith("echo GDRESUME")
    assert "continue" not in by_id["plain"]


def test_resume_lines_are_not_sent_to_the_page(client, fake_launchers):
    for l in client.get("/api/launchers").json()["launchers"]:
        assert "resume" not in l and "continue" not in l and "template" not in l


# --- groups in the deck: one per CLI -----------------------------------------

def test_kinds_follow_the_launcher_list_and_end_with_shell(fake_launchers):
    a = app_module()
    kinds = a.session_kinds(a.launchers())
    assert [k["id"] for k in kinds] == ["both", "cont", "plain", "shell"]
    assert kinds[0]["color"] == a.KIND_PALETTE[0] and kinds[2]["color"] == a.KIND_PALETTE[2]
    assert kinds[-1] == {"id": "shell", "label": "Shell", "color": None}


def test_a_launcher_may_name_its_own_colour(tmp_path, monkeypatch):
    path = tmp_path / "launchers.json"
    path.write_text(json.dumps([
        {"id": "a", "label": "A", "template": "echo a", "color": "#123abc"},
        {"id": "b", "label": "B", "template": "echo b"},
    ]))
    monkeypatch.setenv("COUCHDECK_LAUNCHERS", str(path))
    a = app_module()
    kinds = a.session_kinds(a.launchers())
    assert kinds[0]["color"] == "#123abc"
    assert kinds[1]["color"] == a.KIND_PALETTE[1], "the palette goes by place, not by what is left"


@pytest.mark.parametrize("color", ["red", "#12345", "#12345g", "url(x)", "#123abc;background:red", 7])
def test_a_colour_that_is_not_a_hex_colour_is_refused(tmp_path, monkeypatch, color):
    """It ends up in a style property in the page. A bad file falls back to the
    default launchers, as for any other mistake in it."""
    path = tmp_path / "launchers.json"
    path.write_text(json.dumps([{"id": "evil", "label": "E", "template": "echo e", "color": color}]))
    monkeypatch.setenv("COUCHDECK_LAUNCHERS", str(path))
    a = app_module()
    assert "evil" not in [l["id"] for l in a.launchers()]


def test_session_kind_reads_the_snapshot_then_the_command(fake_launchers):
    a = app_module()
    ls = a.launchers()
    kind = a._session_kind
    assert kind(entry(command="bash", launcher="both", prompt=False), "bash", ls) == "both"
    assert kind(entry(command="bash", guess="cont", prompt=False), "bash", ls) == "cont"
    assert kind(entry(command="bash", launcher="both", prompt=True), "bash", ls) == "shell", \
        "the agent has exited: it is a shell now"
    assert kind(entry(command="vim", prompt=False), "vim", ls) == "shell"
    assert kind(entry(command="bash", launcher="shell", prompt=False), "bash", ls) == "shell"
    # No snapshot line yet (a session a few seconds old, started by hand).
    assert kind(None, "echo", ls) == "shell", "three launchers start with echo: no guessing"
    assert kind(None, "bash", ls) == "shell"


def test_the_list_names_a_kind_for_live_and_saved_sessions(client, session_name, fake_launchers):
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    save(live={name: entry(command="bash", launcher="plain", prompt=False)},
         saved={"gdtest-gone": entry(command="bash", launcher="cont", prompt=False),
                "gdtest-sh": entry(command="bash", prompt=True)})
    data = client.get("/api/sessions").json()
    assert [k["id"] for k in data["kinds"]] == ["both", "cont", "plain", "shell"]
    by = {s["name"]: s["kind"] for s in data["sessions"]}
    assert by[name] == "plain" and by["gdtest-gone"] == "cont" and by["gdtest-sh"] == "shell"
    assert all(s["kind"] in {k["id"] for k in data["kinds"]} for s in data["sessions"])


def test_one_failed_tmux_call_does_not_lose_the_launcher():
    """A tmux call that fails looks like a lost server for one round."""
    m = app_module()._merge_snapshot
    now = {"created": 5, "activity": 5, "command": "node", "path": "/p", "preview": ["x"]}
    state = {"server": "1:1", "live": {"a": {**now, "launcher": "claude"}}, "saved": {}}
    state = m(state, None, {}, 10)
    assert "a" in state["saved"]
    state = m(state, "1:1", {"a": dict(now)}, 40)
    assert state["live"]["a"]["launcher"] == "claude" and state["saved"] == {}


def test_the_state_file_is_private(client):
    """It holds lines from every screen."""
    app = app_module()
    path = app._sessions_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}")
    path.chmod(0o644)
    left = path.with_suffix(path.suffix + ".tmp")   # left behind by a crash
    left.write_text("{}")
    left.chmod(0o644)
    with app._state_lock:
        app._write_sessions_state({"server": None, "live": {}, "saved": {}})
    assert path.stat().st_mode & 0o777 == 0o600
