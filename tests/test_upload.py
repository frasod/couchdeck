"""Uploading a file into a session's directory, for the agent to look at.

The file must land inside `.uploads/` of the directory the session is in and
nowhere else, whatever the name says; it must stay out of git; and it must
never replace a file that is already there.
"""
import subprocess

import pytest

from conftest import tmux


@pytest.fixture
def in_project(client, session_name, projects_root):
    name = session_name()
    folder = projects_root / f"upl-{name}"   # one per test: the root is shared
    folder.mkdir()
    assert tmux("new-session", "-d", "-s", name, "-c", str(folder)).returncode == 0
    return name, folder


def post(client, name, filename, body):
    return client.post(f"/api/sessions/{name}/upload", params={"filename": filename}, content=body)


def test_upload_lands_in_the_sessions_uploads_folder(client, in_project):
    name, folder = in_project
    r = post(client, name, "shot 1.png", b"\x89PNG data")
    assert r.status_code == 200, r.text
    d = r.json()
    saved = folder / ".uploads" / d["name"]
    assert d["path"] == str(saved.resolve()) and d["size"] == 9
    assert saved.read_bytes() == b"\x89PNG data"
    assert d["name"].endswith("-shot-1.png")
    assert saved.stat().st_mode & 0o777 == 0o600


def test_upload_never_leaves_the_folder_whatever_the_name(client, in_project):
    name, folder = in_project
    for evil in ("../../escape.txt", "/etc/cron.d/x", "..\\..\\win.txt", ".bashrc", "a/b/../../c", "", "...", "\x00nul"):
        r = post(client, name, evil, b"x")
        assert r.status_code == 200, (evil, r.text)
        saved = (folder / ".uploads" / r.json()["name"]).resolve()
        assert saved.parent == (folder / ".uploads").resolve()
        assert "/" not in r.json()["name"] and not r.json()["name"].startswith(".")
    assert not (folder / "escape.txt").exists() and not (folder.parent / "escape.txt").exists()
    assert sorted(p.name for p in folder.iterdir()) == [".uploads"]


def test_upload_never_replaces_a_file(client, in_project):
    name, folder = in_project
    a = post(client, name, "same.txt", b"one").json()
    b = post(client, name, "same.txt", b"two").json()
    assert a["name"] != b["name"]
    assert (folder / ".uploads" / a["name"]).read_bytes() == b"one"
    assert (folder / ".uploads" / b["name"]).read_bytes() == b"two"


def test_uploads_stay_out_of_git(client, in_project):
    name, folder = in_project
    subprocess.run(["git", "init", "-q"], cwd=folder, check=True)
    post(client, name, "secret.pdf", b"%PDF")
    status = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all"],
                            cwd=folder, capture_output=True, text=True).stdout
    assert status.strip() == ""


def test_upload_refuses_empty_too_large_and_unknown(client, in_project, monkeypatch):
    import app
    name, folder = in_project
    assert post(client, name, "empty.txt", b"").status_code == 400
    monkeypatch.setattr(app, "UPLOAD_MAX", 10)
    assert post(client, name, "big.bin", b"x" * 11).status_code == 413
    left = [p.name for p in (folder / ".uploads").iterdir() if p.name != ".gitignore"]
    assert left == []   # nothing half-written stays behind
    assert post(client, "no-such-session-xyz", "a.txt", b"x").status_code == 404
    assert post(client, "bad name!", "a.txt", b"x").status_code in (400, 404)


def test_upload_refuses_an_uploads_folder_that_is_a_link(client, in_project, tmp_path):
    name, folder = in_project
    (folder / ".uploads").symlink_to(tmp_path)
    assert post(client, name, "a.txt", b"x").status_code == 400
    assert list(tmp_path.iterdir()) == []


def test_upload_is_a_write_so_another_origin_is_refused(client, in_project):
    name, _ = in_project
    r = client.post(f"/api/sessions/{name}/upload", params={"filename": "a.txt"}, content=b"x",
                    headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_page_has_an_upload_button_that_only_fills_the_box():
    from pathlib import Path
    page = (Path(__file__).parent.parent / "server/static/index.html").read_text()
    assert 'id="attachBtn"' in page and 'id="attachInput" multiple hidden' in page
    js = page[page.index("attachInput.onchange"):]
    js = js[:js.index("const sendBtn")]
    assert "/upload?filename=" in js and "composeEl.value" in js
    assert "send(" not in js   # the path is offered, never sent on its own
