"""The copy sheet: pane text with the agent's own line wrapping undone, and the
commands in it. The screens below are trimmed from a real Claude Code pane at
46 columns, the width of a phone.
"""
import time

from app import find_commands, unwrap_lines
from conftest import tmux

W = 46
PLAIN = [
    "● Here is the command to start the local",
    "  server:",
    "",
    "  cd ~/projects/someverylongdirectoryname &&",
    "  python3 -m http.server 8787 --bind 127.0.0.1",
    "  --directory                               ",
    "  ~/projects/another/deep/path/here",
    "",
    "  If the service needs a restart afterward,",
    "  run sudo systemctl restart example.service ",
    "  --no-block.                            ",
]
ANSI = PLAIN[:8] + [
    "  If the service needs a restart afterward,",
    "  run \x1b[38;5;105msudo systemctl restart example.service ",
    "\x1b[39m  \x1b[38;5;105m--no-block\x1b[39m.                            ",
]
BLOCK = ("cd ~/projects/someverylongdirectoryname && python3 -m http.server 8787"
         " --bind 127.0.0.1 --directory ~/projects/another/deep/path/here")


def test_a_wrapped_code_block_comes_back_as_one_line():
    assert BLOCK in [l.strip() for l in unwrap_lines(PLAIN, W)]


def test_a_full_line_ending_in_a_whole_word_keeps_its_space():
    # "  python3 ... 127.0.0.1" is exactly 46 wide, but "127.0.0.1--directory"
    # would have fit on a line: a word wrap, not a broken token.
    assert "127.0.0.1 --directory" in "\n".join(unwrap_lines(PLAIN, W))


def test_a_token_broken_mid_way_is_glued_back():
    url = "https://example.com/" + "a" * 60
    lines = ["  " + url[:44], "  " + url[44:]]
    assert unwrap_lines(lines, W)[0].strip() == url


def test_separate_lines_stay_separate():
    lines = ["  git status", "  git diff"]
    assert unwrap_lines(lines, W) == lines


def test_block_and_inline_commands_are_found_newest_first():
    assert find_commands(PLAIN, ANSI, W) == [
        "sudo systemctl restart example.service --no-block",
        BLOCK,
    ]


def test_prose_is_not_a_command():
    plain = [
        "  git push) because a local guard blocks me from pushing.",
        "  make the lighting and grading block universal",
        "  /var/log/app/nightly.log says the run finished",
        "  ~/projects/x · main · 3 files",
        "/dev/nvme0n1p3  3.6T  3.0T  460G  87% /",
        "  git",
    ]
    assert find_commands(plain, plain, 200) == []


def test_tool_calls_and_typed_prompts_are_skipped():
    plain = [
        "❯ git push origin main",
        "",
        "● Checking the tree",
        "  ⎿  $ git status --short",
        "     git diff --stat",
        "",
        "  Run this yourself:",
        "",
        "  git push origin main",
    ]
    assert find_commands(plain, plain, 200) == ["git push origin main"]
    assert find_commands(plain[:5], plain[:5], 200) == []


def test_the_launch_command_is_ignored():
    plain = ["claude --remote-control demo", "", "  git log --oneline"]
    got = find_commands(plain, plain, 200, ignore=frozenset({"claude --remote-control demo"}))
    assert got == ["git log --oneline"]


def test_copy_endpoint_reads_the_pane(client, auth, session_name):
    name = session_name()
    # COUCHDECK_SESSION=1, as the app sets it: without it a ~/.bashrc
    # rename-to-folder prompt hook renames the session after the Enter below,
    # and the endpoint 404s. The rename only lands when no other session
    # already has the folder's name, so this failed only some of the time.
    assert tmux("new-session", "-d", "-e", "COUCHDECK_SESSION=1", "-s", name,
                "-x", "80", "-y", "10").returncode == 0
    tmux("send-keys", "-t", f"={name}:", "printf 'git log --oneline\\n'", "Enter")
    # The shell may take a moment to start: wait for the output instead of a
    # fixed pause. No leading spaces in the output: the tests share the real
    # tmux server, where the window can be as narrow as the last phone that
    # attached, and an indented line after a "full" one reads as its wrap.
    for _ in range(50):
        r = client.get(f"/api/sessions/{name}/copy", headers=auth)
        if r.status_code == 200 and "git log --oneline" in r.json()["commands"]:
            break
        time.sleep(0.1)
    assert r.status_code == 200
    body = r.json()
    assert "git log --oneline" in body["text"]
    assert "git log --oneline" in body["commands"]


def test_copy_endpoint_refuses_bad_and_missing_names(client, auth):
    assert client.get("/api/sessions/-bad/copy", headers=auth).status_code == 400
    assert client.get("/api/sessions/gdtest-missing/copy", headers=auth).status_code == 404


def test_little_words_inside_quotes_do_not_make_it_prose():
    plain = ['  git commit -m "fix the bug and test it"']
    assert find_commands(plain, plain, 200) == ['git commit -m "fix the bug and test it"']


def test_box_rules_are_not_joined_to_the_next_line():
    lines = ["─" * W, "  -- INSERT -- auto mode on"]
    assert unwrap_lines(lines, W) == lines
