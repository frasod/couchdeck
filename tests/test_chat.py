"""The chat view: a session's conversation read from the agent's own files.

Claude Code and Grok write them; none of the formats is documented. The
parsers are tested on records shaped like the ones seen in the wild, the
readers on files and a database built here, and the endpoint against real
tmux sessions with the lookup replaced. Nothing here reads a real
conversation.
"""
import json
import sqlite3
import subprocess
import time

import pytest

from conftest import tmux

SID = "4bad872d-cae0-4348-9f89-866fdd30b9dc"
SID2 = "5bad872d-cae0-4348-9f89-866fdd30b9dc"


def app_module():
    import app
    return app


def kinds(events):
    return [e["t"] for e in events]


# --- Claude Code records ------------------------------------------------------

def user(content, **over):
    return {"type": "user", "isSidechain": False, "message": {"role": "user", "content": content}, **over}


def assistant(blocks, stop="end_turn", **over):
    return {"type": "assistant", "isSidechain": False,
            "message": {"role": "assistant", "content": blocks, "stop_reason": stop}, **over}


def test_claude_prompt_and_reply():
    ev = app_module()._claude_events
    assert ev(user("fix the bug")) == ([{"t": "user", "text": "fix the bug"}], "open")
    got, turn = ev(assistant([{"type": "thinking", "thinking": "hm"}, {"type": "text", "text": "**Done.**"}]))
    assert got == [{"t": "text", "text": "**Done.**"}] and turn == "closed"


def test_claude_text_blocks_and_reminders():
    ev = app_module()._claude_events
    got, _ = ev(user([{"type": "text", "text": "<system-reminder>\nsecret plumbing\n</system-reminder>\nreal words"},
                      {"type": "image", "source": {}}]))
    assert got == [{"t": "user", "text": "real words\n[image]"}]
    # Nothing but plumbing: no bubble at all.
    assert ev(user("<system-reminder>x</system-reminder>")) == ([], None)


@pytest.mark.parametrize("text", [
    "<local-command-stdout>ok</local-command-stdout>",
    "<task-notification>\n<task-id>b1</task-id></task-notification>",
    "<local-command-caveat>Caveat: ...</local-command-caveat>",
    "<bash-stdout>hi</bash-stdout><bash-stderr></bash-stderr>",
])
def test_claude_machine_written_user_records_are_not_shown(text):
    assert app_module()._claude_events(user(text)) == ([], None)


def test_claude_slash_command_and_bang_command_read_as_typed():
    ev = app_module()._claude_events
    got, _ = ev(user("<command-name>/model</command-name>\n<command-message>model</command-message>\n<command-args>opus</command-args>"))
    assert got == [{"t": "user", "text": "/model opus"}]
    got, _ = ev(user("<bash-input>git status</bash-input>"))
    assert got == [{"t": "user", "text": "! git status"}]


def test_claude_tool_call_and_its_result():
    ev = app_module()._claude_events
    got, turn = ev(assistant([{"type": "tool_use", "id": "toolu_1", "name": "Bash",
                               "input": {"command": "git status\ngit diff", "description": "Show the tree"}}],
                             stop="tool_use"))
    assert turn == "open"
    assert got == [{"t": "tool", "id": "toolu_1", "label": "Ran a command",
                    "summary": "Show the tree", "detail": "git status\ngit diff"}]
    got, turn = ev(user([{"type": "tool_result", "tool_use_id": "toolu_1", "is_error": True,
                          "content": [{"type": "text", "text": "fatal: not a repo"}, {"type": "image"}]}]))
    assert got == [{"t": "result", "id": "toolu_1", "text": "fatal: not a repo\n[image]", "error": True}]
    assert turn == "open"


def test_claude_turn_stays_open_until_the_reply_ends():
    ev = app_module()._claude_events
    assert ev(assistant([{"type": "text", "text": "Looking."}], stop=None))[1] == "open"
    assert ev(assistant([{"type": "text", "text": "Looking."}], stop="tool_use"))[1] == "open"
    assert ev(assistant([{"type": "text", "text": "All done."}], stop="end_turn"))[1] == "closed"
    assert ev(assistant([{"type": "text", "text": "cut"}], stop="max_tokens"))[1] == "closed"
    # A record with nothing to show and no verdict says nothing about the turn.
    assert ev(assistant([{"type": "thinking", "thinking": "..."}], stop=None)) == ([], None)


def test_claude_interrupt_closes_the_turn():
    got, turn = app_module()._claude_events(user([{"type": "text", "text": "[Request interrupted by user for tool use]"}]))
    assert got == [{"t": "note", "text": "Stopped."}] and turn == "closed"


def test_claude_records_that_are_not_the_conversation():
    ev = app_module()._claude_events
    assert ev(user("sub-agent chatter", isSidechain=True)) == ([], None)
    assert ev(user("injected", isMeta=True)) == ([], None)
    assert ev({"type": "file-history-snapshot"}) == ([], None)
    assert ev({"type": "system", "subtype": "turn_duration"}) == ([], None)
    got, turn = ev(user("This session is being continued... long summary", isCompactSummary=True))
    assert kinds(got) == ["note"] and "summar" in got[0]["text"] and turn is None


def test_claude_message_sent_while_busy_is_an_attachment():
    """Typed during a running turn, a prompt is queued and stored as an
    attachment, not a user record. Without this it never showed in the chat."""
    ev = app_module()._claude_events
    rec = {"type": "attachment", "attachment": {"type": "queued_command", "prompt": "and add a test",
                                                "commandMode": "prompt", "origin": {"kind": "human"}}}
    assert ev(rec) == ([{"t": "user", "text": "and add a test"}], "open")
    # The same route carries a background task's report: not typed by anyone.
    rec["attachment"]["origin"] = {"kind": "task-notification"}
    assert ev(rec) == ([], None)
    assert ev({"type": "attachment", "attachment": {"type": "critical_system_reminder", "content": "x"}}) == ([], None)
    assert ev({"type": "attachment", "attachment": {"type": "queued_command", "prompt": [{"type": "text"}]}}) == ([], None)


def test_claude_background_task_notice_is_not_a_prompt():
    rec = user("the task finished", origin={"kind": "task-notification"})
    assert app_module()._claude_events(rec) == ([], None)
    assert app_module()._claude_events(user("typed", origin={"kind": "human"}))[0] == [{"t": "user", "text": "typed"}]


@pytest.mark.parametrize("rec", [
    {"type": "user"}, {"type": "user", "message": None}, {"type": "user", "message": {"content": 7}},
    {"type": "assistant", "message": {"content": [None, 3, "x", {"type": "tool_use"}]}},
    {"type": "assistant", "message": "text"}, {"type": "attachment"}, {"type": "attachment", "attachment": 3},
])
def test_claude_odd_records_do_not_raise(rec):
    events, turn = app_module()._claude_events(rec)
    assert isinstance(events, list)


# --- tool calls ---------------------------------------------------------------

def test_tool_summary_comes_from_the_most_telling_field():
    tool = app_module()._tool_event
    assert tool({"id": "1", "name": "Read", "input": {"file_path": "/a/b.py", "limit": 5}})["summary"] == "/a/b.py"
    assert tool({"id": "1", "name": "Read", "input": {"file_path": "/a/b.py"}})["label"] == "Read"
    assert tool({"id": "1", "name": "Shell", "input": {"command": "ls -la\npwd"}})["summary"] == "ls -la"
    assert tool({"id": "1", "name": "Glob", "input": {"glob_pattern": "**/*.py"}})["label"] == "Searched for files"
    q = tool({"id": "1", "name": "AskUserQuestion", "input": {"questions": [{"question": "Apples or pears?"}]}})
    assert q["label"] == "Asked a question" and q["summary"] == "Apples or pears?"
    odd = tool({"name": "mcp__thing__do", "input": "not a dict"})
    assert odd == {"t": "tool", "id": "", "label": "mcp__thing__do", "summary": "", "detail": ""}


def test_long_tool_input_and_output_are_cut():
    a = app_module()
    t = a._tool_event({"id": "1", "name": "Bash", "input": {"command": "x" * 9000}})
    assert len(t["detail"]) < a.CHAT_DETAIL_CAP + 60 and "more characters" in t["detail"]
    got, _ = a._claude_events(user([{"type": "tool_result", "tool_use_id": "1", "content": "y" * 50000}]))
    assert len(got[0]["text"]) < a.CHAT_RESULT_CAP + 60


# --- Grok: the transcript file ------------------------------------------------

def test_grok_file_records():
    ev = app_module()._grok_events
    q = "<timestamp>Wednesday</timestamp>\n<user_query>\nwhat changed?\n</user_query>"
    assert ev({"role": "user", "message": {"content": [{"type": "text", "text": q}]}}) == (
        [{"t": "user", "text": "what changed?"}], "open")
    got, turn = ev({"role": "assistant", "message": {"content": [
        {"type": "tool_use", "id": "c1", "name": "Shell", "input": {"command": "git log"}}]}})
    assert kinds(got) == ["tool"] and got[0]["label"] == "Ran a command" and turn == "open"
    assert ev({"role": "assistant", "message": {"content": [{"type": "text", "text": "Two commits."}]}}) == (
        [{"t": "text", "text": "Two commits."}], "closed")
    assert ev({"role": "system", "message": {"content": "x"}}) == ([], None)


# --- reading a transcript file by byte range ----------------------------------

def write_lines(path, recs, mode="w"):
    with path.open(mode) as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")


def test_read_chat_first_read_then_only_what_is_new(tmp_path):
    a = app_module()
    f = tmp_path / "t.jsonl"
    write_lines(f, [user("one"), assistant([{"type": "text", "text": "1"}])])
    first = a._read_chat(f, a._claude_events)
    assert [e.get("text") for e in first["events"]] == ["one", "1"]
    assert first["start"] == 0 and first["offset"] == f.stat().st_size and first["turn"] == "closed"
    assert a._read_chat(f, a._claude_events, after=first["offset"])["events"] == []
    write_lines(f, [user("two")], mode="a")
    more = a._read_chat(f, a._claude_events, after=first["offset"])
    assert more["events"] == [{"t": "user", "text": "two"}] and more["turn"] == "open"
    assert more["offset"] == f.stat().st_size


def test_read_chat_leaves_a_half_written_line_for_next_time(tmp_path):
    a = app_module()
    f = tmp_path / "t.jsonl"
    write_lines(f, [user("one")])
    whole = f.stat().st_size
    with f.open("a") as fh:
        fh.write(json.dumps(user("two"))[:20])   # the writer is mid-line
    got = a._read_chat(f, a._claude_events)
    assert [e["text"] for e in got["events"]] == ["one"] and got["offset"] == whole
    with f.open("a") as fh:
        fh.write(json.dumps(user("two"))[20:] + "\n")
    assert a._read_chat(f, a._claude_events, after=whole)["events"] == [{"t": "user", "text": "two"}]


def test_read_chat_skips_lines_that_are_not_records(tmp_path):
    a = app_module()
    f = tmp_path / "t.jsonl"
    f.write_text("not json\n[1, 2]\n\"str\"\n" + json.dumps(user("ok")) + "\n")
    assert a._read_chat(f, a._claude_events)["events"] == [{"t": "user", "text": "ok"}]


def test_read_chat_pages_backwards_without_cutting_or_repeating(tmp_path, monkeypatch):
    a = app_module()
    f = tmp_path / "t.jsonl"
    write_lines(f, [user(f"message {i:03d} " + "x" * 300) for i in range(200)])
    monkeypatch.setattr(a, "CHAT_WINDOW", 4000)
    monkeypatch.setattr(a, "CHAT_MAX_WINDOW", 4000)
    seen, page = [], a._read_chat(f, a._claude_events)
    assert 0 < page["start"] and page["offset"] == f.stat().st_size
    for _ in range(500):
        seen = [e["text"][:11] for e in page["events"]] + seen
        if page["start"] == 0:
            break
        nxt = a._read_chat(f, a._claude_events, before=page["start"])
        assert nxt["offset"] == page["start"], "pages meet exactly"
        page = nxt
    assert seen == [f"message {i:03d}" for i in range(200)]


def test_read_chat_grows_the_first_window_until_a_screen_is_full(tmp_path, monkeypatch):
    a = app_module()
    f = tmp_path / "t.jsonl"
    noise = {"type": "api-request-blob", "blob": "z" * 2000}
    write_lines(f, [user("early")] + [noise] * 50 + [user("late")])
    monkeypatch.setattr(a, "CHAT_WINDOW", 3000)
    assert [e["text"] for e in a._read_chat(f, a._claude_events)["events"]] == ["early", "late"]


def test_read_chat_refuses_an_offset_past_the_end(tmp_path):
    a = app_module()
    f = tmp_path / "t.jsonl"
    write_lines(f, [user("one")])
    with pytest.raises(ValueError):
        a._read_chat(f, a._claude_events, after=f.stat().st_size + 1)


# --- Grok: the session database -----------------------------------------------

def varint(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def grok_db(path, messages, extra_root=b""):
    """A database shaped like Grok's: JSON message blobs, and a root blob that
    lists their ids as protobuf field 1."""
    con = sqlite3.connect(path)
    con.execute("create table if not exists ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
    con.execute("create table if not exists cursorDiskKV (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)")
    root = b""
    ids = []
    for i, m in enumerate(messages):
        mid = bytes([i + 1]) * 32
        ids.append(mid.hex())
        con.execute("insert into cursorDiskKV values (?, ?)", ("agentKv:blob:" + mid.hex(), json.dumps(m).encode()))
        root += b"\x0a" + varint(32) + mid
    root += extra_root
    root_id = "ab" * 32
    con.execute("insert into cursorDiskKV values (?, ?)", ("agentKv:blob:" + root_id, root))
    con.execute("insert into ItemTable values (?, ?)",
                ("agentHost:sessionManifest", json.dumps({"latestRootBlobIdHex": root_id}).encode()))
    con.commit()
    con.close()
    return ids


GROK_TALK = [
    {"role": "system", "content": "You are an AI coding assistant"},
    {"role": "user", "content": "<user_info>\nOS Version: linux\n</user_info>"},
    {"role": "user", "content": [{"type": "text", "text": "<timestamp>Mon</timestamp>\n<user_query>\ncount the lines\n</user_query>"}]},
    {"role": "assistant", "content": [
        {"type": "reasoning", "text": "", "signature": "zzz"},
        {"type": "text", "text": "Counting."},
        {"type": "tool-call", "toolCallId": "call-1", "toolName": "Shell",
         "args": {"command": "wc -l notes.txt", "description": "Count lines"}}]},
    {"role": "tool", "providerOptions": {"cursor": {"highLevelToolCallResult": {"isError": False}}},
     "content": [{"type": "tool-result", "toolCallId": "call-1", "toolName": "Shell", "result": "3 notes.txt"}]},
    {"role": "assistant", "content": [{"type": "text", "text": "Three lines."}]},
]


def test_grok_db_first_read(tmp_path):
    a = app_module()
    ids = grok_db(tmp_path / "s.sqlite", GROK_TALK, extra_root=b"\x50\x01\xb2\x01\x03ide")
    got = a._read_grok_db(tmp_path / "s.sqlite")
    assert got["events"] == [
        {"t": "user", "text": "count the lines"},
        {"t": "text", "text": "Counting."},
        {"t": "tool", "id": "call-1", "label": "Ran a command", "summary": "Count lines", "detail": "wc -l notes.txt"},
        {"t": "result", "id": "call-1", "text": "3 notes.txt", "error": False},
        {"t": "text", "text": "Three lines."},
    ]
    assert (got["start"], got["offset"], got["turn"], got["mark"]) == (0, 6, "closed", ids[-1])


def test_grok_db_poll_reads_only_new_messages_and_notices_a_rewrite(tmp_path):
    a = app_module()
    db = tmp_path / "s.sqlite"
    ids = grok_db(db, GROK_TALK[:4])
    first = a._read_grok_db(db)
    assert first["offset"] == 4 and first["turn"] == "open", "a tool call is pending"
    assert a._read_grok_db(db, after=4, mark=ids[3])["events"] == []
    ids = grok_db(db, GROK_TALK)
    more = a._read_grok_db(db, after=4, mark=ids[3])
    assert kinds(more["events"]) == ["result", "text"] and more["offset"] == 6
    # Grok summarised and rebuilt its list: the old position means nothing now.
    with pytest.raises(ValueError):
        a._read_grok_db(db, after=4, mark="cd" * 32)
    with pytest.raises(ValueError):
        a._read_grok_db(db, after=9, mark=ids[3])


def test_grok_db_pages_backwards(tmp_path, monkeypatch):
    a = app_module()
    talk = []
    for i in range(30):
        talk.append({"role": "user", "content": f"<user_query>q{i}</user_query>"})
        talk.append({"role": "assistant", "content": [{"type": "text", "text": f"a{i}"}]})
    grok_db(tmp_path / "s.sqlite", talk)
    monkeypatch.setattr(a, "GROK_PAGE", 10)
    monkeypatch.setattr(a, "CHAT_MIN_EVENTS", 5)
    page = a._read_grok_db(tmp_path / "s.sqlite")
    assert (page["start"], page["offset"]) == (50, 60)
    texts = [e["text"] for e in page["events"]]
    while page["start"]:
        nxt = a._read_grok_db(tmp_path / "s.sqlite", before=page["start"])
        assert nxt["offset"] == page["start"]
        texts = [e["text"] for e in nxt["events"]] + texts
        page = nxt
    assert texts == [t for i in range(30) for t in (f"q{i}", f"a{i}")]


def test_grok_db_summary_and_context_messages(tmp_path):
    a = app_module()
    grok_db(tmp_path / "s.sqlite", [
        {"role": "user", "content": "[Previous conversation summary]: Summary:\n1. things"},
        {"role": "user", "content": "<system-reminder>\nBackground task done\n</system-reminder>"},
        {"role": "user", "content": "<user_query>next</user_query>"},
        {"role": "tool", "content": [{"type": "tool-result", "toolCallId": "c9", "result": {"rows": 2}}],
         "providerOptions": {"cursor": {"highLevelToolCallResult": {"isError": True}}}},
    ])
    ev = a._read_grok_db(tmp_path / "s.sqlite")["events"]
    assert kinds(ev) == ["note", "user", "result"]
    assert "summarised" in ev[0]["text"] and ev[2]["error"] is True and '"rows": 2' in ev[2]["text"]


def test_grok_db_that_is_empty_or_odd_gives_an_empty_page(tmp_path):
    a = app_module()
    db = tmp_path / "s.sqlite"
    con = sqlite3.connect(db)
    con.execute("create table ItemTable (key TEXT UNIQUE, value BLOB)")
    con.execute("create table cursorDiskKV (key TEXT UNIQUE, value BLOB)")
    con.commit()
    assert a._read_grok_db(db)["events"] == []
    con.execute("insert into ItemTable values ('agentHost:sessionManifest', ?)",
                (json.dumps({"latestRootBlobIdHex": "../../etc/passwd"}),))
    con.commit()
    con.close()
    assert a._read_grok_db(db) == {"events": [], "start": 0, "offset": 0, "turn": None, "mark": ""}


def test_grok_db_is_opened_read_only(tmp_path):
    a = app_module()
    db = tmp_path / "with space & (odd) name.sqlite"
    grok_db(db, GROK_TALK)
    before = db.read_bytes()
    a._read_grok_db(db)
    assert db.read_bytes() == before
    with pytest.raises(sqlite3.Error):
        a._read_grok_db(tmp_path / "missing.sqlite")
    assert not (tmp_path / "missing.sqlite").exists(), "a read must never create the file"


def test_protobuf_reader_refuses_garbage():
    pb = app_module()._pb_fields
    assert list(pb(b"\x0a\x02hi\x10\x96\x01")) == [(1, 2, b"hi"), (2, 0, 150)]
    for bad in (b"\x0a\x7fshort", b"\x0b", b"\x80" * 12):
        with pytest.raises((ValueError, IndexError)):
            list(pb(bad))


# --- what the screen says ------------------------------------------------------

@pytest.mark.parametrize("screen,busy,asking", [
    ("● Imagining… (8m 33s · thought for 2s)\n────\n❯ \n────\n  proj (master)\n", True, False),
    ("✻ Thinking… (esc to interrupt)\n❯ \n", True, False),
    ("  ⏵⏵ auto mode on · esc to interrupt · ← 1 age…\n", True, False),
    ("  │ ❯          │\n  Shift+Tab:mode  │  Ctrl+c:cancel  │  Ctrl+x\n", True, False),
    ("     Worked for 12s\n  │ ❯   │\n  Shift+Tab:mode  │  Ctrl+x:shortcuts\n", False, False),
    ("✻ Brewed for 2s · done 12:31 PM\n────\n❯ \n────\n  -- INSERT -- ⏵⏵ auto mode on\n", False, False),
    (" Trust this folder?\n /tmp/x\n ❯ No, exit\n   Yes, I trust this folder\n enter to confirm · esc to cancel\n", False, True),
    ("  Do you prefer apples or pears?\n  ❯ 1. Apples\n    2. Pears\n  enter to select · esc to cancel\n", False, True),
    ("   Do you trust the contents of this directory?\n      Yes, proceed    y\n      No, quit   n\n", False, True),
    ("me@host:~$ ls\nnotes.txt\nme@host:~$ \n", False, False),
    ("", False, False),
])
def test_pane_state(screen, busy, asking):
    assert app_module().pane_state(screen) == {"busy": busy, "asking": asking}


def test_a_dialog_is_never_reported_as_busy():
    """Both at once would show "Working" over a question that needs an answer."""
    screen = "● Pondering… (12s · esc to interrupt)\n Do you want to proceed?\n ❯ 1. Yes\n   2. No\n"
    assert app_module().pane_state(screen) == {"busy": False, "asking": True}


# --- finding the conversation behind a pane -----------------------------------

def test_pane_processes_lists_the_tree_nearest_first():
    a = app_module()
    p = subprocess.Popen(["bash", "-c", "sleep 30 & wait"])
    try:
        time.sleep(0.3)
        pids = a._pane_processes(p.pid)
        assert pids[0] == p.pid and len(pids) == 2
        assert a._pane_processes(2 ** 22 - 3) == [2 ** 22 - 3], "a process that is gone has no children"
    finally:
        subprocess.run(["pkill", "-P", str(p.pid)])
        p.kill()
        p.wait()


def test_claude_conversation_is_found_by_process_not_by_pane_id(tmp_path, monkeypatch):
    """Claude Code names the tmux pane it runs in, but pane ids repeat between
    tmux servers: a shell in pane %2 of one server was shown the conversation
    of the Claude in pane %2 of another."""
    a = app_module()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    (tmp_path / "sessions").mkdir()
    (tmp_path / "projects" / "-x").mkdir(parents=True)
    (tmp_path / "sessions" / "4242.json").write_text(json.dumps({"sessionId": SID, "tmux": "s:@1.%2", "pid": 4242}))
    assert a._claude_transcript([1, 2]) is None, "not one of this pane's processes"
    assert a._claude_transcript([1, 4242]) == {"sid": SID, "db": None, "path": None}, "nothing said yet"
    t = tmp_path / "projects" / "-x" / f"{SID}.jsonl"
    t.write_text("")
    assert a._claude_transcript([1, 4242]) == {"sid": SID, "db": None, "path": t}
    (tmp_path / "sessions" / "4243.json").write_text(json.dumps({"sessionId": "../../../etc/passwd"}))
    (tmp_path / "sessions" / "4244.json").write_text("{not json")
    assert a._claude_transcript([4243, 4244]) is None


def test_grok_conversation_prefers_the_database(tmp_path, monkeypatch):
    a = app_module()
    home = tmp_path / ".grok-work"
    (home / "agent-host" / "sessions" / SID).mkdir(parents=True)
    tdir = home / "agent-host" / "projects" / "p" / "agent-transcripts" / SID
    tdir.mkdir(parents=True)
    (tdir / f"{SID}.jsonl").write_text("")
    (home / "active_sessions.json").write_text(json.dumps([
        {"session_id": "not-a-uuid/../x", "pid": 77}, {"pid": 77}, "junk",
        {"session_id": SID, "pid": 77, "cwd": "/x"}]))
    monkeypatch.setattr(a, "_grok_homes", lambda: [home])
    assert a._grok_transcript([5, 6]) is None
    assert a._grok_transcript([5, 77]) == {"sid": SID, "db": None, "path": tdir / f"{SID}.jsonl"}
    db = home / "agent-host" / "sessions" / SID / "session.sqlite"
    db.write_text("")
    assert a._grok_transcript([5, 77]) == {"sid": SID, "db": db, "path": None}
    (home / "active_sessions.json").write_text("{broken")
    assert a._grok_transcript([5, 77]) is None


# --- the endpoint ---------------------------------------------------------------

def test_chat_of_a_plain_shell_is_null(client, session_name):
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    assert client.get(f"/api/sessions/{name}/chat").json() == {"source": None}


def test_chat_refuses_bad_names_offsets_and_missing_sessions(client, session_name):
    assert client.get("/api/sessions/bad%20name/chat").status_code == 400
    assert client.get("/api/sessions/gdtest-not-there/chat").status_code == 404
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    assert client.get(f"/api/sessions/{name}/chat?after=-1").status_code == 400
    assert client.get(f"/api/sessions/{name}/chat?before=-5").status_code == 400
    assert client.get(f"/api/sessions/{name}/chat?after=abc").status_code == 422


@pytest.fixture
def claude_chat(session_name, tmp_path, monkeypatch):
    """A live session whose lookup points at a transcript written here."""
    a = app_module()
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0
    f = tmp_path / "t.jsonl"
    write_lines(f, [user("hello"), assistant([{"type": "text", "text": "hi"}])])
    src = {"source": "claude", "sid": SID, "db": None, "path": f}
    monkeypatch.setattr(a, "_chat_source", lambda n: src if n == name else None)
    return name, f, src


def test_chat_first_read_then_polls(client, claude_chat):
    name, f, _ = claude_chat
    d = client.get(f"/api/sessions/{name}/chat").json()
    assert d["source"] == "claude" and d["sid"] == SID and d["reset"] is False
    assert [e["text"] for e in d["events"]] == ["hello", "hi"] and d["turn"] == "closed"
    assert d["busy"] is False and d["asking"] is False and d["pending"] is None and d["mark"] == ""
    q = f"/api/sessions/{name}/chat?after={d['offset']}&sid={SID}&mark="
    assert client.get(q).json()["events"] == []
    write_lines(f, [user("again")], mode="a")
    assert client.get(q).json()["events"] == [{"t": "user", "text": "again"}]


def test_chat_starts_over_when_the_pane_moved_to_another_conversation(client, claude_chat):
    name, f, src = claude_chat
    d = client.get(f"/api/sessions/{name}/chat").json()
    f2 = f.with_name("t2.jsonl")
    write_lines(f2, [user("a fresh start")])
    src.update(sid=SID2, path=f2)   # /clear: same pane, new conversation
    d2 = client.get(f"/api/sessions/{name}/chat?after={d['offset']}&sid={SID}").json()
    assert d2["reset"] is True and d2["sid"] == SID2
    assert d2["events"] == [{"t": "user", "text": "a fresh start"}] and d2["start"] == 0


def test_chat_starts_over_when_the_file_is_shorter_than_the_offset(client, claude_chat):
    name, f, _ = claude_chat
    d = client.get(f"/api/sessions/{name}/chat?after=999999&sid={SID}").json()
    assert d["reset"] is True and [e["text"] for e in d["events"]] == ["hello", "hi"]


def test_chat_of_a_conversation_with_nothing_written_is_empty_not_absent(client, claude_chat):
    name, _, src = claude_chat
    src.update(path=None)
    d = client.get(f"/api/sessions/{name}/chat").json()
    assert d["source"] == "claude" and d["events"] == [] and d["offset"] == 0


def test_chat_reads_grok_from_its_database(client, claude_chat, tmp_path):
    name, _, src = claude_chat
    db = tmp_path / "s.sqlite"
    ids = grok_db(db, GROK_TALK)
    src.update(source="grok", db=db, path=None)
    d = client.get(f"/api/sessions/{name}/chat").json()
    assert d["source"] == "grok" and d["mark"] == ids[-1] and d["offset"] == 6
    assert kinds(d["events"]) == ["user", "text", "tool", "result", "text"]
    same = client.get(f"/api/sessions/{name}/chat?after=6&sid={SID}&mark={ids[-1]}").json()
    assert same["events"] == [] and same["reset"] is False
    moved = client.get(f"/api/sessions/{name}/chat?after=6&sid={SID}&mark={'cd' * 32}").json()
    assert moved["reset"] is True and len(moved["events"]) == 5


def test_chat_answers_busy_when_the_database_cannot_be_read(client, claude_chat, tmp_path):
    """Locked or mid-write: the page tries again; it must not lose the chat."""
    name, _, src = claude_chat
    bad = tmp_path / "garbage.sqlite"
    bad.write_bytes(b"this is not a database at all" * 50)
    src.update(source="grok", db=bad, path=None)
    assert client.get(f"/api/sessions/{name}/chat").status_code == 503


def test_chat_offsets_from_a_database_do_not_carry_over_to_a_file(client, claude_chat):
    name, _, _ = claude_chat
    d = client.get(f"/api/sessions/{name}/chat?after=2&sid={SID}&mark={'ab' * 32}").json()
    assert d["reset"] is True and [e["text"] for e in d["events"]] == ["hello", "hi"]


def test_chat_reports_a_waiting_question_from_the_screen(client, claude_chat):
    name, _, _ = claude_chat
    tmux("send-keys", "-t", f"={name}:", "-l", "clear; printf ' Do you want to proceed?\\n \\342\\235\\257 1. Yes\\n   2. No\\n'; sleep 30")
    tmux("send-keys", "-t", f"={name}:", "Enter")
    for _ in range(40):   # the shell is still starting when the keys arrive
        d = client.get(f"/api/sessions/{name}/chat").json()
        if d["asking"]:
            break
        time.sleep(0.25)
    assert d["asking"] is True and d["busy"] is False, tmux("capture-pane", "-p", "-t", f"={name}:").stdout


# --- Codex, Antigravity, opencode -------------------------------------------

def codex(kind, **payload):
    return {"timestamp": "2026-01-01T00:00:00Z", "type": kind, "payload": payload}


def test_codex_says_things_once_though_the_file_holds_them_twice():
    app = app_module()
    lines = [
        codex("session_meta", id="x", cwd="/w"),
        codex("response_item", type="message", role="developer", content=[{"type": "input_text", "text": "<permissions>"}]),
        codex("response_item", type="message", role="user", content=[{"type": "input_text", "text": "<environment_context>"}]),
        codex("event_msg", type="task_started", turn_id="t"),
        codex("response_item", type="message", role="user", content=[{"type": "input_text", "text": "fix it"}]),
        codex("event_msg", type="user_message", message="fix it", images=[]),
        codex("event_msg", type="agent_message", message="Done.", phase="final_answer"),
        codex("response_item", type="message", role="assistant", content=[{"type": "output_text", "text": "Done."}]),
        codex("event_msg", type="token_count", info={}),
        codex("event_msg", type="task_complete", turn_id="t"),
    ]
    events, turn = [], None
    for rec in lines:
        got, t = app._codex_events(rec)
        events += got
        turn = t or turn
    assert [(e["t"], e["text"]) for e in events] == [("user", "fix it"), ("text", "Done.")]
    assert turn == "closed"


def test_codex_tool_calls_and_their_output():
    app = app_module()
    (call,), turn = app._codex_events(codex(
        "response_item", type="function_call", name="shell", call_id="c1",
        arguments=json.dumps({"command": ["bash", "-lc", "git status"]})))
    assert (call["t"], call["id"], call["label"], call["summary"], call["detail"], turn) == \
        ("tool", "c1", "Ran a command", "git status", "git status", "open")
    (call,), _ = app._codex_events(codex(
        "response_item", type="function_call", name="exec_command", call_id="c2",
        arguments=json.dumps({"cmd": "ls -la"})))
    assert call["summary"] == "ls -la"
    (patch,), _ = app._codex_events(codex(
        "response_item", type="custom_tool_call", name="apply_patch", call_id="c3",
        input="*** Begin Patch\n*** Update File: src/a.py\n@@\n-x\n+y\n*** End Patch"))
    assert (patch["label"], patch["summary"]) == ("Edited", "src/a.py")
    (ok,), _ = app._codex_events(codex(
        "response_item", type="function_call_output", call_id="c1",
        output=json.dumps({"output": "clean", "metadata": {"exit_code": 0}})))
    assert ok == {"t": "result", "id": "c1", "text": "clean", "error": False}
    (bad,), _ = app._codex_events(codex(
        "response_item", type="function_call_output", call_id="c2",
        output=json.dumps({"output": "no such file", "metadata": {"exit_code": 2}})))
    assert bad["error"] is True
    (plain,), _ = app._codex_events(codex("response_item", type="function_call_output", call_id="c4", output="hello"))
    assert plain["text"] == "hello"


def test_codex_stop_and_odd_lines():
    app = app_module()
    assert app._codex_events(codex("event_msg", type="turn_aborted")) == ([{"t": "note", "text": "Stopped."}], "closed")
    assert app._codex_events({"type": "event_msg"}) == ([], None)
    assert app._codex_events(codex("world_state", full=True)) == ([], None)
    assert app._codex_events(codex("response_item", type="reasoning", summary=[])) == ([], None)
    assert app._codex_events(codex("response_item", type="function_call", name="shell", call_id="c", arguments="{not json"))[1] == "open"


def agy(step, kind, **rest):
    return {"step_index": step, "type": kind, "status": "DONE", **rest}


def test_antigravity_steps_pair_calls_with_results_by_position():
    app = app_module()
    lines = [
        agy(0, "USER_INPUT", source="USER_EXPLICIT",
            content="<USER_REQUEST>\nrun it\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nThe time is now.\n</ADDITIONAL_METADATA>"),
        agy(1, "PLANNER_RESPONSE", thinking="hm", tool_calls=[
            {"name": "run_command", "args": {"CommandLine": "make test", "toolSummary": "Run tests", "toolAction": "Running"}},
            {"name": "read_file", "args": {"AbsolutePath": "/w/a.py", "toolSummary": "Read a"}}]),
        agy(2, "GENERIC", content="Created At: 2026-01-01T00:00:00Z\nCompleted At: 2026-01-01T00:00:01Z\nCommand exited with code 0."),
        {**agy(3, "GENERIC", content="Created At: x\nEncountered error"), "status": "ERROR", "error": "permission check failed"},
        agy(4, "SYSTEM_MESSAGE", content="<SYSTEM_MESSAGE>task done</SYSTEM_MESSAGE>"),
        agy(5, "PLANNER_RESPONSE", content="- all green"),
    ]
    events, turn = [], None
    for rec in lines:
        got, t = app._agy_events(rec)
        events += got
        turn = t or turn
    assert kinds(events) == ["user", "tool", "tool", "result", "result", "text"]
    assert events[0]["text"] == "run it"
    assert (events[1]["id"], events[1]["label"], events[1]["summary"], events[1]["detail"]) == \
        ("step2", "Ran a command", "make test", "make test")
    assert (events[2]["id"], events[2]["label"], events[2]["summary"]) == ("step3", "Read", "/w/a.py")
    assert events[3] == {"t": "result", "id": "step2", "text": "Command exited with code 0.", "error": False}
    assert events[4]["error"] is True and events[4]["text"].startswith("permission check failed")
    assert turn == "closed"


def test_antigravity_input_without_the_request_tag_and_odd_lines():
    app = app_module()
    assert app._agy_events(agy(0, "USER_INPUT", content="plain words"))[0] == [{"t": "user", "text": "plain words"}]
    assert app._agy_events(agy(0, "USER_INPUT", content="<ADDITIONAL_METADATA>x</ADDITIONAL_METADATA>")) == ([], None)
    assert app._agy_events({"type": "PLANNER_RESPONSE", "tool_calls": "nope"}) == ([], None)
    assert app._agy_events({"type": "SOMETHING_NEW"}) == ([], None)


def opencode_db(path, messages):
    """messages: [(message id, role, message data, [(part id, part data)])]"""
    con = sqlite3.connect(path)
    con.execute("create table if not exists session (id text primary key, directory text, parent_id text, time_updated integer)")
    con.execute("create table if not exists message (id text primary key, session_id text, time_created integer, data text)")
    con.execute("create table if not exists part (id text primary key, message_id text, session_id text, data text)")
    for mid, role, data, parts in messages:   # "m07" was created at time 7
        con.execute("insert or replace into message values (?, 'ses_one', ?, ?)",
                    (mid, int(mid[1:]), json.dumps({"role": role, **data})))
        for pid, pdata in parts:
            con.execute("insert or replace into part values (?, ?, 'ses_one', ?)", (pid, mid, json.dumps(pdata)))
    con.commit()
    con.close()


OC_USER = ("m1", "user", {}, [("p1", {"type": "text", "text": "check it"}),
                              ("p1b", {"type": "text", "text": "<context>", "synthetic": True})])
OC_TOOL = ("m2", "assistant", {"time": {"created": 1, "completed": 2}, "finish": "tool-calls"}, [
    ("p2", {"type": "step-start"}),
    ("p3", {"type": "reasoning", "text": "thinking"}),
    ("p4", {"type": "tool", "tool": "bash", "callID": "c1",
            "state": {"status": "completed", "input": {"command": "git status"}, "output": "clean"}}),
    ("p5", {"type": "step-finish", "reason": "tool-calls"})])


def test_opencode_db_first_read(tmp_path):
    app = app_module()
    db = tmp_path / "opencode.db"
    opencode_db(db, [OC_USER, OC_TOOL, ("m3", "assistant", {"time": {"created": 3, "completed": 4}, "finish": "stop"}, [
        ("p6", {"type": "text", "text": "All **clean**.", "time": {"start": 3, "end": 4}}),
        ("p7", {"type": "step-finish", "reason": "stop"})])])
    page = app._read_opencode_db(db, "ses_one")
    assert kinds(page["events"]) == ["user", "tool", "result", "text"]
    assert page["events"][0]["text"] == "check it"
    assert (page["events"][1]["label"], page["events"][1]["summary"]) == ("Ran a command", "git status")
    assert page["events"][2] == {"t": "result", "id": "c1", "text": "clean", "error": False}
    assert (page["start"], page["offset"], page["turn"], page["mark"]) == (0, 8, "closed", "p7")
    assert app._read_opencode_db(db, "ses_other")["events"] == []


def test_opencode_db_holds_back_what_is_still_being_written(tmp_path):
    app = app_module()
    db = tmp_path / "opencode.db"
    running = ("m3", "assistant", {"time": {"created": 3}}, [
        ("p6", {"type": "text", "text": "All", "time": {"start": 3}}),
        ("p7", {"type": "tool", "tool": "read", "callID": "c2", "state": {"status": "running", "input": {"filePath": "/w/a"}}})])
    opencode_db(db, [OC_USER, OC_TOOL, running])
    first = app._read_opencode_db(db, "ses_one")
    assert kinds(first["events"]) == ["user", "tool", "result"]
    assert (first["offset"], first["mark"], first["turn"]) == (6, "p5", "open")
    # The text finishes; the tool call after it is still running.
    opencode_db(db, [("m3", "assistant", {"time": {"created": 3}}, [
        ("p6", {"type": "text", "text": "All clean.", "time": {"start": 3, "end": 4}})])])
    poll = app._read_opencode_db(db, "ses_one", after=first["offset"], mark=first["mark"])
    assert [(e["t"], e["text"]) for e in poll["events"]] == [("text", "All clean.")]
    assert poll["offset"] == 7
    # The message completes: whatever is left in it is final.
    opencode_db(db, [("m3", "assistant", {"time": {"created": 3, "completed": 5}}, [
        ("p7", {"type": "tool", "tool": "read", "callID": "c2",
                "state": {"status": "error", "input": {"filePath": "/w/a"}, "error": "denied"}})])])
    poll = app._read_opencode_db(db, "ses_one", after=poll["offset"], mark=poll["mark"])
    assert kinds(poll["events"]) == ["tool", "result"]
    assert (poll["events"][0]["summary"], poll["events"][1]["error"], poll["events"][1]["text"]) == ("/w/a", True, "denied")
    assert app._read_opencode_db(db, "ses_one", after=poll["offset"], mark=poll["mark"])["events"] == []


def test_opencode_db_notices_a_rewrite_and_a_stopped_reply(tmp_path):
    app = app_module()
    db = tmp_path / "opencode.db"
    opencode_db(db, [OC_USER, OC_TOOL])
    with pytest.raises(ValueError):
        app._read_opencode_db(db, "ses_one", after=3, mark="gone")
    with pytest.raises(ValueError):
        app._read_opencode_db(db, "ses_one", after=99, mark="p5")
    opencode_db(db, [("m9", "assistant", {"time": {"created": 9, "completed": 10},
                                           "error": {"name": "MessageAbortedError"}}, [])])
    assert app._read_opencode_db(db, "ses_one")["turn"] == "closed"


def test_opencode_db_pages_backwards(tmp_path, monkeypatch):
    app = app_module()
    monkeypatch.setattr(app, "OPENCODE_PAGE", 4)
    monkeypatch.setattr(app, "CHAT_MIN_EVENTS", 1)
    db = tmp_path / "opencode.db"
    msgs = [(f"m{i:02}", "user", {}, [(f"p{i:02}", {"type": "text", "text": f"say {i}"})]) for i in range(10)]
    opencode_db(db, msgs)
    last = app._read_opencode_db(db, "ses_one")
    assert [e["text"] for e in last["events"]] == ["say 6", "say 7", "say 8", "say 9"] and last["start"] == 6
    prev = app._read_opencode_db(db, "ses_one", before=last["start"])
    assert [e["text"] for e in prev["events"]] == ["say 2", "say 3", "say 4", "say 5"] and prev["start"] == 2


def test_opencode_db_is_opened_read_only(tmp_path):
    app = app_module()
    db = tmp_path / "opencode.db"
    opencode_db(db, [OC_USER])
    before = db.read_bytes()
    app._read_opencode_db(db, "ses_one")
    assert db.read_bytes() == before


@pytest.mark.parametrize("screen,source,busy,asking", [
    ("⢿ Running command... 7s\n> \nesc to cancel      auto · Gemini · medium", "agy", True, False),
    ("> \n? for shortcuts      auto · Gemini · medium", "agy", False, False),
    ("Question 1/1: Which?\n> 1. Red\n  2. Blue\n  ↑/↓ navigate · enter select · esc skip\nesc to cancel   auto", "agy", False, True),
    ("Do you trust this?\n> Yes, I trust this folder\n  No, exit\n  ↑/↓ navigate · enter confirm", "agy", False, True),
    ("  ┃  Build\n   ⬝⬝⬝⬝  esc interrupt        tab agents  ctrl+p commands", "opencode", True, False),
    ("  ┃  Build\n   ⬝⬝⬝⬝  esc again to interrupt     tab agents", "opencode", True, False),
    ("  ┃  Build\n   /w/proj      tab agents  ctrl+p commands", "opencode", False, False),
    ("• Working (3s • esc to interrupt)\n› ", "codex", True, False),
])
def test_pane_state_per_agent(screen, source, busy, asking):
    assert app_module().pane_state(screen, source) == {"busy": busy, "asking": asking}


def test_process_start_time_is_a_real_time():
    import os
    started = app_module()._proc_started(os.getpid())
    assert started is not None and 0 <= time.time() - started < 3600
    assert app_module()._proc_started(2 ** 30) is None


def test_chat_reads_opencode_and_names_its_stop_key(client, claude_chat, tmp_path):
    app = app_module()
    db = tmp_path / "opencode.db"
    opencode_db(db, [OC_USER, OC_TOOL])
    name, _, src = claude_chat
    src.update(source="opencode", sid="ses_one", db=db, path=None, reader="opencode")
    r = client.get(f"/api/sessions/{name}/chat").json()
    assert (r["source"], r["stop"], r["offset"], r["mark"]) == ("opencode", "esc-esc", 6, "p5")
    assert kinds(r["events"]) == ["user", "tool", "result"]
    again = client.get(f"/api/sessions/{name}/chat",
                       params={"after": r["offset"], "sid": r["sid"], "mark": r["mark"]}).json()
    assert again["events"] == [] and again["reset"] is False


def test_chat_stop_key_defaults_to_ctrl_c(client, claude_chat):
    assert client.get(f"/api/sessions/{claude_chat[0]}/chat").json()["stop"] == "ctrl-c"


def test_a_locked_database_is_busy_not_gone(client, session_name, monkeypatch):
    """`source: null` sends the page to the terminal; a lock must not."""
    import sqlite3
    app = app_module()
    name = session_name()
    assert tmux("new-session", "-d", "-s", name).returncode == 0

    def locked(_name):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(app, "_chat_source", locked)
    assert client.get(f"/api/sessions/{name}/chat").status_code == 503
