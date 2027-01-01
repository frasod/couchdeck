"""Static analysis of the single-page UI.

Any script execution in this origin can attach a shell. tmux session names are
attacker-influenced (anything on the box can create one) and are rendered into
the tab strip.
"""
import re
from pathlib import Path

import pytest

INDEX = (Path(__file__).resolve().parent.parent / "server" / "static" / "index.html").read_text()


def test_session_names_are_not_injected_as_html():
    """`tab.innerHTML = ... + s.name` is stored XSS: a session named
    `<img src=x onerror=...>` executes on every page load, and the payload can
    attach a shell from this origin.

    Fix: build the dot with createElement and set the label via textContent.
    """
    for line in INDEX.splitlines():
        if "innerHTML" in line and "s.name" in line:
            pytest.fail(f"session name concatenated into innerHTML: {line.strip()}")


def test_no_innerhtml_with_interpolation():
    """Any innerHTML fed a template literal or concatenation is suspect."""
    offenders = [
        l.strip() for l in INDEX.splitlines()
        if re.search(r"innerHTML\s*=.*(\$\{|\+\s*\w)", l)
    ]
    assert not offenders, f"dynamic innerHTML sinks: {offenders}"


def test_no_remote_script_or_style_sources():
    """xterm.js is vendored deliberately — a CDN here would put shell access
    behind someone else's supply chain."""
    remote = re.findall(r'(?:src|href)\s*=\s*["\'](https?:)?//[^"\']+', INDEX)
    assert not remote, f"remote asset references: {remote}"


def test_no_eval_or_function_constructor():
    for pattern in (r"\beval\s*\(", r"\bnew\s+Function\s*\("):
        assert not re.search(pattern, INDEX), f"dynamic code execution: {pattern}"


def test_token_is_not_placed_in_a_url():
    """A token in a query string lands in logs, history, and Referer headers."""
    assert not re.search(r"[?&]token=", INDEX)


def test_light_is_the_default_theme():
    """Preference, but also a rendering rule: the default must match the :root
    palette, since the theme attribute is only set once the script at the end
    of <body> runs. A mismatch means a flash of the wrong theme on every load.
    """
    assert re.search(r"getItem\('gd_theme'\)\s*\|\|\s*'light'", INDEX), \
        "default theme is not light"
    root = re.search(r":root\s*\{(.*?)\}", INDEX, re.S).group(1)
    assert "#f1f2f3" in root, ":root must carry the light palette, not dark"


def test_cli_guide_separates_claude_project_files_from_auto_memory():
    """The guide is static HTML. It must say Grok loads CLAUDE.md and must
    name the auto-memory folder Grok does not load."""
    assert 'id="help"' in INDEX
    assert "CLAUDE.md" in INDEX
    assert "~/.claude/projects/" in INDEX
    assert "data-help=\"agy\"" in INDEX


def test_pending_command_is_text_not_html_and_lands_before_attach():
    """The command comes from pane text. It must reach the compose box as a
    string assignment, before attach reads drafts, and never as HTML."""
    fn = INDEX[INDEX.index("async function openShell"):]
    fn = fn[:fn.index("document.getElementById('shellBtn')")]
    assert "drafts[data.name] = data.pending" in fn
    assert fn.index("drafts[data.name]") < fn.index("attach(")
    assert "innerHTML" not in fn
    assert "sessDlgCmd.textContent = pending" in INDEX


def test_terminal_fit_uses_content_box_not_fitaddon():
    """Regression: Android Chrome + tmux status bar.

    FitAddon measures getComputedStyle(#term).height, which can be one row
    taller than the visible content box once the soft keyboard is up. That
    extra row is where tmux draws its green status bar. fitTerminal must size
    from clientHeight/clientWidth (and debounce visualViewport).
    """
    assert 'fitTerminal' in INDEX, 'expected a fitTerminal helper'
    assert 'termEl.clientHeight' in INDEX, 'fit must use the content box height'
    assert 'termEl.clientWidth' in INDEX, 'fit must use the content box width'
    assert 'fitTimer' in INDEX, 'keyboard visualViewport events must be debounced'
    assert 'padding: 0 0 12px' in INDEX or re.search(
        r'#term\s*\{[^}]*padding:\s*0\s+0\s+12px', INDEX
    ), '#term should keep a small bottom gap above the key bar'
    assert 'padY' in INDEX, 'fit must subtract #term padding when counting rows'


def test_finger_slide_keeps_viewport_fixes():
    """Sliding on grok painted overlapping garbage. The real causes were the
    stale PTY size (no ctty) and refitting on visualViewport *scroll*; the
    latter must stay fixed. Which panes get wheel events is decided server-side
    from pane state (test_websocket.py), not by a command-name list here.
    """
    assert 'TUI_CMD' not in INDEX
    assert 'pinToVisualViewport' in INDEX
    assert "addEventListener('scroll', pinToVisualViewport)" in INDEX
    assert 'touch-action: none' in INDEX


def test_fit_waits_for_real_term_box():
    """Tablet bug: first fit at 0 height became rows=1 and crushed grok to '>'."""
    assert 'fitRetry' in INDEX
    assert 'availH < 40' in INDEX
    assert 'ResizeObserver' in INDEX
    assert 'Math.max(2, Math.floor(availH' in INDEX


def test_help_does_not_tear_down_a_live_attach():
    """Opening Help/CLIs must not call showDeck() (that closes the WebSocket)."""
    fn = INDEX[INDEX.index("function showHelp"):INDEX.index("function hideHelp")]
    # Ignore the explanatory comment that mentions showDeck().
    code = "\n".join(l for l in fn.splitlines() if not l.strip().startswith("//"))
    assert "showDeck()" not in code
    assert "helpReturn" in INDEX


def test_deck_patches_cards_in_place():
    """Polling must update existing cards by name, not wipe and rebuild."""
    fn = INDEX[INDEX.index("async function loadSessions"):]
    fn = fn[:fn.index("\nfunction ")]
    assert "querySelectorAll('.card').forEach" not in fn
    assert "CSS.escape(s.name)" in fn or "CSS.escape(s.name)" in INDEX
    assert "card.remove()" in fn  # only for sessions that disappeared


def test_pending_badge_is_visible_on_cards():
    assert "badge.hidden = !s.pending" in INDEX or "badge.hidden = !s.pending" in INDEX
    assert ".badge" in INDEX


def test_dual_attach_confirm_before_detach():
    assert "Detach other viewer?" in INDEX
    fn = INDEX[INDEX.index("async function requestAttach"):INDEX.index("function attach")]
    assert "detachDlg.showModal()" in fn
    assert "/api/sessions" in fn, "attached flag must be re-read before attach -d"


def test_long_press_does_not_also_attach():
    fn = INDEX[INDEX.index("async function loadSessions"):]
    fn = fn[:fn.index("\nfunction ")]
    assert "dataset.long = '1'" in fn
    assert "dataset.long === '1'" in fn


def test_escape_closes_help_and_status_stays_hidden():
    assert "e.key !== 'Escape'" in INDEX
    assert "hideHelp()" in INDEX
    set_status = INDEX[INDEX.index("function setStatus"):INDEX.index("let detachTarget")]
    assert "helpEl.hidden" in set_status


def test_reconnect_pauses_while_tab_hidden():
    assert "visibilityState === 'hidden'" in INDEX
    assert "visibilitychange" in INDEX


def test_create_dialog_has_project_search():
    """Long project lists need a search box; filter must not use innerHTML."""
    assert 'id="cProjectFilter"' in INDEX
    assert 'function filterProjects()' in INDEX
    assert 'type="search"' in INDEX
    # Filter toggles option.hidden; never rebuilds with innerHTML.
    fn = INDEX[INDEX.index("function filterProjects()"):]
    fn = fn[:fn.index("\n}")]
    assert "innerHTML" not in fn


def test_deck_has_session_search():
    """Search hides cards in place and survives the 5s poll."""
    assert 'id="deckFilter"' in INDEX
    fn = INDEX[INDEX.index("function filterDeck()"):]
    fn = fn[:fn.index("\n}")]
    assert "innerHTML" not in fn
    assert "card.hidden" in fn
    poll = INDEX[INDEX.index("async function loadSessions"):]
    poll = poll[:poll.index("\nfunction ")]
    assert "filterDeck()" in poll, "a poll must re-apply the filter to new cards"
    assert "card.dataset.search" in poll


def test_page_carries_no_tailnet_names_or_addresses():
    """The page ships publicly. Per-person notes belong in launchers.json."""
    assert not re.search(r"[\w-]+\.ts\.net", INDEX), "a MagicDNS name in the page"
    for ip in re.findall(r"\b100\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", INDEX):
        assert ip == "100.64.0.7", f"a real-looking Tailscale address in the page: {ip}"


def test_page_carries_none_of_your_private_words():
    """Names that must never ship (accounts, hosts) live outside the repo,
    one per line, so this test can name them without publishing them."""
    import os
    path = Path(os.environ.get("COUCHDECK_PRIVATE_WORDS",
                               Path.home() / ".config" / "couchdeck" / "private-words.txt"))
    if not path.is_file():
        pytest.skip(f"no {path}")
    words = [w.strip() for w in path.read_text().splitlines()
             if w.strip() and not w.startswith(("#", "!"))]  # "!" = allowed phrase
    found = [w for w in words if w.lower() in INDEX.lower()]
    assert not found, f"private words in index.html: {found}"


def test_launcher_notes_are_text_not_html():
    fn = INDEX[INDEX.index("async function renderLauncherNotes"):]
    fn = fn[:fn.index("\n}\n")]
    assert "textContent = l.note" in fn and "textContent = l.label" in fn
    assert "innerHTML" not in fn


def test_key_bar_can_hide_the_phone_keyboard():
    # Phones have no "close keyboard" API: blurring the focused field is the
    # only way. The button sits in the key bar, whose mousedown is cancelled so
    # the tap doesn't steal focus before the handler reads it.
    bar = INDEX[INDEX.index('<div id="ctrlbar"'):INDEX.index("</div>", INDEX.index('<div id="ctrlbar"'))]
    assert 'id="hideKbBtn"' in bar
    handler = INDEX[INDEX.index("hideKbBtn.onclick"):]
    handler = handler[:handler.index("};")]
    assert "document.activeElement.blur()" in handler
    assert "focusInput()" in handler  # second tap brings it back
    assert "addEventListener('focusin', syncKbBtn)" in INDEX


def test_taken_over_page_does_not_reattach():
    onclose = INDEX[INDEX.index("ws.onclose = (ev) =>"):]
    onclose = onclose[:onclose.index("reconnectTimer = setTimeout")]
    # Both codes return before the reconnect timer is armed.
    for code in ("4409", "4410"):
        branch = onclose[onclose.index(f"ev.code === {code}"):]
        assert "closing = true" in branch[:branch.index("return;")]


def test_new_tab_option_opens_sessions_by_address():
    # Off by default; on, a card opens #s=<name> in a new tab, and the page
    # attaches to that hash on load (through requestAttach, so the
    # detach-other-viewer prompt still applies).
    assert 'id="sNewTab"' in INDEX
    assert "localStorage.getItem('gd_newtab') === '1'" in INDEX
    assert "window.open(sessionUrl(s.name), '_blank')" in INDEX
    assert "new URLSearchParams({ s: name })" in INDEX  # name encoded, not concatenated
    boot = INDEX[INDEX.rindex("loadSessions();"):]
    assert "get('s')" in boot and "requestAttach(name)" in boot
    # Create opens its tab before the await, or the popup blocker eats it.
    go = INDEX[INDEX.index("getElementById('createGo').onclick"):]
    assert go.index("window.open('', '_blank')") < go.index("await api(")


def test_side_panel_is_the_deck_and_wide_screens_only():
    # One list, two places: the deck itself becomes the side panel in a
    # session, so cards, search and menus behave the same in both.
    assert '<div id="main">\n<div id="deck">' in INDEX
    css = INDEX[INDEX.index("@media (min-width: 900px)"):]
    assert "body.in-session:not(.panel-min) #deck" in css[:css.index("</style>")]
    assert "body.in-session #deck { display: none; }" in INDEX  # phones: ‹ goes back
    attach = INDEX[INDEX.index("function attach(name)"):]
    attach = attach[:attach.index("term = new Terminal")]
    assert "deckEl.hidden = true" not in attach
    assert "localStorage.setItem('gd_panel_min'" in INDEX
    # Polls follow the panel, and clicking the open session doesn't reattach.
    assert "deckShown()) loadSessions()" in INDEX
    assert "if (s.name === current) return;" in INDEX


def test_panel_button_at_home_opens_the_top_session():
    css = INDEX[INDEX.index("@media (min-width: 900px)"):]
    css = css[:css.index("</style>")]
    assert "#panelBtn { display: inline-flex !important; }" in css  # home too
    click = INDEX[INDEX.index("panelBtn.onclick"):]
    click = click[:click.index("\n};")]
    assert "if (!current) { openTopSession(); return; }" in click
    top = INDEX[INDEX.index("function openTopSession()"):]
    top = top[:top.index("\n}")]
    # The first card the search shows, through the dual-attach check.
    assert "visibleCards()[0]" in top and "requestAttach(" in top
    assert "localStorage.setItem('gd_panel_min', '0')" in top


def test_batch_kill_from_the_deck():
    """Select ticks cards instead of opening them; Kill confirms the names."""
    assert 'id="selBtn"' in INDEX and 'id="selKill"' in INDEX and 'id="selAll"' in INDEX
    # Display rules on these would beat the hidden attribute without this.
    assert "#deckHead[hidden], #selBar[hidden] { display: none; }" in INDEX
    poll = INDEX[INDEX.index("async function loadSessions"):]
    poll = poll[:poll.index("\nfunction ")]
    assert "if (selecting) { togglePick(s.name); return; }" in poll
    assert poll.index("togglePick") < poll.index("requestAttach(")
    assert "picked.has(s.name)" in poll, "a poll must keep the ticks"
    assert "renderPicks()" in poll
    kill = INDEX[INDEX.index("selKill.onclick"):]
    kill = kill[:kill.index("\n};")]
    assert "confirm(" in kill and kill.index("confirm(") < kill.index("method: 'DELETE'")
    assert "encodeURIComponent(n)" in kill
    assert "afterKillingCurrent(names)" in kill  # the open session was one of them


def test_batch_kill_can_pick_a_whole_group():
    """Shells pile up. In select mode a group title, or the Shells button,
    picks the group; nothing is closed without the Kill confirm."""
    assert 'id="selShells"' in INDEX and "selShells.onclick = () => pickGroup('shell');" in INDEX
    head = INDEX[INDEX.index("function groupHead"):]
    head = head[:head.index("\n}")]
    assert head.index("if (selecting) { pickGroup(k.id); return; }") < head.index("collapsed.add(k.id)")
    pick = INDEX[INDEX.index("function pickGroup"):]
    pick = pick[:pick.index("\n}")]
    assert "method: 'DELETE'" not in pick and "renderPicks()" in pick


def test_chat_messages_have_a_copy_button():
    """Each message and reply can be copied whole, as the text it was sent as."""
    fn = INDEX[INDEX.index("function chatCopy"):]
    fn = fn[:fn.index("\n}")]
    assert "copyToClipboard(text)" in fn and "innerHTML" not in fn
    app = INDEX[INDEX.index("function chatAppend(events, box)"):]
    app = app[:app.index("\n}")]
    assert "chatCopy(ev.text, true)" in app and "chatCopy(ev.text, false)" in app


def test_chat_can_be_copied_whole():
    """One tap copies the loaded conversation as text for another agent: the
    raw messages, and tool calls as one line each without their output."""
    assert 'id="chatCopyAllBtn"' in INDEX
    fn = INDEX[INDEX.index("function chatTranscript"):]
    fn = fn[:fn.index("\n}")]
    assert "n._raw" in fn and "'User:\\n'" in fn and "'Assistant:\\n'" in fn
    assert "pre.out" not in fn and "innerHTML" not in fn
    assert "copyToClipboard(text)" in INDEX[INDEX.index("getElementById('chatCopyAllBtn').onclick"):][:300]


def test_deck_can_be_narrowed_to_one_cli():
    """A chip per CLI above the list; the choice is remembered, shows a
    folded group, and lets go when that CLI has no sessions left."""
    assert 'id="kindBar"' in INDEX and "localStorage.getItem('gd_kind')" in INDEX
    flt = INDEX[INDEX.index("function filterDeck"):]
    flt = flt[:flt.index("\n}")]
    assert "card.hidden = !match || !wanted || folded;" in flt
    assert "!kindFilter && collapsed.has(kind)" in flt
    arr = INDEX[INDEX.index("function arrangeDeck"):]
    arr = arr[:arr.index("\n}")]
    assert "if (kindFilter && !used.has(kindFilter)) kindFilter = '';" in arr
    chip = INDEX[INDEX.index("function kindChip"):]
    chip = chip[:chip.index("\n}")]
    assert "textContent = label" in chip and "innerHTML" not in chip


def test_chat_copy_last_takes_the_newest_reply():
    assert 'id="chatCopyLastBtn"' in INDEX
    fn = INDEX[INDEX.index("getElementById('chatCopyLastBtn').onclick"):][:400]
    assert "querySelectorAll('.msg.bot')].pop()" in fn and "last._raw" in fn and "copyToClipboard(text)" in fn


def test_second_opinion_prompt_goes_to_the_compose_box_only():
    """The handoff prompt is for the user to read and send. The page must
    store it as a draft before attaching, keep what was already in that
    session's box, and never write to the socket itself."""
    fn = INDEX[INDEX.index("document.getElementById('handoffGo').onclick"):]
    fn = fn[:fn.index("document.getElementById('killBtn')")]
    assert "drafts[data.name] = draft ? draft + ' ' + data.prompt : data.prompt" in fn
    assert fn.index("drafts[data.name] =") < fn.index("attach(")
    assert "ws.send" not in fn and "innerHTML" not in fn


def test_second_opinion_targets_are_text_and_reachable_from_both_places():
    """Session names in the picker are attacker-influenced, like the cards."""
    fn = INDEX[INDEX.index("function handoffGroup"):]
    fn = fn[:fn.index("async function openHandoff")]
    assert "o.textContent = text" in fn and "innerHTML" not in fn
    assert "openHandoff(menuTarget)" in INDEX   # ⋯ on a card
    assert "openHandoff(current)" in INDEX      # key bar, while attached
    assert 'data-help="second"' in INDEX and 'id="help-second"' in INDEX


def test_killing_the_open_session_keeps_the_side_panel():
    """Killing the session on screen used to drop back to the home deck, which
    closed the side panel. With the panel showing it moves to a neighbour."""
    single = INDEX[INDEX.index("document.getElementById('killBtn').onclick"):]
    single = single[:single.index("\n};")]
    assert "afterKillingCurrent([menuTarget])" in single
    assert "showDeck()" not in single
    fn = INDEX[INDEX.index("async function afterKillingCurrent"):]
    fn = fn[:fn.index("\n}\n")]
    assert "deckShown()" in fn          # a phone, or the panel minimised: go home
    assert "!x.attached" in fn          # never kick another device to do it
    assert "!killed.includes(" in fn    # a batch kill can take the neighbours too
    assert "showDeck()" in fn and "attach(next.dataset.name)" in fn


def test_saved_session_is_restored_before_any_attach():
    """A saved session has no tmux session behind it yet. Every way in (card,
    deep link, panel button) goes through requestAttach, which must restore."""
    fn = INDEX[INDEX.index("async function requestAttach"):]
    fn = fn[:fn.index("function attach(name)")]
    assert "if (s && s.saved) { restoreSession(name); return; }" in fn
    rs = INDEX[INDEX.index("async function restoreSession"):]
    rs = rs[:rs.index("function attach(name)")]
    assert "/restore" in rs and "method: 'POST'" in rs
    # The launch command for an agent that cannot resume: text, into the
    # compose box, before attach reads drafts. Never run, never HTML.
    assert "drafts[name] = data.pending" in rs
    assert rs.index("drafts[name]") < rs.index("attach(name)")
    assert "innerHTML" not in rs


def test_saved_card_does_not_open_a_new_tab_or_offer_live_actions():
    assert "if (settings.newTab && !s.saved)" in INDEX
    assert 'id="shellBtn" class="secondary liveOnly"' in INDEX
    assert 'id="handoffBtn" class="secondary liveOnly"' in INDEX
    assert "menuSaved ? 'Forget session' : 'Kill session'" in INDEX


def test_cards_are_grouped_by_cli_with_text_only_headers():
    """A header per CLI, cards moved under it, a colour stripe per card. The
    label is the user's launcher label and the colour a value from the server:
    text and a style property, never markup."""
    head = INDEX[INDEX.index("function groupHead(k)"):]
    head = head[:head.index("function arrangeDeck()")]
    assert "h.querySelector('.label').textContent = k.label" in head
    assert "style.setProperty('--kind', k.color)" in head
    assert "innerHTML" not in head
    arrange = INDEX[INDEX.index("function arrangeDeck()"):]
    arrange = arrange[:arrange.index("\n}\n")]
    assert "innerHTML" not in arrange
    # Only out-of-place nodes move, or every 5 s poll would reshuffle the list.
    assert "if (prev.nextElementSibling !== node) prev.after(node)" in arrange
    load = INDEX[INDEX.index("async function loadSessions()"):INDEX.index("function groupHead(k)")]
    assert "card.dataset.kind = kindIds.has(s.kind) ? s.kind : 'shell'" in load
    assert load.index("arrangeDeck();") < load.index("filterDeck();")
    assert ".card { border-left: 4px solid var(--kind, var(--line)); }" in INDEX


def test_a_folded_group_never_hides_a_search_hit_or_the_open_session():
    fn = INDEX[INDEX.index("function filterDeck()"):]
    fn = fn[:fn.index("deckFilterEl.addEventListener")]
    assert "!terms.length && !kindFilter && collapsed.has(kind) && !card.classList.contains('current')" in fn
    assert "h.hidden = n === 0" in fn
    assert "aria-expanded" in fn
    assert "localStorage.setItem('gd_collapsed'" in INDEX


# --- chat view -----------------------------------------------------------------

def chat_js():
    return INDEX[INDEX.index("// --- chat view ----"):INDEX.index("// --- create dialog ----")]


def test_chat_draws_transcripts_as_text_never_as_markup():
    """A transcript holds whatever an agent read: web pages, file contents,
    tool output. Drawn as markup, any of it could script this origin, which
    can attach a shell."""
    js = chat_js()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser", "eval(", "new Function"):
        assert sink not in js, f"{sink} in the chat code"
    assert "createElement" in js and "textContent" in js


def test_chat_links_open_only_web_and_mail_addresses():
    js = chat_js()
    assert "const MD_SAFE_LINK = /^(https?:\\/\\/|mailto:)/i;" in js
    link = js[js.index("function mdLink"):js.index("function mdInline")]
    assert link.index("MD_SAFE_LINK.test(url)") < link.index("a.href = url")
    assert "a.rel = 'noopener noreferrer'" in link and "a.target = '_blank'" in link
    assert js.count(".href =") == 1, "one place sets a link target, and it is checked"


def test_chat_leaves_the_terminal_attached_and_its_size_alone():
    fit = INDEX[INDEX.index("function fitTerminal()"):INDEX.index("function pinToVisualViewport()")]
    assert "(chatOn() && fitDone)) return;" in fit
    assert "#chat {\n    position: absolute; inset: 0;" in INDEX
    assert '<div id="term" hidden><div id="chat" hidden>' in INDEX
    js = chat_js()
    # Swipes on #term become scroll keys for tmux; the chat must swallow its own.
    assert "for (const type of ['touchstart', 'touchmove', 'touchend'," in js
    assert "chatEl.addEventListener(type, (e) => e.stopPropagation()" in js


def test_chat_stop_sends_ctrl_c_and_only_while_a_turn_runs():
    """Esc leaves insert mode in a Claude Code set to vim keys, and the next
    message is then read as editor commands. And Ctrl+C at an idle prompt is
    half of quitting, so Stop shows only on the screen's own busy sign."""
    js = chat_js()
    stop = js[js.index("chatStopBtn.onclick"):]
    stop = stop[:stop.index("};")]
    assert "send('\\x03')" in stop
    # Esc goes only to the agents the server names it for (opencode,
    # Antigravity); anything else, Claude Code included, gets Ctrl+C.
    esc = stop[:stop.index("} else {")]
    assert "chat.stop === 'esc'" in esc and "send('\\x1b')" in esc and "\\x03" not in esc
    assert "mine.stop = data.stop || 'ctrl-c';" in js
    assert "chatStopBtn.hidden = !(chat.busy && !chat.asking);" in js


def test_chat_keeps_a_box_to_type_in_and_falls_back_to_the_terminal():
    assert "composeBar.hidden = !current || (rawMode && !chatOn());" in INDEX
    js = chat_js()
    assert "function chatUnavailable()" in js and "setChatMode(false, false);" in js
    # The view follows the person's last choice, kept across sessions.
    assert "localStorage.setItem('gd_view', on ? 'chat' : 'term')" in js
    assert "toTermBtn.onclick = () => setChatMode(false, true);" in js
    for fn in ("function attach(name) {", "function showDeck() {"):
        body = INDEX[INDEX.index(fn):INDEX.index(fn) + 400]
        assert "chatClose();" in body, f"{fn} must drop the previous session's chat"


def test_chat_polls_only_while_the_page_is_visible():
    js = chat_js()
    poll = js[js.index("async function chatPoll()"):js.index("function chatSchedule")]
    assert "document.hidden" in poll
    assert "if (chat !== mine) return;" in poll, "an answer for a session since left is dropped"


def test_terminal_under_the_chat_cannot_cover_the_compose_box():
    """The terminal is not refitted under the chat, so with the soft keyboard
    up it is taller than #term. It spilled over the compose box, unreadable,
    and took the taps meant for the buttons there."""
    assert ".chat-mode #term { overflow: hidden; }" in INDEX
    assert ".chat-mode #term .xterm { visibility: hidden; }" in INDEX


def test_chat_stays_on_the_newest_message_when_the_keyboard_opens():
    js = chat_js()
    assert "if (chatPinned && chatOn()) chatToBottom(); }).observe(chatScroll);" in js


def test_manifest_uses_the_page_background():
    import json
    from pathlib import Path
    static = Path(__file__).parent.parent / "server" / "static"
    m = json.loads((static / "manifest.json").read_text())
    page = (static / "index.html").read_text()
    assert f"--bg: {m['background_color']};" in page and m["theme_color"] == m["background_color"]
