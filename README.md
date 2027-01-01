# couchdeck

A phone-friendly web terminal for the tmux sessions already running on your
machine. Open it in a mobile browser, see every session as a card, tap one to
attach, and start a new coding agent (Claude Code, Codex, opencode, grok,
Antigravity, or a plain shell) in any project folder without typing a command
line on a phone keyboard.

**New: a chat view for the AI CLIs.** A session running Claude Code, Grok,
Cursor, opencode, Antigravity or Codex opens as a conversation, not a
terminal: formatted replies, tool calls folded away, a box to type in. The
real terminal stays one tap away.

![Chat view next to the deck, grouped by CLI](docs/screenshots/chat-wide.png)

It is built for one person reaching their own box over a private network such
as [Tailscale](https://tailscale.com). **It has no login.** Anyone who can
reach the page gets a shell as the user running it. Read [Security](#security)
before you expose it anywhere.

| Chat view | Deck | Terminal | New session |
|---|---|---|---|
| ![Chat view of a Claude Code session](docs/screenshots/chat.png) | ![Deck of session cards](docs/screenshots/deck.png) | ![Attached terminal with key bar](docs/screenshots/attached.png) | ![New-session dialog](docs/screenshots/new-session.png) |

## What it does

- **Chat view** for Claude Code, Grok, Cursor, opencode, Antigravity and Codex.
  Your messages, the replies as formatted text (headings, lists, tables,
  code), and each run of tool calls folded into a line you can open.
  - Type in the box at the bottom; **Stop** interrupts a running turn.
  - **Copy** sits under every message and on every code block. **Copy last**
    takes the newest reply, **Copy all** the whole conversation as text, ready
    to paste into another agent.
  - **Terminal** switches to the real terminal, which stays attached
    underneath, and **Chat** switches back. The deck remembers your choice.
  - When the agent asks something only the terminal can answer (a permission
    prompt, a menu), the chat says so and takes you there.
  - The conversation is read from the agent's own files on the machine and
    sent nowhere else. None of those formats is documented, so a CLI update
    can break the view; the terminal keeps working when it does. The Codex
    reader is built from saved session files and has not been run against a
    live Codex. Other CLIs and plain shells open as a terminal.
- **Upload a file to a session.** The paperclip next to the send button
  saves a file from your phone or computer (a screenshot, a PDF; up to 50 MB)
  into `.uploads/` in the session's directory and puts its path in the box
  you type in, so you can tell the agent what to do with it. The folder
  keeps itself out of git. Nothing is sent until you press send.
- **The deck is your real tmux sessions**, the same ones `tmux ls` shows. Each
  card shows the running command, the project folder, how long since the last
  output, and the last few meaningful lines of the pane, so a waiting
  permission prompt is readable without attaching.
  - Green dot: a client is attached now. Amber: nobody attached, but output in
    the last 60 seconds (an agent still working). Grey: quiet.
- **Tap a card to attach.** A full interactive terminal (xterm.js over a PTY
  running `tmux attach`), so agent TUIs, colours and keys work.
- **＋ starts an agent**: pick a folder under `PROJECTS_ROOT`, pick a launcher,
  and (for opencode) a model read live from your opencode config.
- **Built for phones**: a key bar (Ctrl, ^C, Esc, Tab, arrows, paste, hide
  keyboard), a compose bar that works around Android IME quirks, swipe to
  scroll, automatic reconnect when the phone switches networks, light and dark
  themes, and an installable PWA manifest.
- **Copy** on the key bar opens a sheet with the commands found on screen
  (code blocks and inline code, newest first, one Copy button each) and the
  pane text with the agent's line wrapping undone.
- **Second opinion** (⋯ on a card, or **2nd** on the key bar) brings another
  agent into the same project directory: one already open there, or a new one.
  The first agent's screen is saved to `.couchdeck/handoff/<session>.md` in
  the project (the folder ignores itself in git), and the second agent opens
  with a request to read it waiting in the compose bar. Nothing is sent until
  you send it. Do the same from the second session to hand its answer back.
- **Wide screens** (900px and up) keep the deck as a side panel next to the
  open session; click a card to switch. The panel button hides it; at home
  it opens the top session with the panel beside it.
- **The shell button** (next to **CLIs**) opens a plain shell in your home
  directory.
- **Search** the deck by session name, command or path.
- **Filter by CLI**: the chips under the search show only one CLI's sessions
  (Claude Code, Grok, Shell and so on). Tap the chip again, or **All**, for
  everything. The choice is remembered.
- **Select** (next to search) kills several sessions at once: tick cards, a
  group title for a whole group, **Shells** for every plain shell, or **All**
  for every card the search shows, then **Kill**.
- **Settings** (⚙): theme, font size, and whether a session opens in this tab
  or a new browser tab.
- **Nothing is killed when you leave.** Going back to the deck just detaches;
  tmux keeps the work.
- **Grouped by CLI.** The deck puts each session under a header for the CLI
  it runs (Claude Code, Grok, a shell…) and gives each group a colour, shown
  as a stripe down its cards. Tap a header to fold its group; a search still
  finds what is inside.
- **Sessions survive a reboot.** tmux does not, so the deck writes its list to
  a file every 30 seconds: name, directory, what was running and the last
  lines on screen. After a reboot (or a crash of the tmux server) those
  sessions are still on the deck, drawn with a dashed border. Tap one and it
  starts again in its directory, with the agent back on the conversation it
  was in. Nothing is restarted until you open it. **Forget session** in the ⋯
  menu drops one from the list; a session you kill or close yourself is not
  kept.

## Requirements

- Linux with `tmux` 3.2 or newer (macOS may work but is untested)
- Python 3.10 or newer (tested on 3.12)
- A private network between your phone and the machine. Tailscale is the
  tested setup; the app recognises its MagicDNS name automatically.
- Optional: the agent CLIs you want to launch (`claude`, `codex`, `opencode`,
  `grok`, `agy`). Launchers for missing tools just fail in the new pane.

## Install

```bash
git clone https://github.com/frasod/couchdeck.git ~/couchdeck
cd ~/couchdeck
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
cp .env.example .env
```

## Quickstart

Bind to your Tailscale address and start it:

```bash
cd ~/couchdeck
sed -i 's/^COUCHDECK_BIND=.*/COUCHDECK_BIND=tailscale/' .env
./scripts/run.sh
```

Then open `http://<your-tailscale-ip>:3320` on your phone. To try it on the
same machine first, leave `COUCHDECK_BIND=127.0.0.1` and open
`http://127.0.0.1:3320`.

### HTTPS (recommended)

Browsers only allow clipboard access and PWA install on a secure origin.
`tailscale serve` gives you a real certificate with no extra config, and lets
the app stay bound to `127.0.0.1`:

```bash
tailscale serve --bg --https=3443 http://127.0.0.1:3320
```

Open `https://<machine>.<tailnet>.ts.net:3443`. Undo with
`tailscale serve --https=3443 off`.

### Run it as a service

```bash
mkdir -p ~/.config/systemd/user
cp ~/couchdeck/contrib/couchdeck.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now couchdeck
loginctl enable-linger "$USER"     # keep running after you log out
```

The unit assumes the repo is at `~/couchdeck`; edit its paths if not.

## Configuration

All settings are environment variables, read from `.env` by `scripts/run.sh`.
The main ones:

| Variable | Default | Purpose |
|---|---|---|
| `COUCHDECK_BIND` | `127.0.0.1` | Listen address. `tailscale` looks up your Tailscale IPv4. |
| `COUCHDECK_PORT` | `3320` | Listen port. |
| `PROJECTS_ROOT` | `~/projects` | Folders offered when starting a session. |
| `COUCHDECK_LAUNCHERS` | `~/.config/couchdeck/launchers.json` | Your launcher list (below). |
| `COUCHDECK_SESSIONS_STATE` | `~/.local/state/couchdeck-sessions.json` | Where the session list is kept across reboots. |
| `COUCHDECK_ALLOW_CUSTOM_CMD` | off | Allow a free-text command instead of launchers only. |
| `COUCHDECK_HOSTS` | none | Extra host names the app answers to (reverse proxy, CNAME). |
| `COUCHDECK_ORIGINS` | none | Extra origins allowed to open the terminal WebSocket. |
| `COUCHDECK_ALLOW_PUBLIC` | off | Allow requests on a public IP. Don't. |
| `COUCHDECK_TAILSCALE_USERS` | none | Tailscale logins allowed in, comma-separated. See [Only your Tailscale login](#only-your-tailscale-login). |

### Launchers

Without a launchers file you get Claude Code, Grok, opencode, Codex,
Antigravity and a plain shell. To replace the list, write
`~/.config/couchdeck/launchers.json`:

```json
[
  {"id": "claude", "label": "Claude Code", "template": "claude"},
  {"id": "opencode", "label": "opencode", "template": "opencode", "models": "opencode"},
  {"id": "work", "label": "Agent (work account)", "template": "my-agent-wrapper",
   "continue": "my-agent-wrapper --continue",
   "note": "Logs in with the work account."},
  {"id": "shell", "label": "Shell only", "template": ""}
]
```

- `template` is typed into a shell in the new session, so treat this file like
  your `.bashrc`.
- `{name}` in a template becomes the session name.
- `"models": "opencode"` adds a model picker filled from
  `~/.config/opencode/opencode.json[c]`; the choice is appended as
  `--model <id>`, shell-quoted.
- `note` appears under **Your launchers** in the in-app CLI guide.
- `continue` is the line that brings the agent back after a reboot, on the
  latest conversation in that directory (`"continue": "my-agent --continue"`).
  `resume` does the same for one conversation by id, written `{session}`;
  couchdeck only knows that id for Claude Code. A launcher with neither comes
  back as a shell in the right directory, with its `template` waiting in the
  compose bar. The built-in launchers have these already, but a launchers
  file replaces the whole list, so add them to your own entries.
- `color` is the launcher's group colour on the deck, as `"#rrggbb"`. Without
  one, launchers take colours from a built-in list in the order they appear.
- The file is re-read on every request; a broken file logs a warning and falls
  back to the defaults.

### tmux and shell tips

- Truecolor in the browser needs this in `~/.tmux.conf`:
  `set -as terminal-features ",xterm-256color:RGB"`
- Sessions started by couchdeck carry `COUCHDECK_SESSION=1`. If your shell
  renames tmux sessions from a prompt hook, skip it when that variable is set,
  or the phone will lose track of the session it just created.
- Attaching from the phone detaches other clients of that session (`tmux attach
  -d`), because a tmux window has one size and a wider desktop client would
  leave the phone with a clipped view. Your desktop terminal can reattach any
  time.

## Security

couchdeck hands out a shell and has no authentication. Its security boundary is
the network: only run it where every device that can reach the port is yours.

What it does to keep that boundary honest:

- Refuses requests that arrive on a publicly routable address unless
  `COUCHDECK_ALLOW_PUBLIC=1`, so `--host 0.0.0.0` on a VPS does not give a shell
  to the internet.
- Accepts only known host names (IP literals, `localhost`, the machine's
  hostname, its Tailscale MagicDNS name, `COUCHDECK_HOSTS`), which blocks DNS
  rebinding.
- Checks `Origin` on the WebSocket and on every write, so a web page you visit
  cannot drive the terminal.
- Serves the page with a per-response CSP nonce, `frame-ancestors 'none'` and
  `nosniff`; treats session names and pane text as untrusted.
- Validates session names against an allowlist and shell-quotes model ids.
- Keeps the saved session list, which holds the last lines of each screen, and
  uploaded files readable by your user only.

**Don't put anything between the internet and couchdeck** (Tailscale Funnel,
a reverse proxy, a router port forward, a Docker port mapping) unless that
layer adds its own login. The public-address check sees the address the
request arrived on, not who sent it, so a request forwarded from outside looks
like a private one and gets a shell. `tailscale serve` is fine: it stays
inside your tailnet.

### Only your Tailscale login

By default anyone who can reach the port gets in. Behind `tailscale serve` you
can narrow that to your own Tailscale account, so a shared node or a guest's
device on your tailnet can't open a shell either:

```bash
echo 'COUCHDECK_TAILSCALE_USERS=you@example.com' >> ~/couchdeck/.env
```

Use the login `tailscale status` shows for you. With this set:

- Only requests that `tailscale serve` forwards from one of these logins get
  in. serve replaces any `Tailscale-User-Login` header the client sent with
  the real one, and sends none for Funnel or for tagged nodes, so those are
  refused too.
- Direct connections to the port from other devices are refused, even with a
  forged header, so open couchdeck only at its `https://….ts.net` address.
- Programs running on the machine itself can still connect, as with any local
  service; they already run as a user of that machine.

Known gap: no rate limiting. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Development

```bash
./venv/bin/python -m pytest tests/ -q
```

The tests drive a real tmux server and assert on pane contents, not just HTTP
status codes. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). Vendored xterm.js files are MIT-licensed by their authors; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Not affiliated

couchdeck is an independent project. It is not affiliated with, endorsed by or
sponsored by Anthropic, xAI, Anysphere (Cursor), OpenAI, Google or the opencode
project. Claude Code, Grok, Cursor, Codex, Antigravity and opencode are named
only to say which command-line tools couchdeck can start; those names and any
related marks belong to their owners.
