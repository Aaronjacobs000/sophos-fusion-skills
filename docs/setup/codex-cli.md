# OpenAI Codex CLI

For Windows, macOS, and Linux. Codex runs natively on Windows; WSL2 is optional. [What has been tested](#what-has-been-tested) is at the end.

You need:

- a ChatGPT account or an OpenAI API key to sign in,
- Node 22 or later, Git, and a clone of this repository: see [Before you start](README.md#before-you-start).

## 1. Install Codex

```bash
# macOS or Linux
curl -fsSL https://chatgpt.com/codex/install.sh | sh
```

```powershell
# Windows
powershell -ExecutionPolicy ByPass -c "irm https://chatgpt.com/codex/install.ps1 | iex"
```

Or `brew install --cask codex`, or `npm install -g @openai/codex` on any platform. Check with `codex --version`.

## 2. Install the skills as a plugin

```bash
codex plugin marketplace add Aaronjacobs000/sophos-fusion-skills
codex plugin add sophos-fusion-skills@sophos-fusion-skills
```

`codex plugin list` then shows it installed and enabled. In a session, `/plugins` does the same from a menu. Start a new session after installing. The skills appear as `sophos-fusion-skills:parsers` and so on.

Without the plugin, the first prompt still works from the clone: Codex reads `AGENTS.md` before it starts, and the prompt names the skill file.

## 3. Make room in the sandbox

In a git folder, Codex starts with a sandbox that can write only inside the folder, with network access off. The parser skill writes outside the clone, to its sample workspace and to the parser folder, so create both folders and add them when you start Codex:

```bash
# macOS or Linux
mkdir -p ~/.local/state/sophos-fusion-skills ~/parsers
cd sophos-fusion-skills
codex --add-dir ~/.local/state/sophos-fusion-skills --add-dir ~/parsers
```

```powershell
# Windows PowerShell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\sophos-fusion-skills", "$HOME\parsers"
cd sophos-fusion-skills
codex --add-dir "$env:LOCALAPPDATA\sophos-fusion-skills" --add-dir "$HOME\parsers"
```

Create the folders first: in a test, a writable folder that didn't exist when Codex started stayed read-only. Without `--add-dir`, Codex asks to run each of those commands outside the sandbox.

`check` needs no network. The tenant steps do: approve those commands when Codex asks, or turn on `network_access` under `[sandbox_workspace_write]` in your Codex config.

## 4. Approvals

Codex asks before anything the sandbox doesn't cover. Use `/permissions` in a session to change how much it asks. A command with `--yes` writes to a tenant: approve it only when you asked for that write.

## 5. First prompt

```text
Read skills/parsers/SKILL.md in this repository and follow it.
Build a custom parser for the log lines in <full path to your sample file>.
Put the parser folder outside this repository, in ~/parsers/<short-name>.
Run node skills/parsers/scripts/parser.mjs check on that folder and fix the parser until check reports 0 errors.
Stop there: no tenant-check, no install, nothing that needs a tenant.
Then show me the summary from the last check.
```

Add a line for anything you already know, such as the schema or a value to keep.

## 6. Confirm it ran the check

1. Find the command that ran `node ... parser.mjs check` in the session and read its output: `"ok": true` and `"errors": 0`. No such command means no check.
2. Run it yourself from the clone: `node skills/parsers/scripts/parser.mjs check ~/parsers/<short-name>` (in PowerShell, `"$HOME\parsers\<short-name>"`).
3. Read a few records in the folder's `expected.json`: see [Check the agent's work yourself](README.md#check-the-agents-work-yourself).

## If it goes wrong

| Symptom | Fix |
| ------- | --- |
| `EPERM` or "operation not permitted" when the skill writes its sample workspace or parser folder | Create both folders, then start Codex with `--add-dir` for each (step 3) |
| `ENOTFOUND` or a network error on a tenant command | The sandbox has no network by default. Approve the command outside the sandbox, or turn on `network_access` |
| The skills aren't listed after `codex plugin add` | Start a new session. Check `codex plugin list` |
| Node version, proxy, certificate, or other script errors | See [Problems any agent can hit](README.md#problems-any-agent-can-hit) |

## What has been tested

On 05/12/2026, on macOS, with Codex CLI 0.174.0 installed from npm into a scratch folder and no sign-in:

- `codex plugin marketplace add Aaronjacobs000/sophos-fusion-skills` and `codex plugin add sophos-fusion-skills@sophos-fusion-skills` installed version 0.2.0, and `codex plugin list` showed it installed and enabled. Codex's own prompt dump listed all 9 skills as `sophos-fusion-skills:<name>`.
- In Codex's workspace-write sandbox, a Node script could not write the state folder or reach the network. With the folder as a writable root it could write, but only when the folder existed before launch. With `network_access` on it reached the network.
- The install commands, Windows support, `AGENTS.md`, `/plugins`, and `/permissions` were checked against OpenAI's Codex documentation as of 04/12/2026.

Not tested: sign-in and a Codex session, so no agent has run the first prompt in Codex yet. The sandbox test set the writable folder in Codex's config, not with `--add-dir`. Nothing ran on Windows.
