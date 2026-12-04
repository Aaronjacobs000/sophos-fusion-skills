# Cursor

For Windows 10 or later and macOS. Nothing in this guide has been run yet: see [What has been tested](#what-has-been-tested).

Cursor's documentation now redirects to docs.grok.com, where the product is called Grok Build. The app, its downloads, and its `~/.cursor` folder still use the Cursor name, and this guide does too.

You need:

- a Cursor account. The Free plan includes Agent, with limited usage,
- Node 22 or later and Git: see [Before you start](README.md#before-you-start).

## 1. Install Cursor

Download it from [cursor.com/downloads](https://cursor.com/downloads) and sign in.

## 2. Clone into Cursor's local plugin folder

Cursor loads local plugins from `~/.cursor/plugins/local`. The folder has to be a real clone: Cursor skips a link that points to a repository somewhere else.

```bash
# macOS
git clone https://github.com/Aaronjacobs000/sophos-fusion-skills.git ~/.cursor/plugins/local/sophos-fusion-skills
```

```powershell
# Windows PowerShell
git clone https://github.com/Aaronjacobs000/sophos-fusion-skills.git "$HOME\.cursor\plugins\local\sophos-fusion-skills"
```

Restart Cursor, or run **Developer: Reload Window**. Open **Customize** and check that the plugin's skills are listed. On an Enterprise plan, an admin setting can block local plugins.

## 3. Open the clone

Open that same folder in Cursor (**File** > **Open Folder**). Cursor reads `AGENTS.md` in the project root, and the first prompt names the skill file, so the first prompt works even if the plugin didn't load.

## 4. Let the agent run commands

Cursor's approval settings are under **Settings** > **Agents**. The modes are Auto-review (the default), Allowlist, and Run Everything. To let `node` commands run without asking, add `node` to the terminal allowlist, or to `terminalAllowlist` in `~/.cursor/permissions.json`. That allows every `node` command, including ones with `--yes` that write to a tenant, so keep reading what it runs.

Cursor's sandbox blocks network access by default, and commands that write outside the workspace, such as the sample workspace and `~/parsers`, go to Auto-review instead of the sandbox. `check` needs no network. For the tenant steps, allow the Sophos hosts (`id.sophos.com`, `*.central.sophos.com`, `api.taegis.sophos.com`) in `networkPolicy` in `~/.cursor/sandbox.json`.

## 5. First prompt

Start a new agent chat and paste:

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

1. Find the terminal command that ran `node ... parser.mjs check` and read its output: `"ok": true` and `"errors": 0`. No such command means no check.
2. Run it yourself in Cursor's terminal: `node skills/parsers/scripts/parser.mjs check ~/parsers/<short-name>` (in PowerShell, `"$HOME\parsers\<short-name>"`).
3. Read a few records in the folder's `expected.json`: see [Check the agent's work yourself](README.md#check-the-agents-work-yourself).

## If it goes wrong

| Symptom | Fix |
| ------- | --- |
| The skills aren't in **Customize** | Check that the clone is a real folder in `~/.cursor/plugins/local`, not a link, then reload the window. Ask your admin if local plugins are blocked |
| A tenant command fails with a network error | Allow the Sophos hosts in `~/.cursor/sandbox.json` (step 4) |
| Node version, proxy, certificate, or other script errors | See [Problems any agent can hit](README.md#problems-any-agent-can-hit) |

## What has been tested

Nothing has been run in Cursor. On 05/12/2026 the steps were checked against the documentation that cursor.com/docs redirects to (docs.grok.com/build). Not checked: whether Cursor loads the skills once or twice, since this repository has both a root `plugin.json` and `.cursor-plugin/plugin.json`, and which shell the agent uses on Windows.
