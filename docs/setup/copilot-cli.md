# GitHub Copilot CLI

For Windows, macOS, and Linux. [What has been tested](#what-has-been-tested) is at the end.

You need:

- a GitHub account with a Copilot plan. If your company provides it, the Copilot CLI policy must be on for your organization,
- Node 22 or later, Git, and a clone of this repository: see [Before you start](README.md#before-you-start),
- on Windows, PowerShell (Windows PowerShell 5.1 works).

## 1. Install Copilot CLI

```powershell
# Windows
winget install GitHub.Copilot
```

```bash
# macOS or Linux
brew install --cask copilot-cli
```

Or, on any platform, `npm install -g @github/copilot` (needs Node 22 or later). Check with `copilot --version`.

## 2. Install the skills as a plugin

```bash
copilot plugin marketplace add Aaronjacobs000/sophos-fusion-skills
copilot plugin install sophos-fusion-skills@sophos-fusion-skills
```

It prints `Installed 9 skills`. `copilot skill list` shows them under **Plugin skills**. Run `copilot plugin update sophos-fusion-skills` to update later.

Skip this step and the skills still work from the clone: Copilot CLI reads `AGENTS.md` and `.github/copilot-instructions.md`, which point to `skills/playbooks/SKILL.md`, and the first prompt names the skill file. The plugin adds the skills to `/skills list` and lets you call them by name, such as `/parsers`.

Installing straight from the repository (`copilot plugin install Aaronjacobs000/sophos-fusion-skills`) also works, but Copilot CLI warns that direct installs are deprecated.

## 3. Start a session in the clone

```bash
cd sophos-fusion-skills
copilot
```

Copilot CLI asks whether you trust the files in this folder. Choose **Yes**, or **Yes, and remember this folder for future sessions**. If you aren't signed in, enter `/login` and follow the prompts.

## 4. Let it run commands

Copilot CLI asks before commands and file changes that no earlier approval covers. For each prompt, choose **Yes** for this one call, an option that allows the tool for this location or for the rest of the session, or **No** to stop it and say what to do instead.

The sample workspace and the parser folder are outside the clone, so Copilot CLI also asks for access to those directories. Allow them when asked, or add the parser folder when you start the session (the folder must exist):

```bash
copilot --add-dir ~/parsers                # macOS or Linux
copilot --add-dir "$HOME\parsers"          # Windows PowerShell
```

In a running session, `/add-dir <full path>` does the same.

To stop the prompts for `node` commands, start with `copilot --allow-tool='shell(node:*)'`. That allows every `node` command, including ones with `--yes` that write to a tenant, so keep reading what it runs.

## 5. First prompt

```text
Read skills/parsers/SKILL.md in this repository and follow it.
Build a custom parser for the log lines in <full path to your sample file>.
Put the parser folder outside this repository, in ~/parsers/<short-name>.
Run node skills/parsers/scripts/parser.mjs check on that folder and fix the parser until check reports 0 errors.
Stop there: no tenant-check, no install, nothing that needs a tenant.
Then show me the summary from the last check.
```

Add a line for anything you already know, such as the schema or a value to keep. With the plugin installed, you can start with `Use the /parsers skill.` instead of the first line.

## 6. Confirm it ran the check

1. Scroll back to the shell call that ran `node ... parser.mjs check`, and read its output: `"ok": true` and `"errors": 0`. No such call means no check.
2. Run it yourself in another terminal, from the clone:

   ```bash
   node skills/parsers/scripts/parser.mjs check ~/parsers/<short-name>
   ```

   In PowerShell, use `"$HOME\parsers\<short-name>"` for the folder.

3. Read a few records in the folder's `expected.json`: see [Check the agent's work yourself](README.md#check-the-agents-work-yourself).

## If it goes wrong

| Symptom | Fix |
| ------- | --- |
| `/login` fails, or Copilot says you have no access | Your account needs a Copilot plan, and a company plan needs the Copilot CLI policy on. Ask your Copilot admin |
| `/skills list` doesn't show `parsers` | Run `copilot plugin list`. If the plugin is missing, repeat step 2, then `/skills reload` |
| A warning that direct plugin installs are deprecated | Uninstall it (`copilot plugin uninstall sophos-fusion-skills`) and use the marketplace commands in step 2 |
| Access to `~/parsers` or the sample workspace is denied | Allow the directory when asked, or add it with `/add-dir <full path>` |
| `npm install -g` fails in PowerShell with a script execution error | Use `winget install GitHub.Copilot`, or run `npm.cmd install -g @github/copilot` |
| Node version, proxy, certificate, or other script errors | See [Problems any agent can hit](README.md#problems-any-agent-can-hit) |

## What has been tested

On 05/12/2026, on macOS, with Copilot CLI 1.0.121 installed from npm into a scratch folder and no sign-in:

- `copilot --version`, `copilot plugin --help`, and `copilot skill --help` ran.
- `copilot plugin marketplace add Aaronjacobs000/sophos-fusion-skills` and `copilot plugin install sophos-fusion-skills@sophos-fusion-skills` installed the plugin and reported 9 skills. `copilot plugin list` and `copilot skill list` showed them, and `copilot plugin update sophos-fusion-skills` reported it up to date.
- A direct install from the local clone also installed 9 skills, with the deprecation warning above.
- The trust prompt, approval options, `/add-dir`, and `--allow-tool` were checked against GitHub's documentation as of 04/12/2026. The winget and Homebrew package names were checked against those package lists.

Not tested: `/login` and a Copilot session, so no agent has run the first prompt in Copilot CLI yet, and nothing on Windows. The same prompt ran end to end in Claude Code (see [claude-code.md](claude-code.md)).
