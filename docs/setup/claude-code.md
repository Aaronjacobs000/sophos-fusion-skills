# Claude Code

For Windows, macOS, and Linux. [What has been tested](#what-has-been-tested) is at the end.

You need:

- a Claude Pro, Max, Team, or Enterprise plan, or a Claude Console account. The free claude.ai plan doesn't include Claude Code. Amazon Bedrock, Google Cloud, and Microsoft Foundry also work,
- Node 22 or later, Git, and a clone of this repository: see [Before you start](README.md#before-you-start). On Windows, Git for Windows also gives Claude Code its Bash tool. Without it, Claude Code runs commands in PowerShell.

## 1. Install Claude Code

```bash
# macOS, Linux, or WSL
curl -fsSL https://claude.ai/install.sh | bash
```

```powershell
# Windows PowerShell
irm https://claude.ai/install.ps1 | iex
```

Or `brew install --cask claude-code` on macOS, or `winget install Anthropic.ClaudeCode` on Windows. Open a new terminal and check with `claude --version`.

## 2. Install the skills as a plugin

From a terminal:

```bash
claude plugin marketplace add Aaronjacobs000/sophos-fusion-skills
claude plugin install sophos-fusion-skills@sophos-fusion-skills
```

`claude plugin list` shows it as enabled. The skills load in every new session and appear as `/sophos-fusion-skills:parsers` and so on. In a running session, use `/plugin marketplace add` and `/plugin install` with the same arguments instead.

To use the clone without installing anything, start Claude Code from the clone with `claude --plugin-dir .`, which loads the plugin for that session only.

## 3. Start a session in the clone

```bash
cd sophos-fusion-skills
claude
```

The first time, Claude Code asks you to log in in your browser, and asks whether you trust the folder.

## 4. Let it run commands

In the default mode (shown as Manual), Claude Code asks before shell commands other than read-only ones, and before file edits. For a command, **Yes, and don't ask again** saves a rule for that command prefix in this repository, such as `Bash(node *)`, so read what you approve. A command with `--yes` writes to a tenant.

The sample workspace and the parser folder are outside the clone. Claude Code asks before it works there. To allow the parser folder for the session, run `/add-dir ~/parsers`, or start with `claude --add-dir ~/parsers`.

## 5. First prompt

```text
Read skills/parsers/SKILL.md in this repository and follow it.
Build a custom parser for the log lines in <full path to your sample file>.
Put the parser folder outside this repository, in ~/parsers/<short-name>.
Run node skills/parsers/scripts/parser.mjs check on that folder and fix the parser until check reports 0 errors.
Stop there: no tenant-check, no install, nothing that needs a tenant.
Then show me the summary from the last check.
```

Add a line for anything you already know, such as the schema or a value to keep. With the plugin loaded, `/sophos-fusion-skills:parsers` followed by the same request also works.

## 6. Confirm it ran the check

1. Find the Bash (or PowerShell) call that ran `node ... parser.mjs check` and read its output: `"ok": true` and `"errors": 0`. No such call means no check.
2. Run it yourself from the clone:

   ```bash
   node skills/parsers/scripts/parser.mjs check ~/parsers/<short-name>
   ```

   In PowerShell, use `"$HOME\parsers\<short-name>"` for the folder.

3. Read a few records in the folder's `expected.json`: see [Check the agent's work yourself](README.md#check-the-agents-work-yourself).

## If it goes wrong

| Symptom | Fix |
| ------- | --- |
| `claude` is not found after install | Open a new terminal. If it's still missing, the install folder isn't on your PATH: see Anthropic's [install troubleshooting](https://code.claude.com/docs/en/troubleshoot-install) |
| Login says your plan doesn't include Claude Code | The free plan doesn't. Use a paid plan, a Console account, or a cloud provider |
| `/sophos-fusion-skills:parsers` isn't in the `/` menu | Run `claude plugin list`. If it's installed, run `/reload-plugins` or start a new session |
| On Windows, Claude Code can't find Git Bash | In `~/.claude/settings.json`, set `CLAUDE_CODE_GIT_BASH_PATH` under `env` to your `bash.exe`, such as `C:\\Program Files\\Git\\bin\\bash.exe` |
| Node version, proxy, certificate, or other script errors | See [Problems any agent can hit](README.md#problems-any-agent-can-hit) |

## What has been tested

On 05/12/2026, on macOS, with Claude Code 2.1.322:

- From the clone, `claude -p --plugin-dir .` ran the first prompt on 8 synthetic CEF lines from a made-up NDR product, with three extra lines asking for `scwx.nids`, a fixed `sensor_type`, and a priority mapping. The session loaded all 9 skills, then ran `samples add`, `scaffold`, and `check`, edited the parser, and finished with `check` at 0 errors and all 8 lines on `scwx.nids`, in 24 turns and about 90 seconds. That run was non-interactive with an allowed-tools list, so it didn't show the trust or approval prompts.
- `claude plugin marketplace add Aaronjacobs000/sophos-fusion-skills` and `claude plugin install sophos-fusion-skills@sophos-fusion-skills` ran in a separate config folder. `claude plugin list` showed the plugin enabled, and `claude plugin details` listed the 9 skills.
- The install commands, plans, and permission behavior were checked against Anthropic's documentation on 05/12/2026.

Not tested: Windows, and the interactive prompts above.
