# VS Code with GitHub Copilot

For Windows and macOS. The steps match VS Code 1.149, where GitHub Copilot ships with the editor. [What has been tested](#what-has-been-tested) is at the end.

You need:

- a GitHub account with Copilot: your company's Copilot Business or Enterprise seat, or a personal plan. Signing in without a plan enrolls the account in Copilot Free,
- Node 22 or later, Git, and a clone of this repository: see [Before you start](README.md#before-you-start).

## 1. Install VS Code

```powershell
# Windows
winget install Microsoft.VisualStudioCode
```

```bash
# macOS
brew install --cask visual-studio-code
```

Or download it from [code.visualstudio.com](https://code.visualstudio.com), or use your company's software portal.

## 2. Sign in to Copilot

Select **Sign In** in the title bar, or open the **Accounts** menu and select **Sign in to use GitHub Copilot**. Follow the browser prompts with the GitHub account that holds your Copilot seat. The Copilot icon in the Status Bar shows your status once you're in.

## 3. Open the clone and trust it

Select **File** > **Open Folder** and choose the `sophos-fusion-skills` folder. VS Code opens a new folder in Restricted Mode, where agents can't run tools or edit files. Trust the folder from the banner at the top, or run **Workspaces: Manage Workspace Trust** from the Command Palette.

## 4. Start an agent session

Open the Chat view with the **Toggle Chat** icon in the title bar, and select **New Chat** (`+`). Before the first prompt, check the controls at the bottom of the chat input:

- **Session Target: Copilot.** This is the harness. Others, such as Claude or Codex, read different instruction files.
- **Agent: Agent.** Ask is read-only and can't run commands. Plan only plans.
- **Permissions: Manual permissions.** See step 5.

## How Copilot finds the skills

- Copilot reads `AGENTS.md` and `.github/copilot-instructions.md` from the open folder on its own, with no setting. Both point it to `skills/playbooks/SKILL.md`, which routes to the other skills. The first prompt below also names the skill file, so the skills work with the folder open and nothing installed.
- The `/` menu lists skills from `.github/skills/`, `~/.copilot/skills/`, and installed plugins. This repository keeps its skills in `skills/`, packaged as a plugin, so they aren't in the `/` menu with just the folder open.
- To add them to the `/` menu (optional), install the plugin. In the chat input, run:

  ```text
  /plugin marketplace add Aaronjacobs000/sophos-fusion-skills
  /plugin install sophos-fusion-skills@sophos-fusion-skills
  ```

  The skills then appear as `/sophos-fusion-skills:parsers` and so on. Plugins are on by default in 1.149. If the **Plugins** page in **Chat: Open Customizations** says they're off, turn on the `chat.plugins.enabled` setting, or ask your Copilot admin if it's locked by policy.

## 5. Let the agent run commands

The agent runs commands with its own shell tool and shows each one in the chat. With **Manual permissions**, the default, it asks before any command that no rule or earlier approval covers. Read the command, then choose:

- **Allow Once** to run this one,
- an **in this Session** option, such as **Allow in this Session**, to approve that command or the prefix it shows until the session ends,
- **Always Allow** to save it for future sessions too.

`parser.mjs check` is offline and safe to approve. A command with `--yes` writes to a tenant: approve it only when you asked for that write.

Sandboxing (`chat.agent.sandbox.enabled`) is off by default. If it's on for you, or your organization requires it, commands that write outside the folder, such as the sample workspace and `~/parsers`, can be blocked. Run `/sandbox policy` in the chat to see the limits, and allow the path when VS Code offers it.

## 6. First prompt

In the session from step 4, paste:

```text
Read skills/parsers/SKILL.md in this repository and follow it.
Build a custom parser for the log lines in <full path to your sample file>.
Put the parser folder outside this repository, in ~/parsers/<short-name>.
Run node skills/parsers/scripts/parser.mjs check on that folder and fix the parser until check reports 0 errors.
Stop there: no tenant-check, no install, nothing that needs a tenant.
Then show me the summary from the last check.
```

Add a line for anything you already know, such as the schema or a value to keep. On Windows, `~/parsers` is `C:\Users\<you>\parsers`. Expect approval prompts to read and edit files in the sample workspace and the parser folder, which are outside the open folder.

## 7. Confirm it ran the check

1. In the chat, find the step that ran `node ... parser.mjs check` and expand its output. You want `"ok": true` and `"errors": 0`. If there's no such step, the check didn't run.
2. Run it yourself: **Terminal** > **New Terminal**, then:

   ```powershell
   # Windows
   node skills/parsers/scripts/parser.mjs check "$HOME\parsers\<short-name>"
   ```

   ```bash
   # macOS
   node skills/parsers/scripts/parser.mjs check ~/parsers/<short-name>
   ```

3. Read a few records in the folder's `expected.json`. 0 errors doesn't prove the values are right: see [Check the agent's work yourself](README.md#check-the-agents-work-yourself).

## If it goes wrong

| Symptom | Fix |
| ------- | --- |
| The agent answers but never runs a command | The picker says Ask or Plan: switch to Agent. Or the folder is in Restricted Mode: trust it (step 3) |
| It writes a parser from the pages and says it's done | Ask it to run the check command and show the output. If it can't run commands, see the first row |
| No chat, or Copilot shows as disabled | Your organization's Copilot policy controls it. Ask your Copilot admin |
| Sign-in fails, or Copilot can't connect | Run **GitHub Copilot: Chat Diagnostics** from the Command Palette and compare the failed checks with your proxy, firewall, or VPN |
| `node` is not recognized in the agent's commands, but works in a new terminal | Quit and reopen VS Code after installing Node, so the agent's shell gets the new PATH |
| A command fails with a sandbox or access error | Run `/sandbox policy`, then allow the path when offered |
| Node version, proxy, certificate, or PowerShell script errors | See [Problems any agent can hit](README.md#problems-any-agent-can-hit) |

## What has been tested

On 05/12/2026, on macOS:

- VS Code 1.149.0 was downloaded, and its build was searched for the settings this guide names (`chat.plugins.enabled`, which defaults to on there, and `chat.agent.sandbox.enabled`) and for its labels and commands, such as Session Target, Manual permissions, Allow Once, Allow in this Session, Always Allow, Workspaces: Manage Workspace Trust, and GitHub Copilot: Chat Diagnostics. All are present.
- The other steps were checked against VS Code's documentation dated 02/12/2026.
- The `/plugin` commands were run as `copilot plugin ...` in GitHub Copilot CLI 1.0.121, which installed the plugin and its 9 skills. They have not been run in VS Code.
- The first prompt ran end to end in Claude Code (see [claude-code.md](claude-code.md)).

Not tested: Copilot sign-in, an agent session in VS Code, and anything on Windows. If you run this guide, an issue saying what worked helps the next person.
