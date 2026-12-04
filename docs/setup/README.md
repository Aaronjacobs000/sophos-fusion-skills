# Set up an agent for these skills

The skills are instructions plus Node scripts, and the scripts do the checking. To use them, the agent has to run commands such as `node skills/parsers/scripts/parser.mjs check` on your computer. You need:

- an agent that can run commands in a terminal on your machine: a coding agent in an IDE, or an agent CLI,
- this repository cloned on that machine,
- Node 22 or later, and Git.

A chat agent that only has the GitHub link, such as a Copilot Studio agent with the repository as a knowledge source or a web chat, can read these pages but can't run anything. Its parser or playbook has never been through a check, and it can contain things the check refuses, such as a schema that doesn't exist.

## Pick a guide

| Agent | Guide | What has been tested |
| ----- | ----- | -------------------- |
| VS Code with GitHub Copilot (Windows, macOS) | [vscode-copilot.md](vscode-copilot.md) | Settings and commands checked in VS Code 1.149. No Copilot session run yet |
| GitHub Copilot CLI | [copilot-cli.md](copilot-cli.md) | Install and plugin install run. No Copilot session run yet |
| Claude Code | [claude-code.md](claude-code.md) | End to end on macOS: parser built, `check` at 0 errors |
| Cursor | [cursor.md](cursor.md) | Docs only. Nothing run |
| OpenAI Codex CLI | [codex-cli.md](codex-cli.md) | Install, plugin install, and a sandbox check run. No Codex session run yet |
| Gemini CLI | [gemini-cli.md](gemini-cli.md) | Install and skill linking run. No Gemini session run yet |

Each guide ends with exactly what was run and when. Reports from other setups are welcome as issues.

## Before you start

Every guide starts here.

### Install Node and Git

Windows, in PowerShell or Command Prompt (or use your company's software portal):

```powershell
winget install OpenJS.NodeJS.LTS
winget install Git.Git
```

macOS, with [Homebrew](https://brew.sh) (or the installer from [nodejs.org](https://nodejs.org)):

```bash
brew install node git
```

Close and reopen your terminal and your IDE so they pick up the new PATH, then check:

```bash
node --version
git --version
```

`node --version` should print v22 or later. The current LTS (v26) is fine.

### Clone the repository

Clone it into a local folder that OneDrive or another sync client doesn't manage, such as `C:\src` or `~/src`. Sync clients can hold or move files while a command runs.

```bash
git clone https://github.com/Aaronjacobs000/sophos-fusion-skills.git
cd sophos-fusion-skills
node skills/parsers/scripts/parser.mjs check examples/parsers/opencanary
```

The last line checks the example parser. Its JSON output starts with `"ok": true` and shows `"errors": 0`. If yours does, Node and the clone work, and any later problem is in the agent setup. Run `git pull` in the folder to update.

## The first prompt

Every guide uses the same first task: draft a parser from a sample file and check it offline. Nothing touches a tenant. Start the agent in the clone, then paste this with your own path and name:

```text
Read skills/parsers/SKILL.md in this repository and follow it.
Build a custom parser for the log lines in <full path to your sample file>.
Put the parser folder outside this repository, in ~/parsers/<short-name>.
Run node skills/parsers/scripts/parser.mjs check on that folder and fix the parser until check reports 0 errors.
Stop there: no tenant-check, no install, nothing that needs a tenant.
Then show me the summary from the last check.
```

Add a line for anything you already know, such as the schema, a value to keep, or how a field maps. On Windows, `~/parsers` is `C:\Users\<you>\parsers`.

## Check the agent's work yourself

An agent can report a check it never ran. When it says it's done:

1. Find the `parser.mjs check` command and its output in the agent's transcript. No command means no check.
2. Run it yourself from the clone, and look for `"ok": true` and `"errors": 0`:

   ```bash
   # macOS
   node skills/parsers/scripts/parser.mjs check ~/parsers/<short-name>
   ```

   ```powershell
   # Windows PowerShell
   node skills/parsers/scripts/parser.mjs check "$HOME\parsers\<short-name>"
   ```

3. Read some values. 0 errors means every sample line ran through the parser. It doesn't mean the values are right. Open `expected.json` in the parser folder and read the records for a few lines, especially lines with unusual characters. In a test on 05/12/2026, the emulator that `check` uses cut short a CEF value holding a URL query string with an unescaped `=`, and `check` still reported 0 errors. `tenant-check`, and Run Test in the Sophos Fusion parser editor, use the real engine, which is the authority.

## Problems any agent can hit

| Symptom | Fix |
| ------- | --- |
| `node` or `git` is not found or not recognized | Install it, then restart the terminal and the IDE so they see the new PATH |
| `node --version` is older than v22 | Install the current LTS. The scripts are tested on 22 and later |
| `git clone` fails or times out behind a proxy | `git config --global http.proxy http://<proxy>:<port>` |
| Tenant commands (`tenant-check`, `profile.mjs test`) time out behind a proxy | Node ignores proxy variables unless told. Set `HTTPS_PROXY` and `NODE_USE_ENV_PROXY=1` |
| `unable to get local issuer certificate` or `self-signed certificate in certificate chain` | Your network inspects TLS. Set `NODE_OPTIONS=--use-system-ca`, or set `NODE_EXTRA_CA_CERTS` to your company's CA file |
| PowerShell says running scripts is disabled on this system | That's a `.ps1` wrapper, such as `npm`'s. Use `npm.cmd`, or ask IT about the execution policy. The skills' commands run `node` directly, which the policy doesn't block |
| A refusal that names a git work tree | The sample workspace and the parser folder must be outside any repository. Use `~/parsers/<short-name>` |
| The agent writes a parser and says it's done, but ran no command | It has no terminal, or it's in a read-only mode. See your agent's guide |

`check` is offline. The proxy and certificate settings only matter for the clone and for the tenant steps.
