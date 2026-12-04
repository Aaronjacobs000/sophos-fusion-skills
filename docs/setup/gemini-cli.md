# Gemini CLI

For Windows, macOS, and Linux. [What has been tested](#what-has-been-tested) is at the end.

You need:

- a Google account or a Gemini API key to sign in,
- Node 22 or later, Git, and a clone of this repository: see [Before you start](README.md#before-you-start). Gemini CLI itself runs on Node 20, but the skills need 22.

## 1. Install Gemini CLI

```bash
npm install -g @google/gemini-cli
```

Or `brew install gemini-cli` on macOS. Check with `gemini --version`.

## 2. Link the skills

```bash
gemini skills link <path to the clone>/skills
```

Confirm when it asks. It links all 9 skills into your user skills folder (junctions on Windows, which need no admin rights), and `gemini skills list` shows them as enabled. Links keep the scripts next to the shared `lib/` folder. Don't use `gemini skills install` here: it copies each skill folder, and the copies fail with `ERR_MODULE_NOT_FOUND` because `lib/` isn't there.

The clone also has a `GEMINI.md` that imports `AGENTS.md`, so Gemini gets the repository rules when you start it in the clone.

## 3. Start a session in the clone

```bash
cd sophos-fusion-skills
gemini
```

Trust the folder when Gemini asks. In an untrusted folder, Gemini skips the folder's own skills and won't auto-accept any tool. Sign in when prompted.

## 4. Let it run commands

By default Gemini asks before every shell command. Choose **Allow once**, or **Allow for this session** for that command. It also asks before it activates a skill, showing the skill's name and folder. A command with `--yes` writes to a tenant: allow it only when you asked for that write.

The sandbox is off by default. If you start Gemini with `--sandbox` on macOS, writes are confined to the project folder, which blocks the sample workspace and `~/parsers`.

On Windows, Gemini runs commands with `powershell.exe`. The skill files show some commands in bash form, such as `PS=${CLAUDE_SKILL_DIR}/scripts/parser.mjs`. If a command fails on that, ask Gemini to run `node` with the script's full path instead.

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

1. Find the shell command that ran `node ... parser.mjs check` and read its output: `"ok": true` and `"errors": 0`. No such command means no check.
2. Run it yourself from the clone: `node skills/parsers/scripts/parser.mjs check ~/parsers/<short-name>` (in PowerShell, `"$HOME\parsers\<short-name>"`).
3. Read a few records in the folder's `expected.json`: see [Check the agent's work yourself](README.md#check-the-agents-work-yourself).

## If it goes wrong

| Symptom | Fix |
| ------- | --- |
| `gemini skills list` doesn't show `parsers` | Run `gemini skills link` again with the path to the clone's `skills` folder |
| `ERR_MODULE_NOT_FOUND` from a skill script | The skill was copied, not linked. Remove the copies and link instead (step 2) |
| Skills or tools are skipped, or nothing is auto-accepted | The folder isn't trusted. Trust it with `/permissions`, or restart and accept the trust prompt |
| A command fails on `${CLAUDE_SKILL_DIR}` on Windows | Ask Gemini to run `node` with the full script path |
| Node version, proxy, certificate, or other script errors | See [Problems any agent can hit](README.md#problems-any-agent-can-hit) |

## What has been tested

On 05/12/2026, on macOS, with Gemini CLI 0.72.0 installed from npm into a scratch folder, its home folder moved to scratch, and no sign-in:

- `gemini skills link` on the clone's `skills` folder linked all 9 skills, `gemini skills list` showed them enabled, and a linked `parser.mjs --help` ran.
- `gemini skills install` on the same folder copied the skills, and the copied script failed with `ERR_MODULE_NOT_FOUND`.
- Gemini's code links with directory junctions on Windows. That was read in the installed package, not run.
- The approval options, folder trust, `GEMINI.md` imports, the sandbox, and the Windows shell were checked against the Gemini CLI documentation as of 04/12/2026 and the 0.72.0 package.

Not tested: sign-in and a Gemini session, so no agent has run the first prompt in Gemini CLI yet, and nothing on Windows.
