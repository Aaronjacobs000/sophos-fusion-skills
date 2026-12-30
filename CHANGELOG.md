# Changelog

All notable changes to this project are listed here. Versions follow semantic versioning.

## Unreleased

- The `case-ip-threat-feed-block` example never found an address: it read the case's detections without asking for their entities. It now asks for them, ends FAIL when the detections can't be read, and says when only some were read. The CEL reference explains both.
- `rules.mjs tenant-check` no longer counts every Sophos rule as matching any sensor type when the tenant returns those rules with no filters, as two lab tenants did on 30/12/2026. It warns that the sensor types can't be read, sets `sophosCoverage.sensorTypesRead` to false, and says to check Detector Explorer. Before, it could miss that Sophos already names your sensor type, and it warned about techniques from rules on other sources as if they matched yours.

## 0.4.1 (2026-12-23)

Fixes to what `contribute` leaves in a parser, and to drafts Sophos Fusion wouldn't save.

- `parser.mjs contribute` could leave log lines of yours in the entry it wrote. It replaced only a parser's first `!SAMPLE` line, and it kept the test messages the console saves in a script after a `*** Tests ***` line. Now each parser gets one `!SAMPLE` line, from the synthetic samples, and those messages are dropped. If you made an entry with 0.4.0 or earlier from a script with a second `!SAMPLE` line or that block, check it before you upload it.
- `scaffold` no longer writes `*=` into a parser, which Sophos Fusion refuses to save. It could come from the generator's own pattern, for LEEF lines with `|` between their pairs, or from text in the samples. When every line a parser reads holds `*=`, the draft has no `!SAMPLE` line and its header says so. `contribute` passes over such lines too.
- `scaffold --under` writes its own confirms, and they follow the same rule.
- A child parser that `scaffold` names from its event type no longer ends in `_`, which the library refuses.
- `check` now finds a `!SAMPLE` line that isn't in `samples.log` when it is written with spaces, as in `! SAMPLE = `.
- The vendored library is re-synced to commit 28b6b1e. Its checks, which `contribute` runs, now fail a parser whose `!SAMPLE` line isn't in `samples.log`, or that has anything after a `*** Tests ***` line.

## 0.4.0 (2026-12-23)

Parsers that sit under a parser built into Sophos Fusion, a tenant check that fails the ones that compete with it, and fixes to connections and query strings.

- `parser.mjs tenant-check` fails a parser when another parser on the tenant reads its lines on its own, and says which one to build under. Sophos Fusion tries recently used parsers first, so once a built-in takes a line it keeps every line it matches. Before, the check ran a lost line again up to `--retries` times, so a parser that lost half the time could pass with a warning. Being under a parser above the one that competes doesn't count. `--allow-competing <name>` lets one through when the person asks, and the report, the saved pass, and the `enable` prompt show it.
- `tenant-check --neighbors <file>` runs the mixed test: each line goes right after one that only the built-in reads, five times over, and your parser must take it every time. In the lab on 23/12/2026, three sets of parsers beside a built-in passed some checks alone and took 0 of 40 mixed. The report says so when the test wasn't run. `samples from-tenant --parser <name>` collects the neighbor lines from records that parser made, masked.
- Parsers can sit under a built-in one, with `"role": "child"`, `"parent": "<built-in>"`, and a `!PARENT=<built-in>` line. `check`, `tenant-check`, `install`, `enable`, `disable`, `update-code`, `verify-ingest`, rollback, and `contribute` all take them. `check` refuses a folder where `meta.json` and the line disagree. `install` saves them with `parentId` -1 and reads the parent back.
- `parser.mjs scaffold --under <built-in>` writes the drafts that way. Each child carries the old parent's statements and its own PATTERN confirm, which is kept only when it picks exactly that child's lines. When none does, the confirm stays empty for you to write, and `check` refuses it until then.
- `verify-ingest` compares each record with the parser that made it, for a folder with one parser on its own and one under a built-in. Fields only the built-in sets are listed in `setByBuiltIn`, here and in `tenant-check`.
- The references say what was measured in lab tenants on 23/12/2026. An instance holds one connection for each connector. An interface call runs once for each binding, so connection sets let one playbook act in several tenants. Customers can only use Sophos's interfaces, and an implementation must copy the interface's inputs and outputs. Activities are missing from the `playbooks` query. The skills also warn that a playbook set up by hand in the console is on as soon as it's saved.
- `deploy.mjs instance-create` refuses two connections for one connector, in `--connections` and inside one `--interfaces` entry. Fusion saves one, drops the others, and gives no error (lab, 23/12/2026), and the script used to print them all as set. The read-back now compares the connections and interface bindings the instance holds with the ones sent, `ok` is false when they differ, and `instance.connections` lists what the instance holds.
- Query strings are quoted the way Data Lake Search reads them, measured in a lab tenant on 23/12/2026. A plain `'...'` string is taken as written, so a doubled backslash finds nothing, and a quote needs the `e'...'` form. The scripts doubled every backslash and wrote `\'` in a plain string, which is a syntax error. They now use the library's own `qlString`. A case rule scaffolded for a rule with a quote or a backslash in its name now passes the check, and its test copy keeps the name.
- The test copy of a case rule renames only the rule titles in its filter. It put `ZZ Test ` in front of every other string too, so `severity = 'HIGH'` became `severity = 'ZZ Test HIGH'`.
- The vendored library is re-synced to commit dbc0958. Its checks now cover three optional `meta.json` fields: `reads` on a parser (the logs it reads), and `read_first` and `add_all` on an entry. `parser.mjs contribute` dropped `reads` when it wrote the entry, and now keeps it.
- The vendored library is re-synced to commit 7b55c34, which matches the engine on changes measured in a lab tenant on 11/12/2026: a read of a variable before it is set fails only the event where the read runs, no longer the whole parser; AND and OR stop once the left side decides; reading a field a record doesn't have makes Run Test answer only "Internal system error"; and every record carries `event_time_fidelity`, MICRO unless the parser sets `eventTimeFidelity$`. The OpenCanary example's expected.json gains that field on its two generic lines, and the parsers syntax reference says how an early read fails.
- The Data Lake Search row cap stays at 10,000 after a re-test. Sophos's search limits and fair use guide (11/12/2026) says a search returns up to 100,000 records per schema, but on 13/12/2026 a 30-day search that matched 45,194 records by aggregate still paged to exactly 10,000 rows with a total of 10,000, and a second schema did the same. So a rule search-test that reaches 10,000 rows still counts as over the volume limit. `lib/search.mjs` and the parsers testing reference say both numbers.
- The vendored library is re-synced to commit 08d55a6. Its `!PARENT` lint warning now also names the API route: a `!PARENT` line saves when `createParser` sends `parentId` -1, as well as with Set Global Parent in Parser Script turned on in the console.
- The vendored library is re-synced to commit f23b8a7. `scaffold` now reads a CEF value that holds an unescaped `=` from the line, so a scaffolded parser keeps it whole and gets no `cef-cut` warning; the warning now catches hand-written parsers that take `CEF()`'s value. On CEF lines the header Name maps to `message` and `cat` to `classification`.

## 0.3.0 (2026-12-05)

Checks that stop an agent from guessing a parser, a standalone scaffold, and an opt-in live ingest test.

- `parser.mjs check` warns (`cef-cut`) when a CEF value holds an unescaped `=` and no field keeps the whole value. `CEF()` starts a key at the word before such an `=`, so `request=GET /login?user=admin HTTP/1.1` gave `request` the value `GET`, and check still reported 0 errors. The warning names the key and the line numbers, never the value, and `--strict` fails on it. The syntax reference shows how to read the whole value from `originalData$`.
- `parser.mjs scaffold --standalone` writes one standalone parser in the `--schema` schema, such as `scwx.nids` for CEF alerts. `--schema` alone still makes a parent and children when the event types go to different schemas.
- Every SKILL.md tells an agent that can't run commands, such as one in a chat or Ask mode or one that only has the pages from the web, to stop and say so, with a link to the setup guides. `tools/check-manifests.mjs` reports a SKILL.md without that line.
- CI runs on Node 26 as well as 22 and 24, since winget and Homebrew now install 26 as the LTS.
- `tools/live-smoke.mjs --suite parsers --level full --yes --ingest` posts the OpenCanary example's synthetic lines to a test HTTP Ingest integration while the parsers are on, then runs `verify-ingest` on the records. It is off unless asked. The integration URL and key come from `SOPHOS_FUSION_INGEST_URL` and `SOPHOS_FUSION_INGEST_KEY`, the key is never printed, and the URL must be an integration URL on `ingest.<environment>.taegis.secureworks.com`. Lines go as `text/plain`, one per line, in requests under about 100 KB, with backoff and jitter on 408, 429, and 5xx and no retry on 400, 403, or 413. The lines' dates move to the day before, because Data Lake Search refuses a search over more than 31 days. The API host allowlist is unchanged. On an MDR test tenant on 05/12/2026, the 48 lines went in one request (HTTP 200), and `verify-ingest` read 46 records back from Data Lake within 3 minutes, all from the child parser, with no path or field differences. The 2 lines only the parent takes, which stay in generic, did not show in a generic search.
- The vendored library is re-synced to commit 07ac829, which lints a parser on an unknown `!SCHEMA` past the fields it sets, so `check` lists the lint's other problems beside the schema error.
- The vendored library is re-synced to commit 699e217 for its scan and rule query fixes: the rule checks read `!MATCHES_REGEX` and hold its pattern to the rule engine's regex limits, they refuse `FROM thirdpartyalert` because Data Lake Search refuses it, and the personal data scan checks an IPv4 address right after a colon, such as `IP:10.20.0.5`.
- `parser.mjs check` reports an unknown `!SCHEMA`, such as `scwx.networkevent`, as an error that lists the schemas custom parsers can use. Before, a parser that set any `$` field under one stopped the check with "Cannot read properties of null".
- The parsers skill says `!SCHEMA` takes only the listed schema IDs, with `scwx.nids` for network IDS and NDR alerts, and how `CEF()` reads a header by number and a `csN` value by its label.
- Setup guides in `docs/setup/` for VS Code with GitHub Copilot, GitHub Copilot CLI, Claude Code, Cursor, OpenAI Codex CLI, and Gemini CLI. Each covers Windows and macOS, a first prompt, how to confirm the agent really ran `parser.mjs check`, and exactly what has been tested.
- The README says the skills need an agent that runs commands on your computer, since a chat agent with only the link can't run the checks. The GitHub Copilot CLI install uses the marketplace, because Copilot CLI has deprecated direct plugin installs.

## 0.2.0 (2026-11-22)

Two new skills, for Sophos NG-SIEM custom parsers and the detection rules that use them.

- `parsers`: sample lines go into a private workspace outside any repository and are masked before the agent reads them. `parser.mjs` drafts a parser with the library's generator, checks it offline on the vendored emulator (lint, every line, `expected.json`), then read-only in the tenant's own engine (`parserSchemas`, `validateParser`, built-in parsers that already take the lines, and every line engine against emulator, field by field). `install` creates the parsers disabled as `ZZTest_` copies, parent first, and sends the code again with `updateParser`, because `createParser` saves the console's template instead. `enable` is its own write and needs a passing tenant check on the same code within 24 hours. `verify-ingest` reruns the parsers on real Data Lake records and compares fields. `contribute` builds a library entry from new synthetic samples and refuses lines copied from the user's.
- `detection-rules`: `rules.mjs` scaffolds a rule set for a parser folder, checks it offline on the parser's own samples (fields, enums, regex limits, the sensor type pin, no IOC-only rules, and `tests.json`), runs `validateQLFilter` and reads Sophos's own rules on the schema, search-tests each query in Data Lake against the rules run offline on the same records with matches per day, installs rules off as `ZZ Test` copies with `createAlert` on, and enables one rule at a time under a 1,000-a-day volume check. `case-rule.mjs` scaffolds and checks an automatic case rule for the set, installs it in Test state (import, then one more save), reads its Rule Logs, and sets Enabled or Test as their own writes.
- The ledger has four new kinds: `parser`, `detectionRule`, `caseRule` and `caseTemplate`. Rollback deletes a case rule before its template and both before the detection rules, disables parsers and rules before deleting them, and deletes child parsers before their parent. A parser counts as gone only when a parser list read without error lacks it.
- `lib/search.mjs` runs Data Lake searches. `createSearch` needs no `--yes` (it changes no configuration) and is never sent twice for one search.
- The library's `studio/core` and `studio/app/plan.js` are vendored unmodified in `vendor/xdr-siem-library`, pinned to library commit 343762c, with a sha256 per file in `VENDORED.md`. `tools/sync-library.mjs` re-syncs them from a clone, `tools/check-vendor.mjs` checks the hashes in CI, and a weekly workflow fails when the library's main branch differs.
- Examples: the library's OpenCanary parsers (with a `test-confirms.json` for the flattened child), its four OpenCanary detection rules, and its one-case-per-source-IP case rule.
- `validate.mjs all` also checks parser and rule folders. `profile.mjs test` reports whether custom parsers and rules can be read. `tools/live-smoke.mjs --suite parsers|rules` runs the new cycles on a test tenant.
- String options take values that start with a dash, so `--earliest -7d` works as well as `--earliest=-7d`.

### Other changes since 0.1.0

- CI runs on Ubuntu while the repository is private and adds macOS and Windows once it is public. A manual run with `full_matrix` set adds them sooner.
- Windows: profile and ledger writes retry a rename that Windows refuses while another process holds the file, and the ledger lock waits while Windows finishes removing the old lock folder. Files saved with CRLF line endings validate the same as LF files, and `.gitattributes` checks text files out with LF.
- Tests run on Windows: the mocked fetch and the lock test import by file URL, the 1Password stub is node with a preload instead of a `#!` script, and the 0600 mode check is skipped where Windows has no POSIX modes.
- The README shows the Sophos logo, with the white version in dark mode. The Claude Code, Codex, and Cursor manifests name an icon: a square PNG of the Sophos brandmark, with transparent padding, for Claude Code, and the brandmark SVG for Codex and Cursor. `tools/check-manifests.mjs` checks that each icon file exists and fits its format.
- The Closed case detection note example ran live on a test case: one run and one comment, with the template and instance removed afterward.
- `run.mjs logs` and `diagnose` list the API client ID apart, as an identifier, when an event in the log carries it, for example as a case's creator. Output shows it as `[client ID]`. Real secrets are still flagged wherever they sit.
- Redaction also covers object keys, and registered values are replaced longest first, so one inside another can't leave part of it showing.
- `run.mjs diagnose` reads the log of a run whose instance and template were deleted. Fusion answers "record not found" for such a run but keeps its log, and diagnose used to stop at "No execution with that ID", skipping the log and its secret check.
- `profile.mjs add --prompt` ends at the first line, so a pasted secret that includes the Enter keystroke no longer keeps a trailing return or waits for a second Enter.
- Ctrl-C at that prompt now exits. It used to print "Canceled" and then hang, because the terminal was left reading.
- `tools/check-manifests.mjs` reads JPEG icon sizes, so a valid square JPEG icon for Claude Code passes. Formats it can't read, such as GIF or WebP, are named in the problem.
- It also reads an SVG `viewBox` written in single quotes or with spaces around `=`, which it used to report as unreadable.
- The CEL reference had `isCaseClosed(inputs)` wrong. Measured on a real close event, it reads only `case.primaryStatus.isClosed`, so it is true on real events and false on test events that leave that field out. The example's sample event now carries it.
- The README gives the Windows route for linking the skills: directory junctions from Command Prompt, because Git Bash's `ln -s` makes copies and a copied skill can't load the shared `lib/` code.
- On Windows the ledger is kept in `%LOCALAPPDATA%\sophos-fusion-skills`, the usual place for per-user state, instead of `%USERPROFILE%\.local\state\sophos-fusion-skills`. macOS and Linux are unchanged, and `SOPHOS_FUSION_STATE_DIR` still moves it everywhere.
- `run.mjs cancel` returns a `canceled` key instead of `cancelled`, to match Fusion's own spelling.
- The setup docs and the self-test point to the API Credentials page in Sophos Fusion.

## 0.1.0 (2026-11-21)

First release.

- Seven skills: `playbooks` (routing), `setup`, `authoring`, `connectors`, `validation`, `deployment`, and `execution`.
- Node 22 scripts with no install step: profiles and self-test, tenant catalog lookups, playbook and connector scaffolds, offline validation, the tenant DSL check, CEL cases in Fusion's engine, imports with export-and-diff, connections, disabled instances, filters, paused schedules, enable and publish, a ledger with rollback, playbook runs with log reading and diagnosis, and live connector action tests.
- Safety in the scripts: `--yes` on every write, `--production` on production profiles, test copies by default, disabled instances, read-back after every write, no retry of writes after a 5xx or timeout, a Sophos host allowlist, refused redirects, and redaction.
- Examples: Case reference lookup (lookup, Generic Trigger), Closed case detection note (notify, case events), Block case IPs on Sophos Firewall (response, User Initiated, dry run on), and a FIRST EPSS connector.
- Packaging for Claude Code (tested), Codex, Cursor, GitHub Copilot, Gemini, and the Agent Plugins format (untested).
- Review fixes before release: an env var tenant override now needs `--production` like `--tenant`, an `--allow-existing` import can't ledger a connector that was already there, the dry-run rule requires a term that turns dry run off, `deploy diff --prefix` applies the prefix, and bad numeric flags are usage errors.
