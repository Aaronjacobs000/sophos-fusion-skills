---
name: parsers
description: Build a custom parser for Sophos NG-SIEM in Sophos Fusion from a customer's sample log lines, test it offline and in the tenant's own engine, install it off, turn it on, and confirm it on real ingest. Use when someone wants to parse, normalize, or map a log source Sophos doesn't parse (a custom parser, a parent and child parsers, CEF, LEEF, JSON, key=value, syslog, XML), check why lines stay generic, or share a parser with the Unofficial Sophos Fusion XDR and SIEM Library. Samples are masked and stay on the machine.
license: MIT
---

# Parsers: samples to a parser running in the tenant

These skills work only by running their Node scripts. If you can't run commands in this session (a chat or Ask mode, or only these pages from the web), stop and tell the person so, and link the [setup guides](https://github.com/Aaronjacobs000/sophos-fusion-skills/blob/main/docs/setup/README.md). Don't write a template, connector, parser, or rule without running the checks.

Scripts live in `${CLAUDE_SKILL_DIR}/scripts/`. If that shows literally, it means the folder next to this file. The parser language is in [syntax.md](references/syntax.md), the API calls and what was measured in [api.md](references/api.md), and how the tests work in [testing.md](references/testing.md).

```bash
PS=${CLAUDE_SKILL_DIR}/scripts/parser.mjs
```

The parser API is undocumented. Every write is read back, and the engine in the tenant, not the emulator, is the authority.

## Samples stay on the machine

- Ask for a file of sample lines. If the person pastes lines into the chat, say they skip masking and ask for a file instead.
- `samples add` copies them into a private workspace (outside any repository) and writes a masked copy. Read only `masked.log`. Never read `raw.log`, and never print a sample value.
- Masking swaps addresses for documentation ones (192.0.2.x, 2001:db8::), emails for `userN@example.com`, host and user names for `hostN` and `userN`, MAC addresses, and secrets and long tokens. Keys, structure, times and event codes stay. Masking turns private addresses into documentation ones, so logic that tests for RFC 1918 behaves differently on masked lines; `verify-ingest` on real records catches that.
- `--raw` keeps the lines unmasked. Use it only when the person asks.

```bash
node $PS samples add acme.log                      # prints the workspace, line count, format guess, masked counts
node $PS samples from-tenant --where "original_data contains 'Acme'" --earliest -24h   # read-only Data Lake search of generic records
```

## The usual path

```bash
node $PS scaffold --samples <workspace>/masked.log --vendor Acme --product EdgeWall --out ~/parsers/acme-edgewall
node $PS check ~/parsers/acme-edgewall                 # lint, emulator, expected.json, fields per line
node $PS tenant-check ~/parsers/acme-edgewall          # read-only, in the tenant's engine
node $PS install ~/parsers/acme-edgewall --yes         # ZZTest_ copies, disabled
node $PS enable --id <parent id> --yes                 # its own approval; parents first
node $PS enable --id <child id> --yes
node $PS verify-ingest ~/parsers/acme-edgewall --source-where "original_data contains 'Acme'"
```

Keep the parser folder outside any repository: its `samples.log` holds the masked lines.

### 1. Scaffold

`scaffold` runs the library's generator on the masked lines. It writes a standalone parser, or a parent plus one child per event type when event types go to different schemas, in the library's layout: `meta.json`, `<NAME>.parser.txt`, `samples.log`, `expected.json`. Pass `--schema scwx.auth` (or another) to force a standalone parser's schema. When the person wants one parser for every line, such as CEF alerts that all belong in `scwx.nids`, add `--standalone`: `--schema scwx.nids --standalone` writes one standalone parser in that schema even when the event types would split.

If a parser built into Sophos Fusion already reads these lines, `tenant-check` says so and names it. Scaffold again with `--under <its name>`: see [When a built-in parser reads the lines](#when-a-built-in-parser-reads-the-lines).

### 2. Edit and check

Edit the parsers with [syntax.md](references/syntax.md). `!SCHEMA` takes only the schema IDs listed there (network IDS and NDR alerts go to `scwx.nids`), and `check` refuses any other name. `check` lints them, runs every line in the emulator, and reports per line the parser path, the schema, the fields set, and enum fields by member name. `blocked 1` means NotBlocked on the HTTP schema, so read enums by name.

- A `cef-cut` warning means a CEF value holds an unescaped `=`, such as a request `GET /login?user=admin`, so `CEF()` cut it short and no field holds the whole value. Read that key from `originalData$` as [syntax.md](references/syntax.md) shows. Don't treat 0 errors as done while it stands.

- `!SAMPLE=` lines must be lines of `samples.log`, so no unmasked line reaches the tenant's parser code.
- Each child of a parent in the folder needs a line in `test-confirms.json`: a PATTERN regex (RE2) that matches exactly the lines the child takes. The tenant's test call runs one unsaved parser, so tenant-check runs each child flattened with its parent under that pattern. `check` proves the pattern picks the same lines as the child's own confirm.
- `expected` rewrites `expected.json` from the emulator. Read the diff after.

Gate: `check` reports 0 errors.

### 3. Tenant check (read-only)

`tenant-check` saves nothing. It:

- reads `parserSchemas`: a schema the tenant lacks is an error, one the vendored schema data lacks is a warning;
- lists existing parsers, and name clashes with the folder's parsers or their `ZZTest_` copies;
- runs `validateParser` on every script, children alone and flattened;
- runs `sampleParser` with no parser of ours, to see which of the tenant's own parsers read the lines. One that reads a line competes for it, and that fails the check unless your parser is built under it (`competes`);
- runs every line through the script the emulator says takes it, and compares the engine's record with the emulator's field by field;
- with `--neighbors`, runs each line right after one that only the built-in reads (the mixed test).

It doesn't rerun a line that another parser took. That parser reads the line on its own, so a rerun only tosses the coin again.

`--library <clone>` also names library entries that claim the lines in the emulator. `--show-values` prints the differing values; leave it off unless the person asks.

Gate: `ok: true`, every line `routeOk`, and every entry under `differences` and `setByBuiltIn` explained to the person. If `mixed.needed` is true and `mixed.ran` is false, say that the mixed test wasn't run. A pass is recorded, and `enable` needs one on the same code within 24 hours.

### 4. Install, then enable

`install` creates each parser disabled, parent first, as a `ZZTest_` copy unless `--as-is`. `createParser` saves the console's new-parser template instead of the code sent, so install sends the code with `updateParser` while the parser is disabled and reads it back byte for byte. If it still differs, install deletes the parser and fails. Every parser goes in the ledger the moment it has an ID.

`enable` is its own write and its own approval. Before asking, tell the person:

- matching lines are normalized differently, tenant-wide, at once;
- generic events continue;
- Sophos detectors (IP and Domain Watchlist, DGA, and Sophos rules that match any sensor type on the schema) start running on the new records;
- on a tenant Sophos MDR monitors, the MDR team works those detections, so tell them first.

For a parser under a built-in, also tell them:

- which lines move from the built-in to the new parser (`moves` in the tenant check), and what the built-in makes of them today;
- lines the new parser doesn't match stay with the built-in;
- fields the built-in sets can show on the new records (`setByBuiltIn`);
- if Sophos renames or removes the built-in, expect the new parser to stop taking lines. Nobody has seen this happen, so it isn't proven.

`enable` refuses a parser whose live code differs from the local file or from what install saved, one with no passing tenant-check on that code, and a child whose parent is still disabled. `disable` refuses a parent with enabled children.

`update-code <folder> --id <n> --yes` sends a disabled, ledger-owned parser's code again. Run tenant-check again after it.

### 5. Confirm on real ingest

`verify-ingest` searches Data Lake for records whose `normalizer_revision` names the installed parsers, waits up to `--wait` (30 minutes) for every parser that writes a schema to have records, reruns the folder's parsers on each record's `original_data`, and compares fields. It prints field names and counts; `--show-values` adds one example pair. `--source-where` also counts the source's records still in generic.

Parsers take lines about three minutes after they go on (2 minutes 50 seconds in the lab on 22/11/2026). Only lines that arrive after that are normalized, and records a parent made alone before its child was active are counted apart (`madeBeforeChildActive`), not as differences.

`--earliest` bounds the event time the parser set, not the ingest time. Lines that carry an old time of their own (a replay, or synthetic test lines) need a wider window, such as `--earliest -14d`.

For a parser under a built-in, fields only the built-in sets are counted in `setByBuiltIn`, not as differences.

Gate: records from every schema-writing parser, `parserPathDiffers: 0`, and no unexplained `differences`.

## When a built-in parser reads the lines

Sophos Fusion [tries recently used parsers first](https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Integrations/CustomParsers/). So once a built-in parser takes one line, it keeps taking every line it matches, and a parser of yours beside it loses them. In the lab on 23/12/2026, top-level parsers for four sources took 11 to 24 of 40 lines sent on their own, and 0 of 40 sent right after a line only the built-in reads. As children of that built-in, they took 40 of 40 both ways.

When `tenant-check` reports `competes`:

1. Build under the parser it names. A parser above that one isn't enough: yours would then sit beside it and still lose.

   ```bash
   node $PS scaffold --samples <workspace>/masked.log --vendor Acme --product EdgeWall --under F5_LTM --out ~/parsers/acme-edgewall-f5
   ```

   Each parser becomes a child with `"role": "child"` and `"parent": "F5_LTM"` in `meta.json`, a `!PARENT=F5_LTM` line, and its own PATTERN confirm. It needs no parent of yours and no line in `test-confirms.json`. To move a folder you have already edited, make those changes by hand and put the old parent's statements in each child. `check` refuses a folder where `meta.json` and the `!PARENT` line disagree.
2. If scaffold lists `confirmsToWrite`, write those `!CONFIRMSTRING` lines. Each one names the source and picks only the lines `expected.json` gives that parser. A wide pattern takes lines from the built-in for the whole tenant.
3. Get lines the built-in reads and yours don't, then run the mixed test. `samples from-tenant --parser` takes them from records that built-in made, masked like any other sample. If the tenant has none, ask the person for a file, and add it with `samples add`. Don't write log lines yourself.

   ```bash
   node $PS samples from-tenant --parser F5_LTM --earliest -7d
   node $PS tenant-check ~/parsers/acme-edgewall-f5 --neighbors <workspace>/masked.log
   ```

Some sources need more thought:

- **The built-in reads only some of the lines.** Keep a parser of your own for the lines it doesn't read, and add a child under it for the ones it does. AWS Network Firewall is like this. `tenant-check` accepts a folder that has both.
- **Several parsers take the lines.** Each one `tenant-check` names needs its own child. Wazuh alerts that quote an sshd line go to several built-in sshd parsers this way, and there is no clean fix. Say so.
- **The built-in it names is itself a child of another one,** as `Sshd_Auth` is of `Sshd_Master`. Sophos's docs say a child can't have children. The lab allowed it on 23/12/2026, but Sophos could start enforcing the rule, so tell the person.
- **The one that competes is someone's custom parser.** Ask the person which should read the lines, and turn the other off.
- **The person wants to go on anyway.** `--allow-competing <name>` turns that error into a warning. Use it only when they ask, and tell them some lines will go to the other parser. The report, the saved pass, and the `enable` prompt all show it.

## What this skill refuses

- Changing a parser it didn't create: no edits to console-made or built-in parsers, and no Override Global Parser. A child under a built-in is a new parser, and the built-in stays as it is.
- Passing a parser that competes with another one for its lines, unless the person asks for that by name (`--allow-competing`).
- Enabling a parser whose live code differs from the local file, or that has no passing tenant check for that code.
- A sample workspace or parser folder inside a git work tree, unless git ignores the path.
- Printing raw sample values, or putting sample lines in run parameters, the ledger, logs or issue text.
- Sending lines to an HTTP Ingest integration. Ingest checks use the source's own traffic.
- Contributing any line from the person's samples, raw or masked.

## Clean up

```bash
node ${CLAUDE_SKILL_DIR}/../deployment/scripts/ledger.mjs plan
node ${CLAUDE_SKILL_DIR}/../deployment/scripts/ledger.mjs rollback --yes
```

Rollback disables and deletes each child, then the parent, and counts a parser as gone only when a parser list read without error lacks it. Data already normalized stays. Deleted parsers can't be recovered, which is fine for test copies.

## Share with the library (opt-in)

The library takes no customer logs, even sanitized ones. To contribute:

1. Write a new `samples.log` from the vendor's public log format docs, with documentation addresses and example.com names only.
2. In the folder's `meta.json`, set `author`, `license`, `docs` (the vendor's docs links), `sample_source` (`synthetic` or `vendor-docs`), `summary` and `notes`.
3. If the parser names don't say it, give each parser under `parsers` a `reads`: the logs it reads, in up to 80 characters with no period at the end, such as "APM access and sign-in logs".
4. Run `contribute`:

```bash
node $PS contribute ~/parsers/acme-edgewall --samples synthetic.log --out ~/library-entry
```

It refuses a line equal to any line in the sample workspaces, or one that shares half or more of its values with one. It gives each parser one `!SAMPLE=` line from the synthetic samples in place of any it had, drops the test messages the console saves after a `*** Tests ***` line, runs the library's checks from the vendored copy, writes the entry folder and the issue-form bundle, and gives the upload link. Nothing is posted. The library's checks on its main branch are the authority.

## Report

Say what was built, the tenant-check result in one line (lines routed, differences), what is installed and whether it is on, the ledger run ID, and the next step.
