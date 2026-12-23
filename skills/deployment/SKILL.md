---
name: deployment
description: Put a validated Sophos Fusion template or connector on a tenant safely, and take it off again. Use when someone wants to import, install, deploy, configure, or remove a playbook or connector, create connections, configured playbooks (instances), trigger filters, or schedules, enable or publish, list or export what is on a tenant, or clean up test copies. Imports a ZZTest_ copy by default, creates instances disabled, records everything in a ledger, reads every write back, and rolls back a whole run.
license: MIT
---

# Deployment: test copies, disabled instances, ledger, rollback

These skills work only by running their Node scripts. If you can't run commands in this session (a chat or Ask mode, or only these pages from the web), stop and tell the person so, and link the [setup guides](https://github.com/Aaronjacobs000/sophos-fusion-skills/blob/main/docs/setup/README.md). Don't write a template, connector, parser, or rule without running the checks.

Scripts live in `${CLAUDE_SKILL_DIR}/scripts/`. If that shows literally, it means the folder next to this file. Object types are explained in [objects.md](references/objects.md).

```bash
D=${CLAUDE_SKILL_DIR}/scripts
```

## Before any write

- The template passed the `validation` skill (offline and tenant). `import` refuses a file with offline errors.
- You know the profile, its kind, and the tenant. For production, name the tenant to the person.
- Every write command below needs the person's yes for that step, then `--yes` (and `--production` on a production profile). Without them the script sends nothing and exits 3.

## The usual path

```bash
node $D/ledger.mjs start --label "<what this run is for>"
node $D/deploy.mjs check template.yaml                                  # read-only: duplicates and versions
node $D/deploy.mjs import template.yaml --yes                           # test copy ZZTest_<name>, read back, export-diff
node $D/deploy.mjs instance-create --template ZZTest_<name> --name "ZZ Test <name>" --trigger generic --yes
node $D/deploy.mjs counts                                               # before and after, to show nothing else changed
```

`import` reports the new ID, the ledger entry, a read-back, and an export-and-diff against the file (tenant fields ignored). The gate is `readBack.found: true` and `diff.matches: true`.

`instance-create` always creates the instance disabled and reads that back. It binds the only connection of each connector the template uses, and asks you to choose with `--connections` when there are several. Choose one for each connector. Fusion saves one and drops the others without an error (lab, 23/12/2026), so the script refuses two. To act through several, use [connection sets](../authoring/references/interfaces.md#connection-sets).

The gate is `ok: true`: the instance reads back disabled, and it holds the connections and interface bindings that were sent. If it doesn't, `readBack` lists what is missing.

Trigger options:

```bash
--trigger generic [--usage other|schedule|notification]
--trigger platform --source case --events Update --filter "<CEL>"
--trigger actions --category response --context case --action-name "Block case IPs"
```

Instance inputs: `--inputs '{"configuration": {...}}'` or `--inputs @inputs.json`.

## Optional steps

```bash
node $D/deploy.mjs set-filter --instance <id> --filter "<CEL>" --yes             # the instance's Only When filter
node $D/deploy.mjs schedule-create --instance <id> --name "ZZ Test weekly" --cron "0 7 * * 1" --time-zone Australia/Sydney --yes   # created paused
node $D/deploy.mjs connection-create --connector <name> --name "ZZ Test <name>" --auth-type None --yes
```

Schedules are created paused. `--start` creates one running; that is a separate approval. Fusion only schedules an enabled Generic Trigger instance, so enable it first (its own approval); a paused schedule still never runs.

## Enable and publish are their own steps

```bash
node $D/deploy.mjs enable --instance <id> --yes
node $D/deploy.mjs disable --instance <id> --yes
node $D/deploy.mjs publish --template <name> --version <x.y.z> --yes
```

An enabled instance runs whenever its trigger fires. Ask separately, and say what will trigger it. A Generic Trigger instance only runs when someone starts it or a schedule fires, so enabling one for a test run is low risk. Imports already publish their version; `publish` is for drafts.

The console doesn't create an instance disabled, as these scripts do. A playbook a person sets up by hand in the console is on as soon as it's saved: Sophos's help says [new playbooks are enabled by default](https://docs.sophos.com/fusion/customer/help/en-us/ManageYourProducts/XDRSecOps/Automations/Playbooks/ConfiguredPlaybooks/), and the lab saw the same on 23/12/2026. Unless `dry_run` is on, it acts from that moment. Say so when the person will do the setup in the console.

## Changing objects that already existed

The scripts change and delete only objects in the ledger. To change something that was on the tenant before (an instance the person built in the console), the person must ask for that object by name; then add `--allow-existing`.

Importing a file whose name is already on the tenant, at a lower version, adds a version to that object. If the scripts did not create it, the import refuses unless `--allow-existing` is given, and the object is never put in the ledger: a published version cannot be taken back, so rollback will not try.

Using `--tenant` for a tenant other than the one saved on the profile makes every write need `--production` as well, whatever the profile's kind.

## Real deployments

`--as-is` imports under the real name and lets instance, connection, and schedule names drop the `ZZ Test ` prefix. Use it only when the person asks for a real deployment. On a production profile it also needs `--production`.

## Clean up

```bash
node $D/ledger.mjs plan                  # read-only: what rollback would delete, in order
node $D/ledger.mjs rollback --yes        # newest first, children before parents, each delete read back
node $D/ledger.mjs runs                  # live objects per run
```

Rollback refuses objects recorded on a different tenant, and skips any object whose name changed since it was recorded. The gate is `remaining: 0` and counts back where they started.

## Read and export

```bash
node $D/deploy.mjs list --kind templates|connectors|connections|instances|schedules [--custom] [--search x]
node $D/deploy.mjs export --template <name> --out file.yaml [--clean]
node $D/deploy.mjs show --kind instance --id <id>                         # one object in full: trigger, filter, inputs, connections
node $D/deploy.mjs diff template.yaml                                    # compare the file with the tenant copy
```

Exports of Sophos's own templates are for study. Do not commit them.

## When a write answers with an error

A write that gets a 5xx, times out, or loses its connection is never sent again: it may have worked. The script looks for the object by name, and records it in the ledger if it is there. Read back before you try again.

## Report

Say what is on the tenant now (names, IDs, enabled or not), the ledger run ID, the counts before and after, and how to remove it.
