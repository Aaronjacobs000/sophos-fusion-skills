# Interfaces

An interface is a contract with several implementations. Sophos ships interfaces such as `Taegis.BlockIP`, `Taegis.IsolateHost`, `Taegis.DisableUser`, `Taegis.RevokeUserSessions`, and `Taegis.SendNotificationMessage`, with one implementation per vendor (Sophos Firewall, Microsoft Teams, and so on). List them with `catalog.mjs interfaces`.

## Calling one

```yaml
interfaces:
    - Taegis.SendNotificationMessage:1.1.1
dsl:
    tasks:
        - name: notify
          call: Taegis.SendNotificationMessage
          nolog: true
          inputs:
            message: "'Case closed'"
```

- Declare it in `interfaces`, or Fusion's validator errors: "missing from required interfaces".
- The configured playbook chooses the implementations and their connections. An instance cannot be saved without that binding.
- The call runs inline. It creates no separate execution record.
- The outputs are a list, one entry per implementation: `{playbook, playbook_title, playbook_version, connections, outputs: {success, message, error}}`.
- `nolog: true` on the call also drops the link to the implementation's log. Use it when the implementation posts to a webhook URL, which Sophos's notification implementations do.

## When to use one

Use an interface when the same playbook should work across vendors the customer chooses. Use a direct `action:` when the playbook targets one product.

## Binding in an instance

The deployment script takes interface bindings as JSON:

```bash
node deploy.mjs instance-create ... --interfaces '[{"interface":"<interface id>","version":"<version id>","playbook":"<implementation version id>","connections":["<connection id>"]}]'
```

Get the interface and version IDs from `catalog.mjs interfaces`, and the connection IDs from `deploy.mjs list --kind connections`. Neither lists implementations. The query that does is under Activities in the deployment skill's [objects.md](../../deployment/references/objects.md#activities).

## Connection sets

An interface call runs once for each binding. The same implementation can be bound several times, with a different connection each time, so one playbook can act in several tenants. In the console this is **Configure Activities > Add Connection Set**: the console calls an implementation an activity. With the deployment script, give each connection its own entry:

```bash
node deploy.mjs instance-create ... --interfaces '[
  {"interface":"<interface id>","version":"<version id>","playbook":"<implementation version id>","connections":["<first tenant connection id>"]},
  {"interface":"<interface id>","version":"<version id>","playbook":"<implementation version id>","connections":["<second tenant connection id>"]}
]'
```

Measured in two lab tenants on 23/12/2026:

- Each answer in the call's outputs carries `connections: [name]`, so the connection's name tells the tenants apart. Two connections can share a name, so give each one its own.
- Two sets with the same connection are saved as one.
- One set with two connections for one connector is saved with one of them, and no error. The deployment script refuses it.

## Your own implementation

- Customers can only use Sophos's interfaces: the console's Import refuses `kind: PlaybookInterface` ("unsupported file", 23/12/2026).
- An implementation is a playbook with `implements: <Interface>:<version>`. Its `inputs` and `outputs` must copy the interface's exactly, titles and descriptions included, or Fusion refuses it with PB4 (23/12/2026).
