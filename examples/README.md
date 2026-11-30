# Examples

Sample inventories and playbooks you can copy into your own setup.

## Inventory

[`inventory.yaml`](./inventory.yaml) demonstrates the main inventory features:

- `defaults:` block for shared connection settings.
- Multiple `groups:` with their own `vars`, `auth`, and `jump_host`.
- Group inheritance via `children:`.
- Per-device overrides for username, tags, and free-form variables.
- Mixed device types: `linux`, `cisco_ios`, `cisco_xr`.

Try it out without touching real hardware:

```bash
# Show what's in the inventory.
terminalhack inventory list -i examples/inventory.yaml

# Just the production aggregate group.
terminalhack inventory list -i examples/inventory.yaml -s g:production

# Everything tagged "critical" but exclude tokyo.
terminalhack inventory list -i examples/inventory.yaml -s 't:critical,!t:tokyo'
```

## Playbooks

[`playbooks/audit-config.yaml`](./playbooks/audit-config.yaml) is a
read-only Cisco audit: pager off, `show version` (captured into
`version_out` via `register:`), full running-config, interface brief, and
a conditional `show inventory` that only fires on IOS-XE devices. After
the per-step run, the `audit-summary` handler is notified once per
device.

```bash
# Real run (touches devices over SSH).
terminalhack play examples/playbooks/audit-config.yaml \
    -i examples/inventory.yaml

# Render the steps and evaluate when-clauses without opening any
# SSH session — handy as a sanity check on a fresh inventory.
terminalhack play examples/playbooks/audit-config.yaml \
    -i examples/inventory.yaml --dry-run

# Override the playbook's selectors and target a single device.
terminalhack play examples/playbooks/audit-config.yaml \
    -i examples/inventory.yaml -d r1

# Limit the run to specific tags / skip others; use --tags / --skip-tags
# (repeatable or comma-separated). The "always" tag is honoured
# implicitly so cleanup steps stay in.
terminalhack play examples/playbooks/audit-config.yaml \
    -i examples/inventory.yaml --tags audit
```

Equivalent ad-hoc invocation (no playbook engine, no register/handlers):

```bash
terminalhack run -i examples/inventory.yaml -g edge-routers \
  "terminal length 0" \
  "show version" \
  "show running-config" \
  "show ip interface brief"
```

## Storing credentials

Inventory files reference secrets by identifier; the actual values live in
your OS keyring (Keychain on macOS, Secret Service on Linux, Credential
Manager on Windows). The example inventory references `EDGE_ROUTER_PWD`
and `EDGE_ENABLE` from the `edge-routers` group; populate them either
from the CLI or from the web GUI.

### From the CLI

```bash
terminalhack creds set EDGE_ROUTER_PWD       # prompts securely
terminalhack creds set EDGE_ENABLE         # prompts securely
```

To remove a secret:

```bash
terminalhack creds delete EDGE_ROUTER_PWD
```

### From the web GUI

`terminalhack web` ships a `/credentials` console that is the GUI
counterpart to `terminalhack creds set/delete`. It reads inventory
references and shows which identifiers are `present` / `missing` /
`unknown` (the last for keyring backends that fail to probe), but the
stored secret values are **never** sent back to the browser — the page
is write-only.

```bash
# Loopback-only, no auth, opens the browser at /
terminalhack web -i examples/inventory.yaml --open
# Then click "Credentials" in the left sidebar (or visit /credentials).
```

The same identifiers (`EDGE_ROUTER_PWD`, `EDGE_ENABLE`) appear under
"Inventory references" with an at-a-glance status column. The set/rotate
form accepts arbitrary identifiers too, so you can stash secrets for
devices that do not yet exist in the inventory. JSON callers (`curl
-H 'Accept: application/json' http://127.0.0.1:8765/credentials`) get the
same projection without the form chrome — handy for shell-scripted
"is this populated yet?" checks.
