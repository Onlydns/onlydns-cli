# @onlydns/cli

Official Command-Line Interface (CLI) for [OnlyDNS](https://www.onlydns.com) to manage DNS zones, DNS records, automated DNSSEC signing, and RFC 2136 TSIG keys directly from your terminal or CI/CD pipelines. Full guide and command references available at the [OnlyDNS CLI Feature Guide](https://www.onlydns.com/features/cli).

```bash
npm install -g @onlydns/cli
```
*Or run instantly:* `npx @onlydns/cli domains list`

**Authentication Environment Variable:** `ONLYDNS_API_TOKEN` (or login via `onlydns config login <API_TOKEN>`).

---

## Installation

### Global Installation (Recommended)

```bash
npm install -g @onlydns/cli
```

Or using Yarn / pnpm / Bun:

```bash
pnpm add -g @onlydns/cli
bun add -g @onlydns/cli
```

### Instant Execution via `npx` / `bunx`

Run commands instantly without global installation:

```bash
npx @onlydns/cli domains list
bunx @onlydns/cli records find example.com --name api
```

### Manual Installation from GitHub

To install the CLI manually from source for development or testing:

```bash
# Clone the repository
git clone https://github.com/Onlydns/onlydns-cli.git
cd onlydns-cli

# Install dependencies and build
npm install
npm run build

# Link globally to use the `onlydns` command anywhere
npm link
```

### Linking the Development / GitHub TypeScript SDK

When developing or testing new features that require unreleased changes from the TypeScript SDK (`@onlydns/sdk`), you can install or link the SDK from GitHub:

#### Option A: Local Development with `npm link` (Recommended)

When working on both repositories locally:

```bash
# 1. Clone and build the TypeScript SDK
git clone https://github.com/Onlydns/onlydns-sdk-typescript.git
cd onlydns-sdk-typescript
npm install
npm run build
npm link

# 2. Link the local SDK inside the CLI repository
cd ../onlydns-cli
npm link @onlydns/sdk
npm run build
```

#### Option B: Install SDK Directly from GitHub

To install the latest GitHub version of the SDK into your CLI project:

```bash
cd onlydns-cli
npm install github:Onlydns/onlydns-sdk-typescript
npm run build
```

---

## Authentication & Configuration

The CLI resolves API tokens using the following priority order:

1. `--api-key` / `-k` CLI argument
2. `ONLYDNS_API_TOKEN` environment variable
3. Stored configuration in `~/.config/onlydns/config.json` (or `$XDG_CONFIG_HOME/onlydns/config.json`)

### Storing Your API Key

```bash
# Save your API token securely to ~/.config/onlydns/config.json (file mode 0600)
onlydns config login <YOUR_API_KEY>

# Check current authentication status
onlydns config show

# View configuration file path
onlydns config path

# Clear stored credentials
onlydns config clear
```

### Using Environment Variables

```bash
export ONLYDNS_API_TOKEN="your_api_token_here"
onlydns domains list
```

---

## Quick Reference & Commands

### 1. Domains

```bash
# List all domains
onlydns domains list

# List with pagination
onlydns domains list --offset 0 --limit 50

# Create a new domain zone
onlydns domains create example.com
```

### 2. DNS Records

```bash
# List all records for a domain
onlydns records list example.com

# Find records with substring / pattern filtering (requires --name, --type, or --value)
onlydns records find example.com --name api
onlydns records find example.com --type A
onlydns records find example.com --value 192.0.2
onlydns records find example.com --name mail --type A --value 192.0.2.25

# Add / Append DNS record values (merges into existing record if present)
onlydns records add example.com --name www --type A --value 192.0.2.1 --ttl 300
onlydns records add example.com --name @ --type TXT --value "v=spf1 include:example.com ~all"

# Add multiple values
onlydns records add example.com --name api --type A --value 192.0.2.1 --value 192.0.2.2

# Update / Replace all values for a record
onlydns records update example.com --name www --type A --value 192.0.2.100 --ttl 600

# Remove a specific value from a multi-value record
onlydns records remove example.com --name api --type A --value 192.0.2.1

# Remove an entire record
onlydns records remove example.com --name www --type A

# Create, modify and delete several records in one all-or-nothing request.
# The file is a JSON array of changes; use --file - to read standard input.
onlydns records patch example.com --file changes.json
```

`changes.json`:

```json
[
  {"action": "create", "name": "api", "type": "A", "ttl": 300, "records": ["192.0.2.1"]},
  {"action": "modify", "name": "www", "type": "A", "ttl": 60},
  {"action": "delete", "name": "old", "type": "CNAME"}
]
```

`create` needs `ttl` and `records`. `modify` takes `ttl`, `records` or both;
`records` replaces all values. `delete` removes the whole record set.

### 3. Zone History

A version of a zone is saved each time its SOA serial changes. How many
versions and how many days are kept depends on your package.

```bash
# List saved versions, newest first
onlydns history list example.com --limit 20

# Show the records of one version
onlydns history show example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b

# What changed since that version, and what restoring it would do:
# added since (restoring deletes them), deleted since (restoring adds them back),
# changed since (restoring changes them back)
onlydns history diff example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
# ...or the changes from one version to another
onlydns history diff example.com 0193a1b2-... --against 0193a1b3-...

# Restore it: prints the changes it undoes and asks for confirmation.
# Without a terminal (scripts, CI) it refuses unless --yes (-y) is given.
onlydns history restore example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b
onlydns history restore example.com 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b --yes
```

The version that matches the current records is not listed. A restore is never
blocked by the daily change limit, so a broken zone can always be put back. The
records it replaces stay in the history, so a restore can be undone the same way.

### 4. DNSSEC

```bash
# Inspect DNSSEC status and DS keys
onlydns dnssec status example.com

# Enable DNSSEC signing
onlydns dnssec enable example.com

# Disable DNSSEC signing
onlydns dnssec disable example.com
```

### 5. TSIG Keys

```bash
# List all account TSIG keys
onlydns tsig list

# Generate a new TSIG key (key name is generated automatically; algorithms: hmac-sha256, hmac-sha512, etc.)
onlydns tsig create --algo hmac-sha256

# Retrieve a specific TSIG key details
onlydns tsig get <key_name>

# View TSIG keys and permissions configured on a domain
onlydns tsig get-domain example.com

# Configure TSIG permissions for zone transfers (AXFR) and Dynamic DNS Updates across whole zone
onlydns tsig set-permissions example.com <key_name> --transfer --update

# Restrict Dynamic DNS Updates to specific subdomain(s) (e.g., ACME / Let's Encrypt DNS-01 challenges)
onlydns tsig set-permissions example.com <key_name> --update --subdomain _acme-challenge
onlydns tsig set-permissions example.com <key_name> -s _acme-challenge -s staging

# Clear all TSIG permissions for a domain
onlydns tsig clear example.com
```

---

## Global Options & JSON Output

All commands support JSON formatting for programmatic consumption by scripts and AI agent pipelines:

```bash
# Output full JSON response
onlydns --json records list example.com
onlydns --json domains list

# Custom API endpoint / Timeout
onlydns --base-url https://api.onlydns.com/v1 --timeout 15 domains list
```

| Flag | Shorthand | Description |
| :--- | :--- | :--- |
| `--api-key` | `-k` | API token (overrides environment and stored config) |
| `--base-url` | | Custom API base URL |
| `--json` | | Output responses in structured JSON |
| `--timeout` | | HTTP request timeout in seconds (default: 30) |
| `--help` | `-h` | Display help and usage instructions |
| `--version` | `-V` | Show version number |

---

## License

MIT License. Developed for [OnlyDNS](https://www.onlydns.com).
