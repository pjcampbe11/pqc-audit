# pqc-audit

Find out where you're still relying on 256-bit elliptic curves, weak RSA, and
classical-only key exchange, across live endpoints and files on disk. Then use
the included config snippets to fix it.

Built for the December 2026 guidance. NSA and CISA said frontier AI labs
disclosed findings that affect cryptography in use today. NSA's advisory flags
every curve except P-384/P-521 (plus EdDSA and pairing-based crypto), and Chrome
will stop trusting **P-256 CA keys on 2027-03-15**. In practice that means three
questions for every system you run:

1. Where are we using P-256, Ed25519/X25519, RSA-1024 or DSA?
2. Do any of our certificate chains have a P-256 CA key in them?
3. Do our servers offer hybrid post-quantum key exchange (X25519MLKEM768)?

`pqc_audit.py` answers all three and writes the results to CSV/JSON. The
`configs/` and `agility/` folders cover the fixes.

| Step | What | Tool / file |
|---|---|---|
| 1 | Inventory weak and implicated algorithms | `pqc_audit.py scan`, `pqc_audit.py files` |
| 2 | Flag P-256 CA keys in chains | `pqc_audit.py scan` → `tls-cert` rows |
| 3 | Check hybrid PQ key exchange (TLS + SSH) | `pqc_audit.py scan` → `tls-group`, `ssh-kex` rows |
| 4 | Move signatures to P-384 / RSA-3072+ | `configs/certificates.md`, `configs/sshd_config.snippet` |
| 5 | Make algorithms swappable without a code release | `agility/` |

---

## Contents
- [Install](#install)
- [Quick start](#quick-start)
- [Example commands](#example-commands)
  - [Single endpoints](#single-endpoints)
  - [Many endpoints from a file or CSV](#many-endpoints-from-a-file-or-csv)
  - [Slicing the payments ecosystem by category](#slicing-the-payments-ecosystem-by-category)
  - [Your own estate: subnets, internal CAs, SSH](#your-own-estate-subnets-internal-cas-ssh)
  - [Files, keys and configs on disk](#files-keys-and-configs-on-disk)
  - [Windows](#windows)
  - [Working with the reports](#working-with-the-reports)
  - [Scheduling and CI](#scheduling-and-ci)
- [Target formats](#target-formats)
- [All flags](#all-flags)
- [Reading the output](#reading-the-output)
- [How it works](#how-it-works)
- [Fixing what it finds](#fixing-what-it-finds)
- [One-liners without the script](#one-liners-without-the-script)
- [Limitations](#limitations)
- [Responsible use](#responsible-use)

---

## Install

```bash
git clone https://github.com/pjcampbe11/pqc-audit.git
cd pqc-audit
pip install -r requirements.txt        # just `cryptography`
python3 pqc_audit.py --help
```

- Python 3.8 or newer. On 3.13+ the full certificate chain comes straight from
  the TLS stack. Older versions fall back to the `openssl` CLI for intermediates.
- Linux, macOS and Windows.
- You do **not** need OpenSSL 3.5 or any ML-KEM library on the scanning machine.
  The hybrid check works without it ([how](#how-it-works)).

## Quick start

```bash
# one endpoint
python3 pqc_audit.py scan api.stripe.com

# a list, with reports
python3 pqc_audit.py scan -i examples/payment-processors.txt -o report.csv --json report.json

# certs, keys and configs on this machine
python3 pqc_audit.py files /etc/ssl /etc/ssh ~/.ssh -o files.csv
```

---

## Example commands

The examples use public web and API hostnames from across the US payments
ecosystem: processors, gateways, card networks, open-banking aggregators, ACH
and payout APIs, BNPL, P2P, and fraud scoring. These are endpoints that any
browser or SDK connects to, so the scan is the same handshake they already
receive. This repo does not publish results for any company. Run the scans
yourself and draw your own conclusions. Hostnames change over time, and a dead
one just shows up as an `ERROR` row.

### Single endpoints

```bash
# Processor APIs
python3 pqc_audit.py scan api.stripe.com
python3 pqc_audit.py scan api-m.paypal.com
python3 pqc_audit.py scan connect.squareup.com

# Several at once (space-separated, scanned in parallel)
python3 pqc_audit.py scan api.stripe.com api-m.paypal.com connect.squareup.com api.checkout.com

# Show every row, including OK and INFO (accepted groups, server-preferred group, negotiated TLS version)
python3 pqc_audit.py scan api.stripe.com -v

# Gateways
python3 pqc_audit.py scan api.braintreegateway.com api.authorize.net

# Fiserv family: corporate, developer portal, Clover merchant API
python3 pqc_audit.py scan www.fiserv.com developer.fiserv.com api.clover.com

# Card networks
python3 pqc_audit.py scan developer.visa.com developer.mastercard.com www.americanexpress.com www.discover.com

# Open banking: Plaid production vs sandbox. Do both environments match?
python3 pqc_audit.py scan production.plaid.com sandbox.plaid.com -v

# Account-data aggregators
python3 pqc_audit.py scan production.plaid.com api.finicity.com www.mx.com

# ACH / money movement / payouts
python3 pqc_audit.py scan api.dwolla.com api.moov.io

# Buy-now-pay-later
python3 pqc_audit.py scan api.affirm.com api-na.klarna.com

# P2P and fraud scoring
python3 pqc_audit.py scan venmo.com www.zellepay.com api.sift.com

# Full URLs are fine: scheme and path are stripped, the port comes from the scheme
python3 pqc_audit.py scan https://connect.squareup.com/v2/locations https://api.stripe.com/v1/charges

# Explicit port
python3 pqc_audit.py scan api.authorize.net:443

# Faster: probe 5 key groups instead of 12
python3 pqc_audit.py scan api.stripe.com api-m.paypal.com --quick

# Slow or far-away endpoint: longer timeout
python3 pqc_audit.py scan checkout-test.adyen.com --timeout 15
```

### Many endpoints from a file or CSV

Two ready-made lists ship in `examples/`:

- `payment-processors.txt`: plain list, several hosts per line, `#` comments
- `payment-processors.csv`: `company, fqdn, port, protocol, category, notes`

```bash
# Text list
python3 pqc_audit.py scan -i examples/payment-processors.txt

# CSV: the host column is found by header name (fqdn here). company/category/notes are ignored
python3 pqc_audit.py scan -i examples/payment-processors.csv -o payments.csv --json payments.json

# Bigger list: more workers, quick probe, shorter timeout
python3 pqc_audit.py scan -i examples/payment-processors.csv --workers 32 --quick --timeout 4 -o payments.csv

# Combine sources: CSV + text file + extra hosts on the command line (duplicates removed)
python3 pqc_audit.py scan -i examples/payment-processors.csv -i my-vendors.txt api.stripe.com production.plaid.com

# Read targets from stdin
echo "api.stripe.com api-m.paypal.com" | python3 pqc_audit.py scan -i -

# Date-stamped reports for tracking change over time
python3 pqc_audit.py scan -i examples/payment-processors.csv -o "payments-$(date +%F).csv" --json "payments-$(date +%F).json"
```

### Slicing the payments ecosystem by category

The CSV's 5th column is the category: `processor`, `gateway`, `network`,
`open-banking`, `ach-payouts`, `card-issuing`, `bnpl`, `p2p`, `fraud`, `fed-rails`.

```bash
# Only open-banking / account-data providers
awk -F, '$5=="open-banking"{print $2}' examples/payment-processors.csv | python3 pqc_audit.py scan -i -

# Only card networks
awk -F, '$5=="network"{print $2}' examples/payment-processors.csv | python3 pqc_audit.py scan -i - -v

# Processors and gateways together
awk -F, '$5=="processor"||$5=="gateway"{print $2}' examples/payment-processors.csv | python3 pqc_audit.py scan -i - -o acquiring.csv

# Everything for one company
grep -i '^Fiserv\|^Clover' examples/payment-processors.csv | cut -d, -f2 | python3 pqc_audit.py scan -i -
grep -i '^Plaid' examples/payment-processors.csv | cut -d, -f2 | python3 pqc_audit.py scan -i - -v

# Only API hosts (not marketing sites)
grep -i 'API' examples/payment-processors.csv | cut -d, -f2 | python3 pqc_audit.py scan -i - -o apis.csv
```

A practical use: list every third-party payment and data endpoint **your**
application calls (pull them from SDK configs, egress firewall rules or proxy
logs), put them in a CSV, and scan them on a schedule. That's your outbound
crypto dependency inventory.

```bash
# Example: build a target list from egress proxy logs (adjust the field to your log format)
awk '{print $7}' /var/log/squid/access.log | sed -E 's#https?://##; s#/.*##' | sort -u > egress-hosts.txt
python3 pqc_audit.py scan -i egress-hosts.txt --quick -o egress-crypto.csv
```

### Your own estate: subnets, internal CAs, SSH

```bash
# Internal hosts on several TLS ports
python3 pqc_audit.py scan pay-gw01.internal.example pay-gw02.internal.example --ports 443,8443,9443

# A subnet (CIDR expands to host IPs; capped at 1024 by default)
python3 pqc_audit.py scan 192.0.2.0/28 --ports 443,8443

# Same subnet, plus SSH on 22 for every host
python3 pqc_audit.py scan 192.0.2.0/28 --ports 443 --ssh

# Non-standard SSH port
python3 pqc_audit.py scan ssh://bastion.internal.example:2222
python3 pqc_audit.py scan 198.51.100.0/29 --ssh --ssh-ports 22,2222

# Public SSH example: what KEX and host keys does GitHub's git SSH endpoint offer?
python3 pqc_audit.py scan ssh://github.com

# Larger range: raise the cap deliberately
python3 pqc_audit.py scan 10.20.0.0/22 --max-cidr-hosts 1024 --quick --workers 64 -o dc1.csv

# Private PKI: give it your internal root(s) so the trust anchor gets classified too
python3 pqc_audit.py scan -i internal-services.csv --ca-bundle /etc/pki/internal-root-ca.pem

# Other TLS services: LDAPS, IMAPS, SMTPS, databases with TLS
python3 pqc_audit.py scan ldap.internal.example:636 mail.internal.example:993 smtp.internal.example:465
python3 pqc_audit.py scan ldaps://dc01.internal.example imaps://mail.internal.example
```

### Files, keys and configs on disk

```bash
# Typical Linux server
sudo python3 pqc_audit.py files /etc/ssl /etc/pki /etc/nginx /etc/httpd /etc/haproxy /etc/ssh -o server-files.csv

# User SSH material: keys, authorized_keys, known_hosts
python3 pqc_audit.py files ~/.ssh

# An app's cert/key directory or a repo checkout
python3 pqc_audit.py files /opt/payments-api/certs
python3 pqc_audit.py files ./ -o repo-crypto.csv

# Fail a build if anything MEDIUM or worse is committed (e.g. a P-256 key in the repo)
python3 pqc_audit.py files ./config ./deploy --fail-on MEDIUM
```

It finds:

- PEM and DER certificates, including bundles
- Unencrypted private keys. It reports the type and size only and **never
  outputs key material**.
- Encrypted keys, flagged for manual review
- OpenSSH keys, `authorized_keys` and `known_hosts`
- Crypto directives in sshd, nginx, Apache and OpenSSL configs (`KexAlgorithms`,
  `ssl_ecdh_curve`, `Groups`, `SSLOpenSSLConfCmd`, `ssl_protocols`, ...)

### Windows

```powershell
# Same commands, using the py launcher
py pqc_audit.py scan api.stripe.com production.plaid.com
py pqc_audit.py scan -i examples\payment-processors.csv -o payments.csv

# Windows certificate stores (LocalMachine ROOT, CA and MY), plus a folder
py pqc_audit.py files --windows-store -o win-certs.csv
py pqc_audit.py files --windows-store C:\ProgramData\MyApp\certs -o win-certs.csv

# Filter the report in PowerShell
Import-Csv payments.csv | Where-Object severity -in 'HIGH','MEDIUM' | Format-Table target, item, algorithm, severity -Auto
```

### Working with the reports

Every run can write `-o report.csv` and `--json report.json`. Both always
contain every row, whatever you show on screen. Columns:
`target, kind, item, algorithm, detail, severity, recommendation`.

```bash
# HIGH findings only (jq)
jq -r '.[] | select(.severity=="HIGH") | [.target, .item, .algorithm] | @tsv' payments.json

# Endpoints with NO hybrid PQ key exchange
jq -r '.[] | select(.kind=="tls-group" and .algorithm=="none offered") | .target' payments.json

# Endpoints that DO offer X25519MLKEM768
jq -r '.[] | select(.kind=="tls-group" and .item=="X25519MLKEM768") | .target' payments.json

# Every P-256 CA key (intermediates and roots) and which endpoint chains to it
jq -r '.[] | select(.kind=="tls-cert" and (.algorithm|test("P-256")) and (.detail|test("intermediate|root|trust-anchor"))) | [.target, .item] | @tsv' payments.json

# Negotiated TLS version per endpoint
jq -r '.[] | select(.kind=="tls-version") | [.target, .algorithm] | @tsv' payments.json

# Each endpoint's preferred key-exchange group
jq -r '.[] | select(.item=="server-preferred group") | [.target, .algorithm] | @tsv' payments.json

# Count by severity
jq -r 'group_by(.severity) | map("\(.[0].severity)\t\(length)") | .[]' payments.json

# What changed since last week? Compare the severity/algorithm of every finding
jq -r '.[] | [.target,.kind,.item,.algorithm,.severity] | @tsv' payments-2026-11-27.json | sort > old.tsv
jq -r '.[] | [.target,.kind,.item,.algorithm,.severity] | @tsv' payments-2026-12-04.json | sort > new.tsv
diff old.tsv new.tsv

# No jq? Plain Python
python3 -c "import csv; [print(r['target'], r['item'], r['algorithm']) for r in csv.DictReader(open('payments.csv')) if r['severity']=='HIGH']"
```

### Scheduling and CI

`--fail-on LEVEL` makes the exit code `2` if any finding is at or above that
level. Use it in cron, monitoring or a pipeline.

```bash
# cron: weekly Monday 06:15 scan, alert on HIGH
15 6 * * 1  cd /opt/pqc-audit && python3 pqc_audit.py scan -i vendors.csv --quick -o /var/reports/pqc-$(date +\%F).csv --fail-on HIGH || mail -s "pqc-audit: HIGH findings" secops@example.com < /dev/null
```

GitHub Actions (`.github/workflows/pqc-audit.yml`):

```yaml
name: pqc-audit
on:
  schedule: [{ cron: "15 11 * * 1" }]   # weekly, Monday
  workflow_dispatch:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.13" }
      - run: pip install -r requirements.txt
      - run: python3 pqc_audit.py scan -i targets.csv --quick -o report.csv --json report.json --fail-on HIGH
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: pqc-report, path: "report.*" }
```

---

## Target formats

| You type | It scans |
|---|---|
| `api.stripe.com` | `api.stripe.com:443` (or each of `--ports`) |
| `api.stripe.com:8443` | that port only |
| `https://connect.squareup.com/v2/x` | `connect.squareup.com:443` |
| `ldaps://dc01` / `imaps://` / `smtps://` | 636 / 993 / 465 |
| `ssh://host` / `ssh://host:2222` / `sftp://host` | SSH probe |
| `192.0.2.10`, `[2001:db8::1]:443`, `2001:db8::1` | IPv4 / IPv6 |
| `192.0.2.0/28` | every host IP in the range |

**Text files:** one or more targets per line. Spaces, commas and semicolons
all work as separators, and `#` starts a comment.

**CSV files:** the host column is picked by header, in this priority order:
`target, host, hostname, fqdn, domain, url, site, server, ip, ip_address, address`.
Optional `port` and `protocol` columns are honored, and anything else is
ignored, so asset-inventory exports work as they are. With no header, column 1
is the host and column 2 (if numeric) is the port.

---

## All flags

```
pqc_audit.py scan  [targets ...] [-i FILE ...] [options]
  -i, --input FILE       target file (.txt/.csv), repeatable, '-' = stdin
  --ports 443,8443       ports for targets without an explicit port (default 443)
  --ssh                  also probe SSH on --ssh-ports for every host
  --ssh-ports 22,2222    ports treated as SSH (default 22)
  --quick                probe 5 key groups instead of 12
  --workers N            parallel targets (default 16)
  --timeout SEC          per-connection timeout (default 6)
  --ca-bundle FILE       extra PEM roots for trust-anchor lookup (internal PKI)
  --max-cidr-hosts N     safety cap per CIDR (default 1024)

pqc_audit.py files [paths ...] [options]
  --windows-store        also scan Windows ROOT / CA / MY certificate stores
  --follow-symlinks      follow symlinks while walking

common
  -o, --csv FILE         write all findings to CSV
  --json FILE            write all findings to JSON
  -v, --verbose          print OK/INFO rows too
  --fail-on LEVEL        exit 2 if any finding >= HIGH | MEDIUM | LOW (default: never)
```

---

## Reading the output

This sample is from the **local test lab** used to develop the tool (OpenSSL
test servers with deliberately bad chains, plus a test SSH server). It is not
output for any company:

```
== pqc_audit 1.0.0 : HIGH=4  MEDIUM=5  OK=4  INFO=9  ERROR=1 ==

[HIGH  ] localhost:8443  tls-cert  CN=Test Int P256  ->  EC secp256r1 (P-256)  (intermediate; expires 2027-01-03)
          fix: P-256 CA key: Chrome distrusts these from 2027-03-15. Move to a chain on a P-384 (or RSA-3072+) CA.
[HIGH  ] localhost:8443  tls-cert  CN=Test Root P256  ->  EC secp256r1 (P-256)  (trust-anchor; expires 2027-01-03; from local trust store)
          fix: P-256 CA key: Chrome distrusts these from 2027-03-15. Move to a chain on a P-384 (or RSA-3072+) CA.
[HIGH  ] localhost:8445  tls-cert  CN=weak  ->  RSA  (1024-bit; expires 2027-01-03)
          fix: Retire now; RSA-1024-class keys are within reach of GPU fleets. Reissue RSA-3072+ or P-384.
[HIGH  ] ssh://127.0.0.1:2222  ssh-kex  diffie-hellman-group14-sha1  ->  diffie-hellman-group14-sha1  (SHA-1 / finite-field)
          fix: Remove from KexAlgorithms.
[MEDIUM] 127.0.0.1:8444  tls-group  PQ hybrid key exchange  ->  none offered  (accepted: x25519, secp384r1)
          fix: No ML-KEM hybrid, so recorded traffic is exposed to harvest-now-decrypt-later. ...
[MEDIUM] localhost:8445  tls-version  negotiated protocol  ->  TLSv1.2
          fix: Enable TLS 1.3. Hybrid PQ key exchange only exists in TLS 1.3.
[MEDIUM] ssh://127.0.0.1:2222  ssh-hostkey  ssh-ed25519  ->  ssh-ed25519  (host key algorithm offered)
          fix: Ed25519 host key: add an ecdsa-nistp384 or RSA-3072+ host key and prefer it.
[ERROR ] nonexistent.invalid:443  error  TLS handshake  ->  -  (gaierror: [Errno -2] Name or service not known)
```

### Row kinds
| kind | meaning |
|---|---|
| `tls-cert` | one cert in the chain: `leaf`, `intermediate`, `root`, or `trust-anchor` (found in your local store) |
| `tls-group` | a key-exchange group the server accepted, the summary "PQ hybrid key exchange", or "server-preferred group" |
| `tls-version` | negotiated TLS version |
| `ssh-kex` / `ssh-hostkey` | SSH key exchange methods and host key types offered |
| `file-cert` / `file-key` / `file-sshkey` / `config` / `cert-store` | findings from `files` mode |
| `error` | unreachable, not TLS/SSH, DNS failure |

### Severity
This is the tool's own triage scale, built from the Dec 2026 guidance. Change
`classify_key()` to match your policy.

| Level | What triggers it |
|---|---|
| **HIGH** | RSA < 2048, DSA, a **P-256 CA key** anywhere in a chain, TLS ≤ 1.1, SHA-1 SSH KEX, `ssh-dss` |
| **MEDIUM** | P-256 / Ed25519 / X25519 leaf or host keys, no PQ hybrid offered, no TLS 1.3 |
| **LOW** | RSA-2048 (NSA's interim advice is RSA-3072+) |
| **OK** | P-384, P-521, Ed448, X448, RSA ≥ 3072, hybrid KEX offered |
| **INFO / ERROR** | context; unreachable targets |

---

## How it works

**Certificate chains (step 2).** It completes a normal TLS handshake with
verification switched off, so it can *see* expired, self-signed or weak
chains, and it classifies every cert the server sends. Servers usually don't
send the root, so the tool looks up the issuer of the last cert in your local
trust store (certifi, OS bundles, Windows stores, `--ca-bundle`). It checks the
signature to confirm, then classifies that root too. That's how it catches a
P-256 root, not just P-256 intermediates.

**Hybrid key exchange (step 3).** For each group it sends a hand-built TLS 1.3
ClientHello that offers exactly that one group with an empty `key_share`. A
server that supports the group has to reply with a HelloRetryRequest naming it
(RFC 8446 §4.1.4). A server that doesn't sends an alert. No handshake completes
and no key material is sent, so the scanning machine needs no ML-KEM support.
One more probe offers every group at once, which shows the server's own
preference.

Groups probed: `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
`MLKEM512/768/1024`, `X25519Kyber768Draft00` (obsolete), `x25519`, `x448`,
`secp256r1`, `secp384r1`, `secp521r1`. `--quick` probes the first hybrid, the
CNSA hybrid, `x25519`, `secp256r1` and `secp384r1`.

**SSH.** It reads the server's banner and its first `KEXINIT` packet (RFC 4253
§7.1), which lists KEX methods and host-key types, then disconnects. No
authentication is attempted. RSA host-key *size* isn't in `KEXINIT`, so check
it with `ssh-keyscan -t rsa HOST | ssh-keygen -lf -`.

---

## Fixing what it finds

| Finding | Fix | File |
|---|---|---|
| No hybrid PQ key exchange (TLS) | OpenSSL 3.5+/BoringSSL/AWS-LC, then `X25519MLKEM768` first in the group list | `configs/tls-servers.snippet.conf` (nginx, Apache, HAProxy, system OpenSSL) |
| No hybrid KEX (SSH) | OpenSSH 9.9+, `mlkem768x25519-sha256` first | `configs/sshd_config.snippet` |
| P-256 / Ed25519 host keys | add a P-384 (or RSA-3072+) host key and prefer it | `configs/sshd_config.snippet` |
| P-256 / RSA-1024 leaf cert | reissue on P-384 or RSA-3072 (certbot / acme.sh / CSR examples) | `configs/certificates.md` |
| P-256 CA in chain | move to a P-384 / RSA CA hierarchy, distribute the new root | `configs/certificates.md` |
| Algorithms hard-coded in apps | one policy file and a loader, so you edit config instead of code | `agility/crypto_policy.py` + `.json` |

The sshd snippet has lock-out precautions at the top. Read those before you
touch a production bastion.

---

## One-liners without the script

```bash
# Key type of every cert a server sends (any OpenSSL 3.x)
echo | openssl s_client -connect api.stripe.com:443 -servername api.stripe.com -showcerts 2>/dev/null \
  | openssl storeutl -noout -text -certs /dev/stdin | grep -E "Subject:|Public-Key:|NIST CURVE"

# Does it negotiate X25519MLKEM768? (needs OpenSSL 3.5+ locally)
openssl s_client -connect production.plaid.com:443 -servername production.plaid.com -groups X25519MLKEM768 </dev/null 2>&1 | grep -i group

# SSH host keys + sizes, and what your own client supports
ssh-keyscan github.com 2>/dev/null | ssh-keygen -lf -
ssh -Q kex | grep -E "mlkem|sntrup"
```

---

## Limitations

- **TLS 1.2-only servers:** group support can't be probed (the hybrid needs
  TLS 1.3), so they're reported as "no TLS 1.3 / no hybrid".
- **Load balancers and CDNs:** you're scanning whatever terminates TLS for that
  hostname, which may not be the origin. Different edge nodes can answer
  differently.
- **Client-side posture isn't measured.** This checks what servers *accept*.
  Whether your own HTTP clients and SDKs *offer* the hybrid depends on their
  TLS library version.
- **Encrypted private keys and PKCS#12** files are flagged, not opened.
- The Windows cert-store path uses the stdlib `ssl.enum_certificates` and has
  had less testing than the Linux paths.
- Severity reflects public guidance as of December 2026. Details of the
  underlying findings weren't public at the time of writing, so expect this to
  change.

## Responsible use

Only scan systems you own or are authorized to assess. The probes are standard
handshakes (the same traffic a browser or `ssh` client sends), and the defaults
are deliberately gentle: 14 short connections per TLS endpoint (7 with `--quick`). Keep
`--workers` sane against third parties, and use `--quick` for large lists.

## Requirements

- Python 3.8+
- [`cryptography`](https://pypi.org/project/cryptography/) ≥ 42
- Optional: `openssl` CLI (chain fallback on Python < 3.13), `certifi` (extra roots), `jq` (report examples)

## Author

Pat Campbell, [github.com/pjcampbe11](https://github.com/pjcampbe11)
