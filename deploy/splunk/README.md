# Connecting Forge to Splunk

Forge images send selected host logs to Splunk over **syslog on TCP with
TLS**, port 6514 by default: authentication and sudo, audit events (`local6`),
AIDE reports (`local5`, tag `forge-aide`), weekly compliance scan results
(`local5`, tag `forge-compliance`), osquery inventory (`local3`), kernel
messages and anything at warning level or worse. Each line is one JSON event (the `ForgeJSON`
template). After provisioning, the worker searches Splunk for a one-time
nonce the VM logged. That proves the whole path works before the VM is
handed over. Two Splunk-side pieces are needed:

1. a **TLS receiver** the VMs can reach (the `siem_host`)
2. a **search token** the Forge worker uses (`SIEM_TOKEN`)

## What to ask your Splunk admin

| Item | Goes into | Example |
|---|---|---|
| Receiver hostname VMs connect to | `siem_host` (`make siem-check WRITE=1`) | `syslog-ingest.splunk.internal` |
| Receiver port | `siem_port` | `6514` |
| Name in the receiver's TLS certificate, if different from the hostname | `siem_tls_peer_name` | `syslog-ingest.splunk.internal` |
| CA certificate (PEM) that signed the receiver's certificate | `SIEM_CA_PEM_FILE` on the build host | `/etc/forge/siem-ca.pem` |
| Index the events land in | worker `siem.index` | `linux_hosts` |
| Management (REST) URL | worker `siem.url` | `https://splunk.internal:8089` |
| Token for a service account that can **only search** that index | worker secret `SIEM_TOKEN` | — |
| Firewall: build subnets and VM subnets → receiver:6514; Forge worker → management :8089 | network team | — |

Also ask which receiver they want to use:

- **Splunk Connect for Syslog (SC4S)**, if they already run it. Ask for a
  TLS source on 6514 whose events go to the index above, with the JSON
  payload kept as the event (`_raw`).
- **A TCP-SSL input on a heavy forwarder or indexer**. Use the config
  below.

## Option: TCP-SSL input (heavy forwarder or indexer)

`$SPLUNK_HOME/etc/apps/forge_inputs/local/inputs.conf`:

```ini
[tcp-ssl:6514]
index = linux_hosts
sourcetype = forge:json
# Keep the VM's own hostname from the event, not the connection's.
connection_host = none

[SSL]
serverCert = $SPLUNK_HOME/etc/auth/forge/receiver.pem   # cert + key, SAN = siem_host
sslPassword = <key password>
requireClientCert = false
sslVersions = tls1.2, tls1.3
```

`$SPLUNK_HOME/etc/apps/forge_inputs/local/props.conf`:

```ini
[forge:json]
SHOULD_LINEMERGE = false
LINE_BREAKER = ([\r\n]+)
KV_MODE = json
TIME_PREFIX = "@timestamp":"
MAX_TIMESTAMP_LOOKAHEAD = 40
TRUNCATE = 65536
# The host field inside the event is the VM hostname.
TRANSFORMS-forge_host = forge_host_from_json
```

`$SPLUNK_HOME/etc/apps/forge_inputs/local/transforms.conf`:

```ini
[forge_host_from_json]
REGEX = "host":"([^"]+)"
DEST_KEY = MetaData:Host
FORMAT = host::$1
```

Search role for the Forge service account (`authorize.conf`):

```ini
[role_forge_search]
srchIndexesAllowed = linux_hosts
srchIndexesDefault = linux_hosts
srchJobsQuota = 4
```

Give that user only `role_forge_search`. Then create a token for it under
**Settings → Tokens**.

## Check it, then set it

From a host on the VM network, with the receiver details and CA:

```sh
SIEM_HOST=syslog-ingest.splunk.internal SIEM_CA_PEM_FILE=siem-ca.pem \
SPLUNK_URL=https://splunk.internal:8089 SIEM_TOKEN=... \
make siem-check                 # TLS check, send a test event, find it in Splunk
WRITE=1 make siem-check ...     # same, then write siem_host into group_vars
```

The check verifies the same things rsyslog on the VMs will: the chain, and
that the certificate name matches. It also runs the same search Forge's
gate runs. Commit `infra/ansible/group_vars/all.yml`, then put `siem.url`,
`siem.index` and `SIEM_TOKEN` into the worker config (see
`deploy/worker.example.yaml`).

## Alerts worth setting up

| Search for | Means |
|---|---|
| `forge-compliance` events with `result=drift` or `result=error` | A VM no longer passes its baseline, or its weekly scan failed |
| `forge-aide` reports listing changed files | System files changed outside a package update |
| audit keys starting `forge_tamper` or `forge_systemctl` | Someone changed or stopped Falcon, logging, audit or Forge itself |
| No events from a host for 30 minutes | The forwarder or the VM stopped; Forge's hourly fleet check also flags this |
