# Route 53 DDNS for macOS

A small macOS service that checks the public IPv4 address from two HTTPS
providers and updates configured Amazon Route 53 A records when the address
changes. Before any live update, an optional network guard can verify that the
Mac is connected through an allowed home gateway.

The service uses a system LaunchDaemon and the macOS System Keychain. The
installer, gateway checks, and credential helper are macOS-specific. Linux is
not currently supported.

## Requirements

- macOS with Python 3 and the Xcode Command Line Tools (`clang`)
- An AWS account with a public Route 53 hosted zone
- A dedicated IAM user or role with the permissions generated for your targets
- A non-root local macOS account to run the service

## Configure

Copy the example and edit it for your DNS zone and network:

```sh
cp config.example.json config.json
chmod 600 config.json
```

Set each target's fully qualified DNS name, hosted-zone ID, and TTL. Keep
`live_updates` set to `false` while setting up. Live updates require the
network guard to be enabled. Before enabling it, replace the sample gateway
address and MAC with values for your home router. The guard is disabled in the
example. Notification delivery is also disabled; if enabled, use a private,
unique ntfy topic.

The AWS access key ID and secret access key are read from generic-password
items in the System Keychain. Do not place AWS credentials in `config.json`.
The sample configuration names the Keychain service and accounts; see
[Credential setup](#credential-setup).

## Install and validate

Create a virtual environment, install the pinned dependencies, validate your
configuration, and inspect the least-privilege IAM policy:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python ddns_route53.py --config config.json validate-config
.venv/bin/python generate_iam_policy.py config.json --output /tmp/route53-ddns-policy.json
```

Review the generated policy before attaching it to the dedicated AWS identity.
It grants read access to the configured hosted zones and permits UPSERTs only
for the configured A records. The policy output can contain your real zone IDs
and DNS names, so keep it private.

Install the system LaunchDaemon. Replace `your-macos-user` with the non-root
account that should own runtime state and logs:

```sh
sudo "$(command -v python3)" install_launch_daemon.py install --service-user your-macos-user
```

The installer copies `config.json` when present, otherwise it copies
`config.example.json`. Review the installed configuration at
`/Library/Application Support/Route53DDNS/config.json`; set real targets and
keep live updates disabled during initial validation. The installer creates
the system Keychain reader and prepares the service directories. It leaves the
LaunchDaemon unloaded.

Run a read-only comparison and a dry-run cycle using the installed Python:

```sh
APP='/Library/Application Support/Route53DDNS'
sudo -u your-macos-user "$APP/venv/bin/python" "$APP/ddns_route53.py" --config "$APP/config.json" check
sudo -u your-macos-user "$APP/venv/bin/python" "$APP/ddns_route53.py" --config "$APP/config.json" run
```

One-shot `run` is always a dry-run. Only `run --live` permits a one-shot Route
53 write. The background daemon follows `live_updates` in its installed
configuration. Once the installed config, credentials, and policy are
verified, enable live updates and load the service:

```sh
sudo launchctl bootstrap system /Library/LaunchDaemons/org.route53ddns.daemon.plist
sudo launchctl print system/org.route53ddns.daemon
```

## Credential setup

Create two generic-password items in **System** in Keychain Access:

| Service | Account | Value |
| --- | --- | --- |
| `route53-ddns` | `daemon-access-key-id` | AWS access key ID |
| `route53-ddns` | `daemon-secret-access-key` | AWS secret access key |

Set access control on both items to authorize only
`/Library/Application Support/Route53DDNS/keychain-reader`. The installer uses
the System Keychain because a system LaunchDaemon has no login Keychain
session. Rotate or revoke keys through IAM if the host or Keychain is
compromised.

## Add targets and maintain the service

Use the helper to preview and apply a target change to your private
`config.json`; it also regenerates the scoped IAM policy:

```sh
python3 add_ddns_target.py --name host.example.com --hosted-zone-id ZONE_ID --ttl 60
python3 add_ddns_target.py --name host.example.com --hosted-zone-id ZONE_ID --ttl 60 --apply
```

Review and apply the regenerated policy before deploying target changes. To
sync targets to an installed Mac, use `deploy_ddns_config.py` with the same
private config; preview is the default and `--apply` validates and restarts
the daemon. See [Add a Site to Route 53 DDNS](add-site-runbook.md) for the full
workflow.

Inspect status and logs:

```sh
sudo -u your-macos-user "$APP/venv/bin/python" "$APP/ddns_route53.py" --config "$APP/config.json" status
tail -f '/Library/Logs/Route53DDNS/logs/daemon.log'
```

Restart after changing installed configuration:

```sh
sudo launchctl kickstart -k system/org.route53ddns.daemon
```

Remove the LaunchDaemon plist while retaining installed config, logs, and
Keychain items:

```sh
sudo "$(command -v python3)" install_launch_daemon.py remove
```

## Development

Install dependencies in a virtual environment and run the unit suite with
`python3 -m unittest discover -s tests`. Tests use mocked AWS and network
responses and do not update DNS.
