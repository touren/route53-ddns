# Add a Site to Route 53 DDNS

Use this runbook to add a hostname whose IPv4 address should follow the home's
public IP. The updater manages simple Route 53 A records. It does not configure
the web server, reverse proxy, application, router forwarding, or TLS
certificate for the hostname.

## 1. Check the DNS name

Choose the full hostname, hosted-zone ID, and TTL. Confirm the hostname belongs
to the selected public hosted zone and does not already have a CNAME, alias,
or other record that should be preserved. The updater only manages simple A
records and refuses to replace incompatible record sets.

You can inspect the exact name in Route 53 before editing config:

```sh
aws route53 list-resource-record-sets \
  --hosted-zone-id ZONE_ID \
  --start-record-name site.example.com. \
  --max-items 5
```

## 2. Add the target and regenerate the policy

From the repository checkout, preview the change first:

```sh
python3 add_ddns_target.py \
  --name site.example.com \
  --hosted-zone-id ZONE_ID \
  --ttl 60
```

Review the preview. Then write the target to `config.json` and regenerate the
scoped policy:

```sh
python3 add_ddns_target.py \
  --name site.example.com \
  --hosted-zone-id ZONE_ID \
  --ttl 60 \
  --apply

python3 ddns_route53.py --config config.json validate-config
git diff -- config.json route53-ddns-iam-policy.json
```

The helper is safe to rerun for the same name, zone, and TTL. If a hostname is
already configured with a different zone or TTL, it stops and asks you to
resolve that config difference manually.

Keep `config.json` and the generated IAM policy private; do not commit them to
the public repository. Transfer them securely to each DDNS host before
deploying.

## 3. Apply the generated IAM policy

Use an AWS administrative identity allowed to update the dedicated daemon
identity's inline policy. Check the account before making the change:

```sh
aws sts get-caller-identity
```

Review `route53-ddns-iam-policy.json`, then apply it:

```sh
aws iam put-user-policy \
  --user-name YOUR_DDNS_IAM_USER \
  --policy-name Route53DDNSRecordUpdater \
  --policy-document file://route53-ddns-iam-policy.json
```

The daemon's own Route 53 key cannot change IAM policy. Keep administrative
AWS credentials out of the repository, daemon config, and System Keychain.

## 4. Deploy on each DDNS host

On each Mac, update its checkout to the reviewed commit. Keep any host-specific
configuration in the installed config; the deploy helper replaces only its
`targets` list from the repository config.

Preview the installed-config update:

```sh
python3 deploy_ddns_config.py \
  --config config.json \
  --service-user "$(id -un)"
```

After confirming the target list and IAM policy, deploy it on that Mac:

```sh
sudo "$(command -v python3)" deploy_ddns_config.py \
  --config config.json \
  --service-user "$(id -un)" \
  --apply
```

`--apply` validates the candidate installed config, writes it atomically, and
restarts the LaunchDaemon (or bootstraps it if it is installed but unloaded).
If `live_updates` is true in the installed config, restarting can immediately
create or update the new A record. Run the command on both hosts after the IAM
policy is applied.

## 5. Verify DNS and the site

On each host, inspect daemon status and run a read-only Route 53 comparison:

```sh
sudo -u "$(id -un)" '/Library/Application Support/Route53DDNS/venv/bin/python' \
  '/Library/Application Support/Route53DDNS/ddns_route53.py' \
  --config '/Library/Application Support/Route53DDNS/config.json' status

sudo -u "$(id -un)" '/Library/Application Support/Route53DDNS/venv/bin/python' \
  '/Library/Application Support/Route53DDNS/ddns_route53.py' \
  --config '/Library/Application Support/Route53DDNS/config.json' check
```

Confirm the target is present in the installed list and the live cycle reports
`unchanged` or `updated`. Then check public DNS:

```sh
dig @1.1.1.1 +short site.example.com A
dig @8.8.8.8 +short site.example.com A
```

If public resolvers return the expected IP but the Mac cannot resolve the
name, check its configured DNS resolver. A home router may temporarily cache a
negative answer from before the A record existed.

Finally, test the website separately:

```sh
curl -I https://site.example.com/
```

An A record only points the name at the home IP. A working website also needs
the correct reverse-proxy or virtual-host route and a valid TLS certificate
for the new hostname. If HTTPS fails, check those host-side settings; changing
the DDNS target does not create them.
