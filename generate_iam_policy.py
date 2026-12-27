#!/usr/bin/env python3
"""Generate the exact Route 53 policy for a validated daemon config."""

import argparse
import json
from collections import defaultdict
from pathlib import Path

from ddns_route53 import ConfigError, load_config


def build_policy(config: dict, partition: str = "aws") -> dict:
    by_zone: dict[str, list[str]] = defaultdict(list)
    for target in config["targets"]:
        by_zone[target.zone_id].append(target.name.rstrip(".").lower())
    statements = []
    for zone_id, names in sorted(by_zone.items()):
        zone_arn = f"arn:{partition}:route53:::hostedzone/{zone_id}"
        statements.append({
            "Sid": "ReadConfiguredZone" + zone_id,
            "Effect": "Allow",
            "Action": ["route53:GetHostedZone", "route53:ListResourceRecordSets"],
            "Resource": zone_arn,
        })
        statements.append({
            "Sid": "UpdateOnlyConfiguredARecords" + zone_id,
            "Effect": "Allow",
            "Action": "route53:ChangeResourceRecordSets",
            "Resource": zone_arn,
            "Condition": {
                "ForAllValues:StringEquals": {
                    "route53:ChangeResourceRecordSetsActions": ["UPSERT"],
                    "route53:ChangeResourceRecordSetsNormalizedRecordNames": sorted(set(names)),
                    "route53:ChangeResourceRecordSetsRecordTypes": ["A"],
                }
            },
        })
    statements.append({
        "Sid": "ReadChangeStatus",
        "Effect": "Allow",
        "Action": "route53:GetChange",
        "Resource": f"arn:{partition}:route53:::change/*",
    })
    return {"Version": "2012-10-17", "Statement": statements}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("config", type=Path)
    parser.add_argument("--partition", default="aws", choices=("aws", "aws-us-gov", "aws-cn"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        policy = build_policy(load_config(args.config), args.partition)
    except (ConfigError, OSError) as exc:
        parser.error(str(exc))
    result = json.dumps(policy, indent=2) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf-8")
        args.output.chmod(0o600)
    else:
        print(result, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
