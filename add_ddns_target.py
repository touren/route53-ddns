#!/usr/bin/env python3
"""Add one simple A-record target and regenerate the scoped IAM policy."""

from __future__ import annotations

import argparse
import json
import os
import stat
import tempfile
from pathlib import Path

from ddns_route53 import ConfigError, load_config
from generate_iam_policy import build_policy


ROOT = Path(__file__).resolve().parent


def atomic_write(path: Path, content: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Add a DDNS A record to config.json and regenerate its IAM policy."
    )
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--policy", type=Path, default=ROOT / "route53-ddns-iam-policy.json")
    parser.add_argument("--name", required=True, help="Target FQDN, for example site.example.com")
    parser.add_argument("--hosted-zone-id", required=True)
    parser.add_argument("--ttl", type=int, default=60)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write config.json and the generated policy (without this flag, preview only).",
    )
    args = parser.parse_args()

    try:
        original_config = load_config(args.config)
        raw_config = json.loads(args.config.read_text(encoding="utf-8"))
        requested_name = args.name.rstrip(".").lower()
        existing = next(
            (target for target in original_config["targets"]
             if target.name.rstrip(".") == requested_name),
            None,
        )
        proposed_target = {
            "name": args.name,
            "hosted_zone_id": args.hosted_zone_id,
            "type": "A",
            "ttl": args.ttl,
        }

        with tempfile.TemporaryDirectory(prefix="ddns-target-check-") as directory:
            check_config = dict(raw_config)
            check_config["targets"] = [proposed_target]
            check_path = Path(directory) / "config.json"
            check_path.write_text(json.dumps(check_config, indent=2) + "\n", encoding="utf-8")
            requested = load_config(check_path)["targets"][0]

        if existing:
            if (existing.zone_id, existing.ttl) != (requested.zone_id, requested.ttl):
                raise ConfigError(
                    f"{existing.name} is already configured with a different zone or TTL"
                )
            proposed = raw_config
            candidate_config = original_config
            print(f"Target already configured: {existing.name}")
        else:
            proposed = dict(raw_config)
            proposed["targets"] = list(raw_config["targets"]) + [proposed_target]
            with tempfile.TemporaryDirectory(prefix="ddns-target-") as directory:
                candidate_path = Path(directory) / "config.json"
                candidate_path.write_text(json.dumps(proposed, indent=2) + "\n", encoding="utf-8")
                candidate_config = load_config(candidate_path)
            print(f"Add target: {requested.name}  zone={requested.zone_id}  TTL={requested.ttl}")

        policy = build_policy(candidate_config)
        config_text = json.dumps(proposed, indent=2) + "\n"
        policy_text = json.dumps(policy, indent=2) + "\n"
        config_changed = args.config.read_text(encoding="utf-8") != config_text
        policy_changed = not args.policy.exists() or args.policy.read_text(encoding="utf-8") != policy_text

        if not args.apply:
            print(f"Preview: {'update' if config_changed else 'keep'} {args.config}")
            print(f"Preview: {'update' if policy_changed else 'keep'} {args.policy}")
            print("Rerun with --apply to write these files.")
            return 0

        if config_changed:
            config_mode = stat.S_IMODE(args.config.stat().st_mode)
            atomic_write(args.config, config_text, config_mode)
            print(f"Updated {args.config}")
        if policy_changed:
            policy_mode = stat.S_IMODE(args.policy.stat().st_mode) if args.policy.exists() else 0o600
            atomic_write(args.policy, policy_text, policy_mode)
            print(f"Updated {args.policy}")
        if not config_changed and not policy_changed:
            print("Config and policy are already current.")
    except (ConfigError, OSError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
