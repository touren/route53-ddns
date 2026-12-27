#!/usr/bin/env python3
"""Sync configured targets to this Mac's installed daemon and restart it."""

from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ddns_route53 import ConfigError, load_config


ROOT = Path(__file__).resolve().parent
SYSTEM_APP = Path("/Library/Application Support/Route53DDNS")
SYSTEM_PLIST = Path("/Library/LaunchDaemons/org.route53ddns.daemon.plist")
LABEL = "system/org.route53ddns.daemon"
SERVICE_GROUP = "route53ddns"
INSTALLED_CONFIG_MODE = 0o640


def target_rows(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "name": target.name.rstrip("."),
            "hosted_zone_id": target.zone_id,
            "type": "A",
            "ttl": target.ttl,
        }
        for target in config["targets"]
    ]


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Copy only targets from this checkout's config.json to the installed "
            "daemon, preserving this Mac's credentials, state path, and other settings."
        )
    )
    parser.add_argument("--config", type=Path, default=ROOT / "config.json")
    parser.add_argument("--service-user", default=os.environ.get("SUDO_USER"))
    parser.add_argument("--system-app", type=Path, default=SYSTEM_APP, help=argparse.SUPPRESS)
    parser.add_argument("--plist", type=Path, default=SYSTEM_PLIST, help=argparse.SUPPRESS)
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write the installed config and restart/bootstrap the LaunchDaemon.",
    )
    args = parser.parse_args()

    try:
        source = load_config(args.config)
        proposed_targets = target_rows(source)
    except (ConfigError, OSError) as exc:
        parser.error(str(exc))

    installed_config = args.system_app / "config.json"
    daemon = args.system_app / "ddns_route53.py"
    python = args.system_app / "venv" / "bin" / "python"
    target_summary = ", ".join(row["name"] for row in proposed_targets)
    print(f"Target list from {args.config}: {target_summary}")
    print(f"Installed config: {installed_config}")

    if not args.apply:
        print("Preview only. Rerun with --apply to write the config and restart the daemon.")
        return 0

    if sys.platform != "darwin":
        parser.error("--apply is supported only on macOS")
    if os.geteuid() != 0:
        parser.error("run --apply with sudo")
    if not args.service_user or args.service_user == "root":
        parser.error("pass --service-user with the non-root daemon account")
    if not args.plist.is_file() or not installed_config.is_file():
        parser.error("the DDNS LaunchDaemon must be installed before deploying targets")
    if not python.is_file() or not daemon.is_file():
        parser.error(f"installed daemon runtime is incomplete under {args.system_app}")
    try:
        service_account = pwd.getpwnam(args.service_user)
        current = json.loads(installed_config.read_text(encoding="utf-8"))
    except (KeyError, OSError, json.JSONDecodeError) as exc:
        parser.error(f"cannot read installed config or service user: {exc}")
    if not isinstance(current, dict):
        parser.error("installed configuration root must be a JSON object")

    try:
        service_group = grp.getgrnam(SERVICE_GROUP)
    except KeyError:
        parser.error(f"required service group does not exist: {SERVICE_GROUP}")

    installed_stat = installed_config.stat()
    targets_changed = current.get("targets") != proposed_targets
    permissions_changed = (
        installed_stat.st_uid != 0
        or installed_stat.st_gid != service_group.gr_gid
        or stat.S_IMODE(installed_stat.st_mode) != INSTALLED_CONFIG_MODE
    )
    config_changed = targets_changed or permissions_changed
    if not targets_changed:
        print("Installed targets already match.")
    else:
        current["targets"] = proposed_targets
    if permissions_changed:
        print("Installed config permissions will be set to root:route53ddns 0640.")
    if config_changed and current.get("live_updates") is True:
        print("Live updates are enabled; restarting may create or update these DNS records.")

    if config_changed:
        fd, temporary_name = tempfile.mkstemp(
            prefix=".config.json.", suffix=".tmp", dir=args.system_app
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(json.dumps(current, indent=2) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.chown(temporary, 0, service_group.gr_gid)
            os.chmod(temporary, INSTALLED_CONFIG_MODE)
            subprocess.run(
                [str(python), str(daemon), "--config", str(temporary), "validate-config"],
                check=True,
            )
            os.replace(temporary, installed_config)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise

    loaded = subprocess.run(
        ["/bin/launchctl", "print", LABEL],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    ).returncode == 0
    if loaded:
        if config_changed:
            subprocess.run(["/bin/launchctl", "kickstart", "-k", LABEL], check=True)
            print("Restarted the DDNS LaunchDaemon.")
        else:
            print("The DDNS LaunchDaemon is already loaded; left it running.")
    else:
        subprocess.run(["/bin/launchctl", "bootstrap", "system", str(args.plist)], check=True)
        print("Bootstrapped the DDNS LaunchDaemon.")

    status = subprocess.run(
        [
            "/usr/bin/sudo", "-u", service_account.pw_name,
            str(python), str(daemon), "--config", str(installed_config), "status",
        ],
        check=False,
    )
    if status.returncode:
        print("The daemon was restarted, but the status command did not complete successfully.", file=sys.stderr)
        return status.returncode
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as exc:
        print(
            f"Command failed with status {exc.returncode}: {exc.cmd}",
            file=sys.stderr,
        )
        raise SystemExit(exc.returncode or 1)
