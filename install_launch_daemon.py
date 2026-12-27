#!/usr/bin/env python3
"""Install an unloaded system LaunchDaemon for pre-login Route 53 DDNS."""

import argparse
import grp
import os
import plistlib
import pwd
import shutil
import subprocess
import sys
from pathlib import Path


LABEL = "org.route53ddns.daemon"
ROOT = Path(__file__).resolve().parent
SYSTEM_APP = Path("/Library/Application Support/Route53DDNS")
SYSTEM_PLIST = Path("/Library/LaunchDaemons") / f"{LABEL}.plist"
SYSTEM_LOGS = Path("/Library/Logs/Route53DDNS")
SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"
SERVICE_GROUP = "route53ddns"


def make_plist(python: Path, script: Path, config: Path, home: Path, user: str, group: str) -> dict:
    return {
        "Label": LABEL,
        "ProgramArguments": [str(python), str(script), "--config", str(config), "daemon"],
        "UserName": user,
        "GroupName": group,
        "EnvironmentVariables": {"HOME": str(home), "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 30,
        "StandardOutPath": str(SYSTEM_LOGS / "launchd.stdout.log"),
        "StandardErrorPath": str(SYSTEM_LOGS / "launchd.stderr.log"),
        "ProcessType": "Background",
    }


def ensure_owner(path: Path, uid: int, gid: int, mode: int) -> None:
    os.chown(path, uid, gid)
    os.chmod(path, mode)


def ensure_service_group(service_user: str) -> grp.struct_group:
    result = subprocess.run(["/usr/sbin/dseditgroup", "-o", "read", SERVICE_GROUP], capture_output=True)
    if result.returncode != 0:
        subprocess.run(["/usr/sbin/dseditgroup", "-o", "create", SERVICE_GROUP], check=True)
    subprocess.run(["/usr/sbin/dseditgroup", "-o", "edit", "-a", service_user, "-t", "user", SERVICE_GROUP], check=True)
    return grp.getgrnam(SERVICE_GROUP)


def install(service_user: str) -> None:
    if os.geteuid() != 0:
        raise SystemExit("Install the system LaunchDaemon with sudo")
    try:
        account = pwd.getpwnam(service_user)
    except KeyError as exc:
        raise SystemExit(f"macOS service account does not exist: {service_user}") from exc
    service_group = ensure_service_group(service_user)
    app_config = SYSTEM_APP / "config.json"
    # Stop the job before replacing its configuration or installed code.
    subprocess.run(["launchctl", "bootout", "system", str(SYSTEM_PLIST)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    SYSTEM_APP.mkdir(mode=0o755, parents=True, exist_ok=True)
    SYSTEM_LOGS.mkdir(mode=0o700, parents=True, exist_ok=True)
    daemon_logs = SYSTEM_LOGS / "logs"
    daemon_logs.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chown(SYSTEM_APP, 0, service_group.gr_gid)
    os.chmod(SYSTEM_APP, 0o750)
    os.chown(SYSTEM_LOGS, account.pw_uid, service_group.gr_gid)
    os.chmod(SYSTEM_LOGS, 0o700)
    os.chown(daemon_logs, account.pw_uid, service_group.gr_gid)
    os.chmod(daemon_logs, 0o700)

    script = SYSTEM_APP / "ddns_route53.py"
    shutil.copy2(ROOT / "ddns_route53.py", script)
    ensure_owner(script, 0, 0, 0o755)
    requirements = SYSTEM_APP / "requirements.txt"
    shutil.copy2(ROOT / "requirements.txt", requirements)
    ensure_owner(requirements, 0, 0, 0o644)
    venv = SYSTEM_APP / "venv"
    python = venv / "bin" / "python"
    if not python.exists():
        subprocess.run([sys.executable, "-m", "venv", str(venv)], check=True)
    subprocess.run([str(python), "-m", "pip", "install", "-r", str(requirements)], check=True)
    reader = SYSTEM_APP / "keychain-reader"
    reader_source = ROOT / "keychain_reader.m"
    if not reader.exists() or reader_source.stat().st_mtime_ns > reader.stat().st_mtime_ns:
        subprocess.run([
            "/usr/bin/clang", "-fobjc-arc", "-fmodules-cache-path=/private/tmp/ddns-clang-modules",
            "-Wno-deprecated-declarations", str(reader_source),
            "-framework", "Foundation", "-framework", "Security", "-o", str(reader),
        ], check=True)
    ensure_owner(reader, 0, service_group.gr_gid, 0o750)

    config_source = ROOT / "config.json"
    if not config_source.exists():
        config_source = ROOT / "config.example.json"
    shutil.copy2(config_source, app_config)
    import json
    config = json.loads(app_config.read_text(encoding="utf-8"))
    config["state_file"] = str(SYSTEM_LOGS / "state.json")
    config["aws_credentials"]["keychain_path"] = SYSTEM_KEYCHAIN
    config["aws_credentials"]["reader_path"] = str(reader)
    config["notifications"].pop("auth_token_service", None)
    config["notifications"].pop("auth_token_account", None)
    config["notifications"].pop("auth_token_keychain_path", None)
    app_config.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    ensure_owner(app_config, 0, service_group.gr_gid, 0o640)
    os.chown(SYSTEM_APP, 0, service_group.gr_gid)
    os.chmod(SYSTEM_APP, 0o750)

    for filename in ("launchd.stdout.log", "launchd.stderr.log"):
        path = SYSTEM_LOGS / filename
        path.touch(mode=0o600, exist_ok=True)
        ensure_owner(path, account.pw_uid, service_group.gr_gid, 0o600)
    data = make_plist(python, script, app_config, Path(account.pw_dir), service_user, service_group.gr_name)
    SYSTEM_PLIST.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    temp = SYSTEM_PLIST.with_suffix(".plist.tmp")
    temp.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_XML, sort_keys=True))
    ensure_owner(temp, 0, 0, 0o644)
    temp.replace(SYSTEM_PLIST)
    os.chown(SYSTEM_PLIST, 0, 0)
    os.chmod(SYSTEM_PLIST, 0o644)
    print(f"Installed unloaded LaunchDaemon at {SYSTEM_PLIST}")
    print(f"Config: {app_config}")
    print(f"Service user: {service_user} (runs before GUI login)")
    print("Add the two AWS generic-password items to /Library/Keychains/System.keychain,")
    print(f"authorize {reader} to read them, then validate config and use:")
    print(f"  sudo launchctl bootstrap system '{SYSTEM_PLIST}'")


def remove() -> None:
    if os.geteuid() != 0:
        raise SystemExit("Remove the system LaunchDaemon with sudo")
    subprocess.run(["launchctl", "bootout", "system", str(SYSTEM_PLIST)], check=False)
    SYSTEM_PLIST.unlink(missing_ok=True)
    print(f"Removed LaunchDaemon plist {SYSTEM_PLIST}; configuration, logs, and Keychain items were retained.")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("install", "remove"))
    parser.add_argument("--service-user", default=os.environ.get("SUDO_USER"))
    args = parser.parse_args()
    if sys.platform != "darwin":
        raise SystemExit("This installer only supports macOS")
    if args.action == "install":
        if not args.service_user or args.service_user == "root":
            raise SystemExit("Pass --service-user with the non-root account that should run the daemon")
        install(args.service_user)
    else:
        remove()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
