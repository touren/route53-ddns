#!/usr/bin/env python3
"""Configuration-driven Route 53 dynamic DNS updater for macOS."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import http.client
import ipaddress
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import signal
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


LOG = logging.getLogger("route53_ddns")
APP_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = APP_DIR / "config.json"
HTTP_TIMEOUT = 8
NETWORK_GUARD_TIMEOUT = 3
AWS_TIMEOUT = 10
MAX_RETRIES = 3
STOP = False


class ConfigError(ValueError):
    pass


class UpdateError(RuntimeError):
    pass


class HomeNetworkMismatch(UpdateError):
    pass


class PrivateRotatingFileHandler(RotatingFileHandler):
    def _open(self):
        stream = super()._open()
        os.chmod(self.baseFilename, 0o600)
        return stream


@dataclass(frozen=True)
class Target:
    name: str
    zone_id: str
    ttl: int


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def log_event(event: str, **fields: Any) -> None:
    LOG.info(json.dumps({"time": now(), "event": event, **fields}, sort_keys=True))


def _unknown_fields(obj: dict[str, Any], allowed: set[str], where: str) -> None:
    extra = set(obj) - allowed
    if extra:
        raise ConfigError(f"unknown {where} field(s): {', '.join(sorted(extra))}")


def _positive_int(value: Any, field: str, min_value: int, max_value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not min_value <= value <= max_value:
        raise ConfigError(f"{field} must be an integer from {min_value} to {max_value}")
    return value


def _valid_fqdn(value: Any) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ConfigError("target name must be a non-empty FQDN")
    if value.endswith(".."):
        raise ConfigError(f"invalid fully-qualified DNS name: {value!r}")
    name = (value[:-1] if value.endswith(".") else value).lower()
    if len(name) > 253 or "." not in name:
        raise ConfigError(f"invalid fully-qualified DNS name: {value!r}")
    labels = name.split(".")
    if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
        raise ConfigError(f"invalid fully-qualified DNS name: {value!r}")
    return name + "."


def load_config(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"cannot read configuration {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError("configuration root must be a JSON object")
    _unknown_fields(raw, {"poll_interval_seconds", "ip_check_urls", "aws_credentials", "notifications", "targets", "live_updates", "state_file", "failure_threshold", "network_guard"}, "configuration")
    interval = _positive_int(raw.get("poll_interval_seconds", 300), "poll_interval_seconds", 30, 86400)
    threshold = _positive_int(raw.get("failure_threshold", 3), "failure_threshold", 1, 100)
    live = raw.get("live_updates", False)
    if not isinstance(live, bool):
        raise ConfigError("live_updates must be a boolean")
    network_guard = raw.get("network_guard", {"enabled": False, "allowed_gateways": []})
    if not isinstance(network_guard, dict):
        raise ConfigError("network_guard must be an object")
    _unknown_fields(network_guard, {"enabled", "allowed_gateways"}, "network_guard")
    guard_enabled = network_guard.get("enabled", False)
    if not isinstance(guard_enabled, bool):
        raise ConfigError("network_guard.enabled must be a boolean")
    gateways_raw = network_guard.get("allowed_gateways", [])
    if not isinstance(gateways_raw, list):
        raise ConfigError("network_guard.allowed_gateways must be a list")
    allowed_gateways: list[dict[str, str]] = []
    for index, gateway in enumerate(gateways_raw):
        where = f"network_guard.allowed_gateways[{index}]"
        if not isinstance(gateway, dict):
            raise ConfigError(f"{where} must be an object")
        _unknown_fields(gateway, {"ipv4", "mac", "https_certificate_sha256"}, where)
        try:
            address = ipaddress.IPv4Address(gateway.get("ipv4", ""))
        except ipaddress.AddressValueError as exc:
            raise ConfigError(f"{where}.ipv4 must be a valid IPv4 address") from exc
        mac = gateway.get("mac")
        if mac is not None and (not isinstance(mac, str) or not re.fullmatch(r"(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)):
            raise ConfigError(f"{where}.mac must be a six-octet MAC address")
        cert_sha256 = gateway.get("https_certificate_sha256")
        if cert_sha256 is not None and (not isinstance(cert_sha256, str) or not re.fullmatch(r"(?i)[0-9a-f]{64}", cert_sha256)):
            raise ConfigError(f"{where}.https_certificate_sha256 must be a 64-character SHA-256 hex fingerprint")
        if mac is None and cert_sha256 is None:
            raise ConfigError(f"{where} must contain mac and/or an HTTPS certificate fingerprint")
        allowed = {"ipv4": str(address)}
        if mac is not None:
            allowed["mac"] = mac.lower()
        if cert_sha256 is not None:
            allowed["https_certificate_sha256"] = cert_sha256.lower()
        allowed_gateways.append(allowed)
    if guard_enabled and not allowed_gateways:
        raise ConfigError("network_guard.allowed_gateways must not be empty when enabled")
    if live and not guard_enabled:
        raise ConfigError("live_updates requires an enabled home network_guard")
    network_guard = {"enabled": guard_enabled, "allowed_gateways": allowed_gateways}
    urls = raw.get("ip_check_urls", [])
    if not isinstance(urls, list) or len(urls) < 2:
        raise ConfigError("ip_check_urls must contain at least two HTTPS URLs")
    for url in urls:
        try:
            parsed_url = urllib.parse.urlparse(url) if isinstance(url, str) else None
            valid_url = bool(parsed_url and parsed_url.scheme == "https" and parsed_url.hostname and not parsed_url.username and not parsed_url.password)
        except ValueError:
            valid_url = False
        if not valid_url:
            raise ConfigError("each ip_check_urls entry must be a valid HTTPS URL without embedded credentials")
    if len(set(urls)) != len(urls):
        raise ConfigError("ip_check_urls must be unique")
    aws = raw.get("aws_credentials")
    if not isinstance(aws, dict):
        raise ConfigError("aws_credentials must be an object")
    _unknown_fields(aws, {"provider", "service", "access_key_id_account", "secret_access_key_account", "keychain_path", "reader_path"}, "aws_credentials")
    if aws.get("provider") != "macos-keychain":
        raise ConfigError("aws_credentials.provider must be 'macos-keychain'")
    for key in ("service", "access_key_id_account", "secret_access_key_account", "keychain_path", "reader_path"):
        if not isinstance(aws.get(key), str) or not aws[key]:
            raise ConfigError(f"aws_credentials.{key} is required")
    for key in ("keychain_path", "reader_path"):
        if not Path(aws[key]).is_absolute():
            raise ConfigError(f"aws_credentials.{key} must be an absolute path")
    targets_raw = raw.get("targets")
    if not isinstance(targets_raw, list) or not targets_raw:
        raise ConfigError("targets must be a non-empty list")
    targets: list[Target] = []
    keys: set[tuple[str, str]] = set()
    for i, item in enumerate(targets_raw):
        where = f"targets[{i}]"
        if not isinstance(item, dict):
            raise ConfigError(f"{where} must be an object")
        _unknown_fields(item, {"name", "hosted_zone_id", "type", "ttl"}, where)
        name = _valid_fqdn(item.get("name"))
        zone = item.get("hosted_zone_id")
        if not isinstance(zone, str) or not re.fullmatch(r"(?:/hostedzone/)?Z[A-Z0-9]+", zone):
            raise ConfigError(f"{where}.hosted_zone_id must be an explicit Route 53 hosted-zone ID")
        zone = zone.removeprefix("/hostedzone/")
        if item.get("type") != "A":
            raise ConfigError(f"{where}.type must be 'A' in this version")
        ttl = _positive_int(item.get("ttl", 60), f"{where}.ttl", 1, 2147483647)
        key = (zone, name)
        if key in keys:
            raise ConfigError(f"duplicate target {name} in hosted zone {zone}")
        keys.add(key)
        targets.append(Target(name, zone, ttl))
    notices = raw.get("notifications", {"enabled": False})
    if not isinstance(notices, dict):
        raise ConfigError("notifications must be an object")
    _unknown_fields(notices, {"provider", "enabled", "server_url", "topic", "auth_token_service", "auth_token_account", "auth_token_keychain_path"}, "notifications")
    if not isinstance(notices.get("enabled", False), bool):
        raise ConfigError("notifications.enabled must be a boolean")
    notices.setdefault("enabled", False)
    if notices["enabled"]:
        if notices.get("provider") != "ntfy":
            raise ConfigError("notifications.provider must be 'ntfy'")
        server = notices.get("server_url")
        try:
            parsed = urllib.parse.urlparse(server) if isinstance(server, str) else None
            valid_server = bool(parsed and parsed.scheme == "https" and parsed.hostname and not parsed.username and not parsed.password)
        except ValueError:
            valid_server = False
        if not valid_server:
            raise ConfigError("notifications.server_url must be an HTTPS URL")
        topic = notices.get("topic")
        if not isinstance(topic, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", topic):
            raise ConfigError("notifications.topic must contain 1-128 letters, digits, underscores, or hyphens")
        if bool(notices.get("auth_token_service")) != bool(notices.get("auth_token_account")):
            raise ConfigError("set both ntfy Keychain token reference fields or neither")
        token_keychain = notices.get("auth_token_keychain_path", aws["keychain_path"])
        if not isinstance(token_keychain, str) or not Path(token_keychain).is_absolute():
            raise ConfigError("notifications.auth_token_keychain_path must be an absolute path")
    state_value = raw.get("state_file", ".local/state.json")
    if not isinstance(state_value, str) or not state_value:
        raise ConfigError("state_file must be a non-empty path string")
    state = Path(state_value).expanduser()
    if not state.is_absolute():
        state = path.resolve().parent / state
    return {"interval": interval, "failure_threshold": threshold, "live": live, "urls": urls, "aws": aws, "targets": targets, "notifications": notices, "state_file": state, "network_guard": network_guard}


def verify_home_network(network_guard: dict[str, Any]) -> None:
    if not network_guard.get("enabled", False):
        return
    try:
        route = subprocess.run(["/sbin/route", "-n", "get", "default"], capture_output=True, text=True, timeout=3, check=True)
        gateway_match = re.search(r"^\s*gateway:\s*(\S+)", route.stdout, re.MULTILINE)
        interface_match = re.search(r"^\s*interface:\s*(\S+)", route.stdout, re.MULTILINE)
        if not gateway_match or not interface_match:
            raise HomeNetworkMismatch("home network could not be verified")
        gateway_ip = str(ipaddress.IPv4Address(gateway_match.group(1)))
        interface = interface_match.group(1)
        # Probe once to refresh the neighbor cache; a failed ICMP reply is okay
        # if ARP still resolves the local gateway.
        subprocess.run(["/sbin/ping", "-n", "-c", "1", "-W", "1000", gateway_ip], capture_output=True, text=True, timeout=2, check=False)
        arp = subprocess.run(["/usr/sbin/arp", "-an"], capture_output=True, text=True, timeout=3, check=True)
    except HomeNetworkMismatch:
        raise
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise HomeNetworkMismatch("home network could not be verified") from exc
    mac_match = None
    for line in arp.stdout.splitlines():
        match = re.search(r"\(([^)]+)\) at ((?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}) on (\S+)", line)
        if match and match.group(1) == gateway_ip and match.group(3) == interface:
            mac_match = match.group(2).lower()
            break
    expected_gateways = [item for item in network_guard["allowed_gateways"] if item["ipv4"] == gateway_ip]
    for expected in expected_gateways:
        if mac_match is not None and expected.get("mac") == mac_match:
            return
    # If ARP resolved a MAC and this gateway has a configured MAC pin, a
    # mismatch is authoritative; do not let the HTTPS fallback override it.
    if mac_match is not None and any("mac" in expected for expected in expected_gateways):
        raise HomeNetworkMismatch("home gateway MAC does not match its configured fingerprint")
    for expected in expected_gateways:
        if "https_certificate_sha256" not in expected:
            continue
        try:
            cert_sha256 = gateway_https_fingerprint(gateway_ip)
        except HomeNetworkMismatch:
            continue
        if cert_sha256 == expected["https_certificate_sha256"]:
            return
    if not expected_gateways:
        raise HomeNetworkMismatch("this Mac is not connected through a configured home gateway")
    if mac_match is None:
        raise HomeNetworkMismatch("home gateway could not be verified by ARP or its configured HTTPS fingerprint")
    raise HomeNetworkMismatch("this Mac is not connected through a configured home gateway")


def gateway_https_fingerprint(gateway_ip: str) -> str:
    """Read the gateway's TLS certificate fingerprint for pin comparison."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Some routers use self-generated certificates. Authenticate the peer with
    # the exact configured SHA-256 pin instead of a public CA or hostname.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    connection = http.client.HTTPSConnection(gateway_ip, timeout=NETWORK_GUARD_TIMEOUT, context=context)
    try:
        connection.connect()
        if connection.sock is None:
            raise HomeNetworkMismatch("gateway HTTPS identity could not be verified")
        cert = connection.sock.getpeercert(binary_form=True)
        if not cert:
            raise HomeNetworkMismatch("gateway HTTPS identity could not be verified")
        cert_sha256 = hashlib.sha256(cert).hexdigest()
        return cert_sha256
    except HomeNetworkMismatch:
        raise
    except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
        raise HomeNetworkMismatch("gateway HTTPS identity could not be verified") from exc
    finally:
        connection.close()


def keychain_password(service: str, account: str, keychain_path: str, reader_path: str) -> str:
    if sys.platform != "darwin":
        raise UpdateError("macOS Keychain credentials are available only on macOS")
    command = [reader_path, service, account, keychain_path]
    try:
        result = subprocess.run(command, check=True, capture_output=True, timeout=10)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise UpdateError(f"could not read required Keychain item {service}/{account}") from exc
    try:
        value = result.stdout.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError as exc:
        raise UpdateError(f"Keychain item {service}/{account} is not UTF-8 text") from exc
    if not value:
        raise UpdateError(f"Keychain item {service}/{account} is empty")
    return value


def detect_ipv4(urls: list[str]) -> str:
    observed: list[str] = []
    for url in urls:
        req = urllib.request.Request(url, headers={"User-Agent": "route53-ddns/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as response:
                text = response.read(128).decode("ascii").strip()
        except (OSError, UnicodeError, urllib.error.URLError) as exc:
            raise UpdateError(f"public IP endpoint failed: {urllib.parse.urlparse(url).hostname}") from exc
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise UpdateError(f"public IP endpoint returned malformed address: {urllib.parse.urlparse(url).hostname}") from exc
        if not isinstance(address, ipaddress.IPv4Address) or not address.is_global:
            raise UpdateError(f"public IP endpoint returned a non-global IPv4 address: {urllib.parse.urlparse(url).hostname}")
        observed.append(str(address))
    if len(set(observed)) != 1:
        raise UpdateError("public IP endpoints disagree")
    return observed[0]


def aws_client(config: dict[str, Any]):
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise UpdateError("boto3 is required; install dependencies from requirements.txt") from exc
    aws = config["aws"]
    key_id = keychain_password(aws["service"], aws["access_key_id_account"], aws["keychain_path"], aws["reader_path"])
    secret = keychain_password(aws["service"], aws["secret_access_key_account"], aws["keychain_path"], aws["reader_path"])
    session = boto3.Session(aws_access_key_id=key_id, aws_secret_access_key=secret)
    return session.client("route53", region_name="us-east-1", config=Config(connect_timeout=AWS_TIMEOUT, read_timeout=AWS_TIMEOUT, retries={"max_attempts": 4, "mode": "standard"}))


def list_exact_record(client: Any, target: Target) -> dict[str, Any] | None:
    try:
        cname_check = client.list_resource_record_sets(HostedZoneId=target.zone_id, StartRecordName=target.name, StartRecordType="CNAME", MaxItems="1")
        cname_rows = cname_check.get("ResourceRecordSets", [])
        if cname_rows and cname_rows[0].get("Name", "").lower() == target.name.lower() and cname_rows[0].get("Type") == "CNAME":
            raise UpdateError(f"{target.name} already has a CNAME record; refusing to add an A record")
        response = client.list_resource_record_sets(HostedZoneId=target.zone_id, StartRecordName=target.name, StartRecordType="A", MaxItems="1")
    except UpdateError:
        raise
    except Exception as exc:
        raise UpdateError(f"Route 53 read failed for {target.name} in zone {target.zone_id}: {type(exc).__name__}") from exc
    rows = response.get("ResourceRecordSets", [])
    if not rows or rows[0].get("Name", "").lower() != target.name.lower() or rows[0].get("Type") != "A":
        return None
    row = rows[0]
    supported_fields = {"Name", "Type", "TTL", "ResourceRecords"}
    if set(row) - supported_fields:
        raise UpdateError(f"{target.name} is not a simple A record; refusing to modify it")
    return row


def record_ips(row: dict[str, Any] | None) -> list[str]:
    if row is None:
        return []
    if row.get("TTL") is None or not isinstance(row.get("ResourceRecords"), list):
        raise UpdateError("existing record is not a standard simple A record; refusing to modify it")
    try:
        return [str(ipaddress.IPv4Address(item["Value"])) for item in row["ResourceRecords"]]
    except (ValueError, KeyError, TypeError) as exc:
        raise UpdateError("existing A record contains invalid data; refusing to modify it") from exc


def get_public_zone_nameservers(client: Any, target: Target) -> tuple[str, list[str]]:
    try:
        response = client.get_hosted_zone(Id=target.zone_id)
        zone = response["HostedZone"]
    except Exception as exc:
        raise UpdateError(f"could not verify hosted zone {target.zone_id}: {type(exc).__name__}") from exc
    if zone.get("Config", {}).get("PrivateZone", False):
        raise UpdateError(f"hosted zone {target.zone_id} is private; only public zones are supported")
    zone_name = _valid_fqdn(zone.get("Name"))
    target_suffix = target.name.lower()
    if target_suffix != zone_name and not target_suffix.endswith("." + zone_name):
        raise UpdateError(f"target {target.name} is outside hosted zone {zone_name}")
    nameservers = response.get("DelegationSet", {}).get("NameServers", [])
    if not nameservers:
        raise UpdateError(f"hosted zone {target.zone_id} has no authoritative name servers")
    return zone_name, nameservers


def ensure_target_in_zone(target: Target, zone_name: str) -> None:
    if target.name.lower() != zone_name.lower() and not target.name.lower().endswith("." + zone_name.lower()):
        raise UpdateError(f"target {target.name} is outside hosted zone {zone_name}")


def resolve_nameserver_address(resolver: Any, server: str) -> str:
    import dns.resolver
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(server, record_type, lifetime=HTTP_TIMEOUT)
        except dns.resolver.NoAnswer:
            continue
        addresses = [str(record) for record in answer]
        if addresses:
            return addresses[0]
    raise UpdateError(f"authoritative nameserver has no address record: {server}")


def verify_dns(target: Target, desired: str, nameservers: list[str]) -> bool:
    try:
        import dns.flags
        import dns.message
        import dns.query
        import dns.rcode
        import dns.rdatatype
        import dns.name
        import dns.resolver
    except ImportError as exc:
        raise UpdateError("dnspython is required for DNS verification; install requirements.txt") from exc
    try:
        if not nameservers:
            raise UpdateError("hosted zone has no authoritative name servers")
        resolver = dns.resolver.Resolver()
        for server in nameservers:
            address = resolve_nameserver_address(resolver, server)
            query = dns.message.make_query(target.name, "A")
            query.flags &= ~dns.flags.RD
            response = dns.query.udp(query, address, timeout=HTTP_TIMEOUT)
            if response.flags & dns.flags.TC:
                response = dns.query.tcp(query, address, timeout=HTTP_TIMEOUT)
            if response.rcode() != dns.rcode.NOERROR or not response.flags & dns.flags.AA:
                raise UpdateError(f"authoritative DNS verification failed for {target.name}")
            answers = {str(record) for rrset in response.answer if rrset.rdtype == dns.rdatatype.A for record in rrset}
            if desired not in answers:
                raise UpdateError(f"authoritative DNS answer for {target.name} does not contain the updated address")
        return True
    except UpdateError:
        raise
    except Exception as exc:
        raise UpdateError(f"authoritative DNS verification failed for {target.name}: {type(exc).__name__}") from exc


def reconcile(config: dict[str, Any], address: str, live: bool) -> tuple[list[dict[str, Any]], bool]:
    results: list[dict[str, Any]] = []
    try:
        client = aws_client(config)
    except Exception as exc:
        return ([{"name": t.name, "status": "failed", "error": str(exc)} for t in config["targets"]], False)
    zones: dict[str, tuple[str, list[str]]] = {}
    for target in config["targets"]:
        item: dict[str, Any] = {"name": target.name, "zone_id": target.zone_id}
        try:
            if target.zone_id not in zones:
                zones[target.zone_id] = get_public_zone_nameservers(client, target)
            zone_name, nameservers = zones[target.zone_id]
            ensure_target_in_zone(target, zone_name)
            current = list_exact_record(client, target)
            old_ips = record_ips(current)
            item["old_ips"] = old_ips
            item["new_ip"] = address
            if old_ips == [address] and current is not None and current.get("TTL") == target.ttl:
                if live:
                    verify_dns(target, address, nameservers)
                item["status"] = "unchanged"
                results.append(item)
                continue
            item["status"] = "would_update" if not live else "pending"
            if live:
                change = client.change_resource_record_sets(HostedZoneId=target.zone_id, ChangeBatch={"Comment": "Home Route 53 DDNS update", "Changes": [{"Action": "UPSERT", "ResourceRecordSet": {"Name": target.name, "Type": "A", "TTL": target.ttl, "ResourceRecords": [{"Value": address}]}}]})
                change_id = change["ChangeInfo"]["Id"]
                item["change_id"] = change_id
                for attempt in range(MAX_RETRIES):
                    try:
                        client.get_waiter("resource_record_sets_changed").wait(Id=change_id, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
                        break
                    except Exception:
                        if attempt == MAX_RETRIES - 1:
                            raise
                        time.sleep(2 ** attempt)
                if not verify_dns(target, address, nameservers):
                    raise UpdateError("DNS answer did not contain the updated address")
                item["status"] = "updated"
            else:
                item["status"] = "dry_run"
        except Exception as exc:
            item["status"] = "failed"
            item["error"] = str(exc)
        results.append(item)
    successful = all(item["status"] in {"unchanged", "would_update", "dry_run", "updated"} for item in results)
    return results, successful


def read_state(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(value, dict):
            return value
        log_event("state_invalid", error="state root is not an object")
        return {}
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        log_event("state_read_failed", error=type(exc).__name__)
        return {}


def write_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temp, 0o600)
    temp.replace(path)


def send_notification(config: dict[str, Any], title: str, message: str, priority: str = "default") -> bool:
    settings = config["notifications"]
    if not settings.get("enabled"):
        return True
    url = settings["server_url"].rstrip("/") + "/" + urllib.parse.quote(settings["topic"], safe="")
    headers = {"Title": title, "Priority": priority, "Tags": "warning" if priority == "high" else "white_check_mark"}
    if settings.get("auth_token_account"):
        try:
            token_path = settings.get("auth_token_keychain_path", config.get("aws", {}).get("keychain_path"))
            token = keychain_password(settings["auth_token_service"], settings["auth_token_account"], token_path, config["aws"]["reader_path"])
        except UpdateError as exc:
            log_event("notification_failed", error=str(exc))
            return False
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, data=message.encode("utf-8"), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as response:
            response.read(256)
        return True
    except Exception as exc:
        log_event("notification_failed", error=type(exc).__name__)
        return False


def update_state_and_alert(config: dict[str, Any], ok: bool, results: list[dict[str, Any]], address: str | None, dry_run: bool) -> dict[str, Any]:
    path: Path = config["state_file"]
    old = read_state(path)
    try:
        previous_failures = int(old.get("consecutive_failures", 0))
        if previous_failures < 0 or not isinstance(old.get("incident_active", False), bool):
            raise ValueError("invalid incident state")
    except (TypeError, ValueError):
        log_event("state_invalid", error="invalid failure count or incident flag")
        previous_failures = 0
        old = {}
    count = 0 if ok else previous_failures + 1
    incident = bool(old.get("incident_active", False))
    summary = {"time": now(), "status": "success" if ok else "failed", "detected_ip": address, "dry_run": dry_run, "results": results, "consecutive_failures": count, "incident_active": incident}
    notices = config["notifications"]
    if not ok and count >= config["failure_threshold"] and not incident:
        failures = [f"{r.get('name', 'cycle')}: {r.get('error', r.get('status'))}" for r in results if r.get("status") == "failed"]
        send_notification(config, "Route 53 DDNS update failing", "Consecutive failed cycles: " + str(count) + "\n" + "\n".join(failures), "high")
        summary["incident_active"] = True
    elif ok and incident:
        send_notification(config, "Route 53 DDNS recovered", "A DDNS cycle completed successfully. Current IPv4: " + str(address or "unknown"))
        summary["incident_active"] = False
    write_state(path, summary)
    return summary


def pause_for_home_network(config: dict[str, Any], live: bool) -> dict[str, Any]:
    previous = read_state(config["state_file"])
    try:
        failures = max(0, int(previous.get("consecutive_failures", 0)))
    except (TypeError, ValueError):
        failures = 0
    incident = previous.get("incident_active", False)
    if not isinstance(incident, bool):
        incident = False
    summary = {
        "time": now(),
        "status": "paused",
        "reason": "home_network_unverified",
        "detected_ip": None,
        "dry_run": not live,
        "results": [{"name": target.name, "status": "skipped", "reason": "home_network_unverified"} for target in config["targets"]],
        "consecutive_failures": failures,
        "incident_active": incident,
    }
    write_state(config["state_file"], summary)
    log_event("cycle_skipped", reason="home_network_unverified", dry_run=not live)
    return summary


def run_cycle(config: dict[str, Any], live: bool) -> dict[str, Any]:
    if live and not config.get("network_guard", {}).get("enabled", False):
        raise ConfigError("live updates require an enabled home network_guard")
    lock_path = config["state_file"].with_suffix(".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log_event("cycle_skipped", reason="another cycle is already running")
            return {"status": "skipped", "reason": "another cycle is already running"}
        address: str | None = None
        results: list[dict[str, Any]]
        try:
            verify_home_network(config.get("network_guard", {"enabled": False}))
            address = detect_ipv4(config["urls"])
            results, ok = reconcile(config, address, live)
        except HomeNetworkMismatch:
            return pause_for_home_network(config, live)
        except Exception as exc:
            results, ok = ([{"status": "failed", "error": str(exc)}], False)
        summary = update_state_and_alert(config, ok, results, address, not live)
        log_event("cycle_complete", status=summary["status"], detected_ip=address, dry_run=not live, results=results)
        return summary


def do_check(config: dict[str, Any]) -> int:
    try:
        verify_home_network(config.get("network_guard", {"enabled": False}))
    except HomeNetworkMismatch:
        print(json.dumps({"status": "paused", "reason": "home_network_unverified", "targets": [target.name for target in config["targets"]]}, indent=2))
        return 1
    address = detect_ipv4(config["urls"])
    results, ok = reconcile(config, address, False)
    print(json.dumps({"detected_ip": address, "targets": results}, indent=2))
    return 0 if ok else 1


def do_status(config: dict[str, Any]) -> int:
    state = read_state(config["state_file"])
    if not state:
        print(json.dumps({"status": "no recorded cycle", "targets": [t.name for t in config["targets"]]}, indent=2))
        return 0
    print(json.dumps({"targets": [t.name for t in config["targets"]], "last_cycle": state}, indent=2))
    return 0


def daemon(config_path: Path, config: dict[str, Any]) -> int:
    global STOP
    def stop(_signum: int, _frame: Any) -> None:
        global STOP
        STOP = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    current = config
    while not STOP:
        try:
            current = load_config(config_path)
        except ConfigError as exc:
            log_event("configuration_reload_failed", error=str(exc))
            current = {**current, "live": False}
        run_cycle(current, current["live"])
        for _ in range(current["interval"]):
            if STOP:
                break
            time.sleep(1)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Update configured Route 53 A records when the public IPv4 changes")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate-config")
    sub.add_parser("check")
    run = sub.add_parser("run")
    run.add_argument("--live", action="store_true", help="allow Route 53 UPSERTs (otherwise dry-run)")
    sub.add_parser("status")
    sub.add_parser("daemon")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except (ConfigError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.command == "validate-config":
        print(f"Configuration valid: {len(config['targets'])} target(s); live_updates={config['live']}")
        return 0
    log_path = config["state_file"].parent / "logs" / "daemon.log"
    log_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(log_path.parent, 0o700)
    handler = PrivateRotatingFileHandler(log_path, maxBytes=1_000_000, backupCount=5, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    try:
        if args.command == "check":
            return do_check(config)
        if args.command == "run":
            # A one-shot CLI run is always dry-run unless the operator opts in
            # explicitly. The long-running daemon uses config["live"].
            live = bool(args.live)
            summary = run_cycle(config, live)
            print(json.dumps(summary, indent=2))
            return 0 if summary["status"] == "success" else 1
        if args.command == "status":
            return do_status(config)
        if args.command == "daemon":
            return daemon(args.config, config)
    except (ConfigError, UpdateError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
