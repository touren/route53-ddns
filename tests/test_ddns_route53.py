import json
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, call, patch

import ddns_route53 as ddns
from generate_iam_policy import build_policy


def config_for(*targets):
    return {
        "urls": ["https://ip-a.example", "https://ip-b.example"],
        "aws": {"provider": "macos-keychain", "service": "svc", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/Library/Application Support/Route53DDNS/keychain-reader"},
        "targets": list(targets),
        "notifications": {"enabled": False},
        "state_file": Path("/tmp/route53-ddns-tests/state.json"),
        "failure_threshold": 3,
    }


class ConfigTests(unittest.TestCase):
    def test_default_config_and_relative_state_use_application_directory(self):
        self.assertEqual(ddns.DEFAULT_CONFIG, Path(ddns.__file__).resolve().parent / "config.json")
        raw = {
            "aws_credentials": {"provider": "macos-keychain", "service": "svc", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/helper"},
            "ip_check_urls": ["https://one.example", "https://two.example"],
            "targets": [{"name": "example.com", "hosted_zone_id": "Z123EXAMPLE", "type": "A"}],
            "state_file": "./.local/state.json",
        }
        with tempfile.TemporaryDirectory() as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps(raw), encoding="utf-8")
            loaded = ddns.load_config(config_path)
        self.assertEqual(loaded["state_file"], Path(directory).resolve() / ".local/state.json")

    def test_validates_targets_and_normalizes_names(self):
        raw = {
            "aws_credentials": {"provider": "macos-keychain", "service": "svc", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/Library/Application Support/Route53DDNS/keychain-reader"},
            "ip_check_urls": ["https://one.example", "https://two.example"],
            "targets": [{"name": "Example.COM", "hosted_zone_id": "Z123EXAMPLE", "type": "A"}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            loaded = ddns.load_config(path)
        self.assertEqual(loaded["targets"][0].name, "example.com.")
        self.assertFalse(loaded["live"])

    def test_rejects_duplicate_names_in_zone(self):
        raw = {
            "aws_credentials": {"provider": "macos-keychain", "service": "svc", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/Library/Application Support/Route53DDNS/keychain-reader"},
            "ip_check_urls": ["https://one.example", "https://two.example"],
            "targets": [
                {"name": "example.com", "hosted_zone_id": "Z123", "type": "A"},
                {"name": "EXAMPLE.com.", "hosted_zone_id": "Z123", "type": "A"},
            ],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaisesRegex(ddns.ConfigError, "duplicate target"):
                ddns.load_config(path)

    def test_live_updates_require_home_network_guard(self):
        raw = {
            "live_updates": True,
            "aws_credentials": {"provider": "macos-keychain", "service": "svc", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/helper"},
            "ip_check_urls": ["https://one.example", "https://two.example"],
            "targets": [{"name": "example.com", "hosted_zone_id": "Z123", "type": "A"}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaisesRegex(ddns.ConfigError, "requires an enabled home network_guard"):
                ddns.load_config(path)

    def test_accepts_https_gateway_fingerprint_without_mac(self):
        raw = {
            "live_updates": True,
            "network_guard": {"enabled": True, "allowed_gateways": [{
                "ipv4": "192.168.1.1",
                "https_certificate_sha256": "A" * 64,
            }]},
            "aws_credentials": {"provider": "macos-keychain", "service": "svc", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/helper"},
            "ip_check_urls": ["https://one.example", "https://two.example"],
            "targets": [{"name": "example.com", "hosted_zone_id": "Z123", "type": "A"}],
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            loaded = ddns.load_config(path)
        gateway = loaded["network_guard"]["allowed_gateways"][0]
        self.assertNotIn("mac", gateway)
        self.assertEqual(gateway["https_certificate_sha256"], "a" * 64)

    def test_rejects_invalid_https_gateway_fingerprint(self):
        raw = {
            "aws_credentials": {"provider": "macos-keychain", "service": "svc", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/helper"},
            "ip_check_urls": ["https://one.example", "https://two.example"],
            "targets": [{"name": "example.com", "hosted_zone_id": "Z123", "type": "A"}],
            "network_guard": {"enabled": True, "allowed_gateways": [{
                "ipv4": "192.168.1.1",
                "https_certificate_sha256": "g" * 64,
            }]},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            with self.assertRaisesRegex(ddns.ConfigError, "64-character SHA-256"):
                ddns.load_config(path)


class HomeNetworkGuardTests(unittest.TestCase):
    def test_matches_default_gateway_ip_mac_and_interface(self):
        outputs = [
            "gateway: 192.168.1.1\ninterface: en0\n",
            "",
            "? (192.168.1.1) at 02:00:00:00:00:01 on en0 ifscope [ethernet]\n",
        ]
        with patch("ddns_route53.subprocess.run", side_effect=[MagicMock(stdout=value) for value in outputs]) as run:
            ddns.verify_home_network({"enabled": True, "allowed_gateways": [{"ipv4": "192.168.1.1", "mac": "02:00:00:00:00:01"}]})
        self.assertEqual(run.call_count, 3)

    def test_uses_pinned_gateway_certificate_when_arp_has_no_entry(self):
        outputs = [
            "gateway: 192.168.1.1\ninterface: en0\n",
            "",
            "",
        ]
        expected = {
            "ipv4": "192.168.1.1",
            "mac": "02:00:00:00:00:01",
            "https_certificate_sha256": "a" * 64,
        }
        with patch("ddns_route53.subprocess.run", side_effect=[MagicMock(stdout=value) for value in outputs]), \
                patch("ddns_route53.gateway_https_fingerprint", return_value="a" * 64) as identify:
            ddns.verify_home_network({"enabled": True, "allowed_gateways": [expected]})
        identify.assert_called_once_with("192.168.1.1")

    def test_rejects_mismatched_arp_mac_without_https_fallback(self):
        outputs = [
            "gateway: 192.168.1.1\ninterface: en0\n",
            "",
            "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]\n",
        ]
        expected = {
            "ipv4": "192.168.1.1",
            "mac": "02:00:00:00:00:01",
            "https_certificate_sha256": "a" * 64,
        }
        with patch("ddns_route53.subprocess.run", side_effect=[MagicMock(stdout=value) for value in outputs]), \
                patch("ddns_route53.gateway_https_fingerprint", return_value="a" * 64) as identify:
            with self.assertRaisesRegex(ddns.HomeNetworkMismatch, "MAC does not match"):
                ddns.verify_home_network({"enabled": True, "allowed_gateways": [expected]})
        identify.assert_not_called()

    def test_rejects_gateway_with_wrong_certificate_pin(self):
        outputs = [
            "gateway: 192.168.1.1\ninterface: en0\n",
            "",
            "",
        ]
        expected = {
            "ipv4": "192.168.1.1",
            "https_certificate_sha256": "a" * 64,
        }
        with patch("ddns_route53.subprocess.run", side_effect=[MagicMock(stdout=value) for value in outputs]), \
                patch("ddns_route53.gateway_https_fingerprint", return_value="b" * 64):
            with self.assertRaises(ddns.HomeNetworkMismatch):
                ddns.verify_home_network({"enabled": True, "allowed_gateways": [expected]})

    def test_rejects_gateway_with_unrecognized_fingerprint(self):
        outputs = [
            "gateway: 192.168.1.1\ninterface: en0\n",
            "",
            "? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]\n",
        ]
        with patch("ddns_route53.subprocess.run", side_effect=[MagicMock(stdout=value) for value in outputs]):
            with self.assertRaises(ddns.HomeNetworkMismatch):
                ddns.verify_home_network({"enabled": True, "allowed_gateways": [{"ipv4": "192.168.1.1", "mac": "02:00:00:00:00:01"}]})

    def test_offsite_cycle_skips_ip_detection_and_route53(self):
        with tempfile.TemporaryDirectory() as directory:
            config = config_for(ddns.Target("a.example.com.", "Z1", 60))
            config["state_file"] = Path(directory) / "state.json"
            config["network_guard"] = {"enabled": True, "allowed_gateways": [{"ipv4": "192.168.1.1", "mac": "02:00:00:00:00:01"}]}
            with patch("ddns_route53.verify_home_network", side_effect=ddns.HomeNetworkMismatch()), \
                    patch("ddns_route53.detect_ipv4") as detect_ip, patch("ddns_route53.reconcile") as reconcile:
                result = ddns.run_cycle(config, True)
        self.assertEqual(result["status"], "paused")
        self.assertEqual(result["reason"], "home_network_unverified")
        self.assertEqual(result["results"][0]["status"], "skipped")
        detect_ip.assert_not_called()
        reconcile.assert_not_called()

    @patch("ddns_route53.send_notification")
    @patch("ddns_route53.verify_home_network", side_effect=ddns.HomeNetworkMismatch())
    def test_paused_cycle_preserves_failure_incident_without_alerting(self, _verify, send_notification):
        with tempfile.TemporaryDirectory() as directory:
            config = config_for(ddns.Target("a.example.com.", "Z1", 60))
            config["state_file"] = Path(directory) / "state.json"
            config["network_guard"] = {"enabled": True, "allowed_gateways": [{"ipv4": "192.168.1.1", "mac": "02:00:00:00:00:01"}]}
            config["notifications"] = {"enabled": True}
            ddns.write_state(config["state_file"], {"consecutive_failures": 2, "incident_active": True})

            result = ddns.run_cycle(config, True)
            state = ddns.read_state(config["state_file"])

        self.assertEqual(result["status"], "paused")
        self.assertEqual(state["consecutive_failures"], 2)
        self.assertTrue(state["incident_active"])
        send_notification.assert_not_called()


class CliModeTests(unittest.TestCase):
    def _run_cli(self, extra_args):
        with tempfile.TemporaryDirectory() as directory:
            config = config_for(ddns.Target("a.example.com.", "Z1", 60))
            config.update({"live": True, "network_guard": {"enabled": True, "allowed_gateways": []}})
            config["state_file"] = Path(directory) / "state.json"
            with patch("ddns_route53.load_config", return_value=config), \
                    patch("ddns_route53.run_cycle", return_value={"status": "success"}) as run_cycle:
                result = ddns.main(["--config", str(Path(directory) / "config.json"), "run", *extra_args])
        self.assertEqual(result, 0)
        return run_cycle.call_args.args[1]

    def test_run_is_dry_run_even_when_daemon_config_is_live(self):
        self.assertFalse(self._run_cli([]))

    def test_run_live_requires_explicit_flag(self):
        self.assertTrue(self._run_cli(["--live"]))


class IpDetectionTests(unittest.TestCase):
    @patch("ddns_route53.urllib.request.urlopen")
    def test_requires_two_agreeing_global_ipv4_addresses(self, open_url):
        def response(value):
            item = MagicMock()
            item.__enter__.return_value.read.return_value = value.encode("ascii")
            return item
        open_url.side_effect = [response("8.8.8.8\n"), response("8.8.8.8\n")]
        self.assertEqual(ddns.detect_ipv4(["https://a", "https://b"]), "8.8.8.8")

    @patch("ddns_route53.urllib.request.urlopen")
    def test_rejects_endpoint_disagreement(self, open_url):
        def response(value):
            item = MagicMock()
            item.__enter__.return_value.read.return_value = value.encode("ascii")
            return item
        open_url.side_effect = [response("8.8.8.8"), response("1.1.1.1")]
        with self.assertRaisesRegex(ddns.UpdateError, "disagree"):
            ddns.detect_ipv4(["https://a", "https://b"])

    @patch("ddns_route53.urllib.request.urlopen")
    def test_rejects_private_ip(self, open_url):
        item = MagicMock()
        item.__enter__.return_value.read.return_value = b"192.168.1.1"
        open_url.return_value = item
        with self.assertRaisesRegex(ddns.UpdateError, "non-global"):
            ddns.detect_ipv4(["https://a", "https://b"])


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        self.existing = ddns.Target("same.example.com.", "Z1", 60)
        self.missing = ddns.Target("new.example.com.", "Z1", 60)
        self.client = MagicMock()
        self.client.list_resource_record_sets.side_effect = [
            {"ResourceRecordSets": [{"Name": "same.example.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "8.8.8.8"}]}]},
            {"ResourceRecordSets": [{"Name": "same.example.com.", "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "8.8.8.8"}]}]},
            {"ResourceRecordSets": []},
            {"ResourceRecordSets": []},
        ]
        self.client.get_hosted_zone.return_value = {
            "HostedZone": {"Name": "example.com.", "Config": {"PrivateZone": False}},
            "DelegationSet": {"NameServers": ["ns1.example.com"]},
        }
        waiter = self.client.get_waiter.return_value
        waiter.wait.return_value = None

    @patch("ddns_route53.aws_client")
    def test_dry_run_never_submits_changes(self, aws_client):
        aws_client.return_value = self.client
        results, ok = ddns.reconcile(config_for(self.existing, self.missing), "8.8.8.8", False)
        self.assertTrue(ok)
        self.assertEqual([r["status"] for r in results], ["unchanged", "dry_run"])
        self.client.change_resource_record_sets.assert_not_called()

    @patch("ddns_route53.verify_dns", return_value=True)
    @patch("ddns_route53.aws_client")
    def test_live_run_only_updates_the_changed_target(self, aws_client, verify_dns):
        aws_client.return_value = self.client
        self.client.change_resource_record_sets.return_value = {"ChangeInfo": {"Id": "/change/C123"}}
        results, ok = ddns.reconcile(config_for(self.existing, self.missing), "8.8.8.8", True)
        self.assertTrue(ok)
        self.assertEqual([r["status"] for r in results], ["unchanged", "updated"])
        self.client.change_resource_record_sets.assert_called_once()
        args = self.client.change_resource_record_sets.call_args.kwargs
        self.assertEqual(args["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]["Name"], "new.example.com.")
        self.assertEqual(verify_dns.call_args_list, [
            call(self.existing, "8.8.8.8", ["ns1.example.com"]),
            call(self.missing, "8.8.8.8", ["ns1.example.com"]),
        ])

    @patch("ddns_route53.verify_dns", return_value=True)
    @patch("ddns_route53.aws_client")
    def test_live_run_updates_ttl_even_when_ip_is_unchanged(self, aws_client, _verify_dns):
        aws_client.return_value = self.client
        self.client.list_resource_record_sets.side_effect = [
            {"ResourceRecordSets": []},
            {"ResourceRecordSets": [{"Name": "same.example.com.", "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "8.8.8.8"}]}]},
        ]
        self.client.change_resource_record_sets.return_value = {"ChangeInfo": {"Id": "/change/C456"}}

        results, ok = ddns.reconcile(config_for(self.existing), "8.8.8.8", True)

        self.assertTrue(ok)
        self.assertEqual(results[0]["status"], "updated")
        record = self.client.change_resource_record_sets.call_args.kwargs["ChangeBatch"]["Changes"][0]["ResourceRecordSet"]
        self.assertEqual(record["TTL"], 60)
        self.assertEqual(record["ResourceRecords"], [{"Value": "8.8.8.8"}])

    def test_refuses_private_zone_and_target_outside_zone(self):
        self.client.get_hosted_zone.return_value["HostedZone"]["Config"]["PrivateZone"] = True
        with self.assertRaisesRegex(ddns.UpdateError, "private"):
            ddns.get_public_zone_nameservers(self.client, self.existing)
        self.client.get_hosted_zone.return_value["HostedZone"]["Config"]["PrivateZone"] = False
        with self.assertRaisesRegex(ddns.UpdateError, "outside hosted zone"):
            ddns.get_public_zone_nameservers(self.client, ddns.Target("other.invalid.", "Z1", 60))

    @patch("ddns_route53.aws_client")
    def test_checks_every_target_even_when_zone_metadata_is_cached(self, aws_client):
        aws_client.return_value = self.client
        outside = ddns.Target("evil.invalid.", "Z1", 60)
        results, ok = ddns.reconcile(config_for(self.existing, outside), "8.8.8.8", False)
        self.assertFalse(ok)
        self.assertEqual(results[0]["status"], "unchanged")
        self.assertEqual(results[1]["status"], "failed")
        self.assertIn("outside hosted zone", results[1]["error"])
        self.assertEqual(self.client.list_resource_record_sets.call_count, 2)

    @patch("ddns_route53.aws_client")
    def test_reconciles_targets_in_multiple_zones_independently(self, aws_client):
        aws_client.return_value = self.client
        first = ddns.Target("one.example.com.", "Z1", 60)
        second = ddns.Target("two.example.net.", "Z2", 60)
        self.client.get_hosted_zone.side_effect = [
            {"HostedZone": {"Name": "example.com.", "Config": {"PrivateZone": False}}, "DelegationSet": {"NameServers": ["ns1.example.com"]}},
            {"HostedZone": {"Name": "example.net.", "Config": {"PrivateZone": False}}, "DelegationSet": {"NameServers": ["ns1.example.net"]}},
        ]
        self.client.list_resource_record_sets.side_effect = [
            {"ResourceRecordSets": []},
            {"ResourceRecordSets": [{"Name": first.name, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "8.8.8.8"}]}]},
            {"ResourceRecordSets": []},
            {"ResourceRecordSets": [{"Name": second.name, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "8.8.8.8"}]}]},
        ]

        results, ok = ddns.reconcile(config_for(first, second), "8.8.8.8", False)

        self.assertTrue(ok)
        self.assertEqual([item["status"] for item in results], ["unchanged", "unchanged"])
        self.assertEqual([call.kwargs["Id"] for call in self.client.get_hosted_zone.call_args_list], ["Z1", "Z2"])
        self.client.change_resource_record_sets.assert_not_called()

    @patch("ddns_route53.aws_client")
    def test_route53_read_denial_fails_closed_without_writes(self, aws_client):
        aws_client.return_value = self.client
        self.client.list_resource_record_sets.side_effect = RuntimeError("AccessDenied")

        results, ok = ddns.reconcile(config_for(self.missing), "8.8.8.8", True)

        self.assertFalse(ok)
        self.assertEqual(results[0]["status"], "failed")
        self.client.change_resource_record_sets.assert_not_called()

    def test_refuses_cname_and_health_checked_record_sets(self):
        self.client.list_resource_record_sets.side_effect = None
        self.client.list_resource_record_sets.return_value = {
            "ResourceRecordSets": [{"Name": "same.example.com.", "Type": "CNAME", "TTL": 60, "ResourceRecords": [{"Value": "alias.example.com."}]}]
        }
        with self.assertRaisesRegex(ddns.UpdateError, "CNAME"):
            ddns.list_exact_record(self.client, self.existing)
        self.client.list_resource_record_sets.reset_mock()
        self.client.list_resource_record_sets.side_effect = [
            {"ResourceRecordSets": []},
            {"ResourceRecordSets": [{"Name": "same.example.com.", "Type": "A", "TTL": 60, "HealthCheckId": "hc-123", "ResourceRecords": [{"Value": "8.8.8.8"}]}]},
        ]
        with self.assertRaisesRegex(ddns.UpdateError, "simple A record"):
            ddns.list_exact_record(self.client, self.existing)


@unittest.skipUnless(importlib.util.find_spec("dns"), "dnspython is required")
class AuthoritativeDnsTests(unittest.TestCase):
    def test_requires_updated_answer_from_each_authoritative_server(self):
        import dns.flags
        import dns.message
        import dns.rrset
        from unittest.mock import patch

        target = ddns.Target("vc.example.com.", "Z1", 60)
        response = dns.message.make_response(dns.message.make_query(target.name, "A"))
        response.flags |= dns.flags.AA
        response.answer.append(dns.rrset.from_text(target.name, 60, "IN", "A", "8.8.8.8"))
        with patch("dns.resolver.Resolver.resolve", return_value=["192.0.2.53"]), patch("dns.query.udp", return_value=response) as query:
            self.assertTrue(ddns.verify_dns(target, "8.8.8.8", ["ns1.example.com", "ns2.example.com"]))
        self.assertEqual(query.call_count, 2)
        self.assertEqual({item.args[1] for item in query.call_args_list}, {"192.0.2.53"})

    def test_refuses_non_authoritative_dns_response(self):
        import dns.message
        from unittest.mock import patch

        target = ddns.Target("vc.example.com.", "Z1", 60)
        response = dns.message.make_response(dns.message.make_query(target.name, "A"))
        with patch("dns.resolver.Resolver.resolve", return_value=["192.0.2.53"]), patch("dns.query.udp", return_value=response):
            with self.assertRaisesRegex(ddns.UpdateError, "authoritative"):
                ddns.verify_dns(target, "8.8.8.8", ["ns1.example.com"])


@unittest.skipUnless(importlib.util.find_spec("boto3"), "boto3 is required")
class AwsClientTests(unittest.TestCase):
    @patch("ddns_route53.keychain_password", side_effect=["AKIAEXAMPLE", "placeholder-secret"])
    def test_builds_route53_client_from_keychain_with_fixed_region(self, keychain_password):
        config = {"aws": {"service": "route53-ddns", "access_key_id_account": "id", "secret_access_key_account": "secret", "keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/Library/Application Support/Route53DDNS/keychain-reader"}}
        client = ddns.aws_client(config)
        self.assertEqual(client.meta.service_model.service_name, "route53")
        self.assertEqual(client.meta.region_name, "aws-global")
        self.assertEqual(client.meta.config.retries["mode"], "standard")
        self.assertGreaterEqual(client.meta.config.retries["total_max_attempts"], 4)
        self.assertEqual(keychain_password.call_count, 2)


class PolicyTests(unittest.TestCase):
    def test_policy_scopes_names_and_zone_per_target_zone(self):
        policy = build_policy(config_for(
            ddns.Target("one.example.com.", "Z1", 60),
            ddns.Target("two.example.net.", "Z2", 60),
        ))
        changes = [s for s in policy["Statement"] if s["Action"] == "route53:ChangeResourceRecordSets"]
        self.assertEqual(len(changes), 2)
        self.assertEqual(changes[0]["Resource"], "arn:aws:route53:::hostedzone/Z1")
        self.assertEqual(changes[0]["Condition"]["ForAllValues:StringEquals"]["route53:ChangeResourceRecordSetsNormalizedRecordNames"], ["one.example.com"])
        self.assertEqual(changes[1]["Resource"], "arn:aws:route53:::hostedzone/Z2")
        self.assertEqual(changes[1]["Condition"]["ForAllValues:StringEquals"]["route53:ChangeResourceRecordSetsNormalizedRecordNames"], ["two.example.net"])


class NotificationStateTests(unittest.TestCase):
    @patch("ddns_route53.send_notification", return_value=True)
    def test_notifies_once_after_threshold_then_on_recovery(self, send_notification):
        with tempfile.TemporaryDirectory() as directory:
            config = config_for(ddns.Target("a.example.com.", "Z1", 60))
            config["state_file"] = Path(directory) / "state.json"
            config["notifications"] = {"enabled": True}
            config["failure_threshold"] = 2
            results = [{"name": "a.example.com.", "status": "failed", "error": "offline"}]
            ddns.update_state_and_alert(config, False, results, None, True)
            self.assertEqual(send_notification.call_count, 0)
            incident = ddns.update_state_and_alert(config, False, results, None, True)
            self.assertTrue(incident["incident_active"])
            self.assertEqual(send_notification.call_count, 1)
            ddns.update_state_and_alert(config, False, results, None, True)
            self.assertEqual(send_notification.call_count, 1)
            recovery = ddns.update_state_and_alert(config, True, [], "8.8.8.8", True)
            self.assertFalse(recovery["incident_active"])
            self.assertEqual(send_notification.call_count, 2)


class NotificationSendTests(unittest.TestCase):
    @patch("ddns_route53.urllib.request.urlopen")
    @patch("ddns_route53.keychain_password", return_value="test-token")
    def test_ntfy_uses_configured_topic_and_keychain_token(self, keychain, urlopen):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b"ok"
        urlopen.return_value = response
        config = {"aws": {"keychain_path": "/Library/Keychains/System.keychain", "reader_path": "/Library/Application Support/Route53DDNS/keychain-reader"}, "notifications": {
            "enabled": True,
            "provider": "ntfy",
            "server_url": "https://ntfy.example",
            "topic": "private_topic",
            "auth_token_service": "route53-ddns",
            "auth_token_account": "ntfy-token",
        }}
        self.assertTrue(ddns.send_notification(config, "DDNS alert", "update failed", "high"))
        request = urlopen.call_args.args[0]
        self.assertEqual(request.full_url, "https://ntfy.example/private_topic")
        self.assertEqual(request.get_header("Authorization"), "Bearer test-token")
        keychain.assert_called_once_with("route53-ddns", "ntfy-token", "/Library/Keychains/System.keychain", "/Library/Application Support/Route53DDNS/keychain-reader")

    @patch("ddns_route53.urllib.request.urlopen", side_effect=OSError("offline"))
    def test_ntfy_outage_is_best_effort(self, _urlopen):
        config = {"notifications": {"enabled": True, "provider": "ntfy", "server_url": "https://ntfy.example", "topic": "topic"}}
        self.assertFalse(ddns.send_notification(config, "DDNS alert", "update failed", "high"))


if __name__ == "__main__":
    unittest.main()
