"""Локальные проверки без изменения сети и без пользовательских конфигов."""

from pathlib import Path
import io
import json
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import ANY, Mock, call, patch

SOURCE = Path(__file__).with_name("julis-vpn")


class HappCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.vpn = runpy.run_path(str(SOURCE))["main"].__globals__
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name)
        self.vpn.update(
            HAPP_CONTENTS=folder,
            STATE=folder / "restore.json",
            save=Mock(),
            quit_happ=Mock(),
            run=Mock(),
        )
        self.binary = folder / "MacOS/Happ"
        self.binary.parent.mkdir()
        self.binary.touch(mode=0o700)
        self.engine = folder / "MacOS/core/xray"
        self.engine.parent.mkdir()
        self.engine.touch(mode=0o700)
        self.bundle = {
            "CFBundleIdentifier": "com.happ.www",
            "CFBundleExecutable": "Happ",
            "CFBundleShortVersionString": "4.8.17",
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["happ"]}],
        }
        self.original = {"Preferences.lastSubscription": 12}

    def test_netstat_pid_formats_and_unrelated_counters(self):
        for owner in ("123", "xray:123", "0"):
            self.vpn["output"] = Mock(return_value=(
                "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes rhiwat shiwat pid epid\n"
                f"tcp4 0 0 127.0.0.1.10808 *.* LISTEN 0 0 0 0 {owner} 0\n"
                f"tcp4 0 0 10.0.0.1.20 1.1.1.1.443 ESTABLISHED 1 2 3 4 {owner} 0\n"
                "tcp4 0 0 10.0.0.1.21 8.8.8.8.443 ESTABLISHED 123 0 0 0 999 123\n"
            ))
            peers = self.vpn["proxy_peers"](10808)
            self.assertEqual({str(n) for n in peers}, set() if owner == "0" else {"1.1.1.1/32"})

    def test_named_pid_header_and_single_snapshot(self):
        self.vpn["output"] = Mock(return_value=(
            "Proto Recv-Q Send-Q Local Address Foreign Address (state) rxbytes txbytes process:pid\n"
            "tcp4 0 0 127.0.0.1.10808 *.* LISTEN 0 0 xray:12\n"
            "tcp4 0 0 10.0.0.1.123 1.1.1.1.443 ESTABLISHED 0 0 12\n"
            "tcp4 0 0 10.0.0.1.124 8.8.8.8.443 ESTABLISHED 0 0 xray:13\n"
        ))
        self.assertEqual({str(n) for n in self.vpn["proxy_peers"](10808)}, {"1.1.1.1/32"})
        self.vpn["output"].assert_called_once()

    def test_private_proxy_requires_confirmed_dns(self):
        conn = ("utun4", "10.0.1.2")
        start = Mock()
        self.vpn.update(private_connection=lambda _: conn, start_private_proxy=start,
                        corp_dns_ok=Mock(side_effect=[False, False, False, True]), delay=Mock(), say=Mock())
        prepare = self.vpn["prepare_private_proxy"]
        self.assertEqual(prepare(None, 1081, "", {}), (None, None))
        start.assert_not_called()
        self.assertEqual(prepare(None, 1081, "", {}), (start.return_value, conn))
        start.assert_called_once_with(None, 1081, "", conn[0], {})

    def test_selected_happ_peers_exclude_other_connections_and_unused_dns_answers(self):
        self.vpn["happ_selection"] = lambda _: {"Preferences.lastServerHost": "node.example.org"}
        with patch("subprocess.check_output", return_value=(
            "ip_address: 1.1.1.1\nip_address: 8.8.8.8\nipv6_address: 2606:4700:4700::1111\n"
        )):
            active = {"1.1.1.1", "9.9.9.9", "2606:4700:4700::1111"}
            self.assertEqual(self.vpn["selected_happ_peers"]({}, active), active - {"9.9.9.9"})
        with patch("subprocess.check_output", side_effect=subprocess.TimeoutExpired("dns", 3)):
            self.assertEqual(self.vpn["selected_happ_peers"]({}, active), set())

    def test_private_dns_requires_answer_for_the_configured_zone(self):
        private = {"domains": ["office.example.org"]}
        self.vpn["output"] = Mock(side_effect=[
            "", ";; status: NOERROR\n;; ANSWER SECTION:\nother.example.org. 10 IN SOA ns.example.org.",
            ";; status: NOERROR\n;; ANSWER SECTION:\noffice.example.org. 10 IN SOA ns.example.org.",
        ])
        self.assertEqual([self.vpn["private_dns_ready"](private) for _ in range(3)], [False, False, True])

    def test_reads_only_metadata_and_preferences_for_legacy_and_new_versions(self):
        vpn = self.vpn
        configured = {
            "Preferences.lastSubscription": "fixture",
            vpn["TUN"]: False,
            vpn["PROXY"]: 1,
            vpn["SOCKS_KEY"]: "12001",
            vpn["HTTP_KEY"]: 12002,
        }
        for version, prefs in [("4.8.17", self.original), ("10.0-beta", configured)]:
            self.bundle["CFBundleShortVersionString"] = version
            data = [vpn["plistlib"].dumps(obj) for obj in (self.bundle, prefs)]
            with patch("subprocess.check_output", side_effect=data) as read:
                self.assertEqual(vpn["happ_compatibility"](), version)
            info, settings = read.call_args_list
            self.assertEqual(info.args[0][:5], ["/usr/bin/plutil", "-convert", "xml1", "-o", "-"])
            self.assertEqual(settings.args[0], ["/usr/bin/defaults", "export", "com.happ", "-"])
        vpn["run"].assert_not_called()
        vpn["quit_happ"].assert_not_called()
        vpn["save"].assert_not_called()

    def test_missing_or_incompatible_app_stops_before_reading_profile(self):
        self.vpn.update(prefs=Mock())
        for invalid in (
            {"CFBundleIdentifier": "com.example.other"},
            {"CFBundleExecutable": "Other"},
            {"CFBundleURLTypes": [{"CFBundleURLSchemes": "happ"}]},
            {"CFBundleURLTypes": [{"CFBundleURLSchemes": ["other"]}]},
        ):
            info = self.vpn["plistlib"].dumps({**self.bundle, **invalid})
            with patch("subprocess.check_output", return_value=info):
                with self.assertRaisesRegex(RuntimeError, "provider.type=socks5"):
                    self.vpn["happ_compatibility"]()
        self.binary.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "provider.type=socks5"):
            self.vpn["happ_compatibility"]()
        self.binary.chmod(0o700)
        self.engine.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "core/xray"):
            self.vpn["happ_compatibility"]()
        self.vpn["prefs"].assert_not_called()

    def test_restore_legacy_snapshot_without_selected_subscription(self):
        vpn = self.vpn
        state = {
            "keys": {vpn["TUN"]: None, vpn["PROXY"]: None},
            "running": False,
            "connected": False,
            "happ_tun": False,
        }
        vpn["STATE"].write_text(vpn["json"].dumps(state))
        vpn.update(
            happ_bundle_version=lambda: "4.8.17",
            prefs=lambda: {vpn["TUN"]: False},
            happ_running=lambda: False,
            socks=lambda port: False,
            say=Mock(),
        )
        vpn["restore"]()
        vpn["quit_happ"].assert_called_once_with(restoring=True)
        vpn["run"].assert_called_once_with(["/usr/bin/defaults", "delete", "com.happ", vpn["TUN"]])
        self.assertFalse(vpn["STATE"].exists())

    def test_missing_subscription_for_standalone_profile_and_restore(self):
        vpn = self.vpn
        vpn["prefs"] = lambda: {vpn["TUN"]: False, "Preferences.lastSubscription": ""}
        self.assertIn(vpn["TUN"], vpn["happ_selection"]({"subscription_id": ""}))
        with self.assertRaisesRegex(RuntimeError, "subscription_id"):
            vpn["happ_selection"]({"subscription_id": "123"})
        vpn["prefs"] = lambda: {"Preferences.lastSubscription": {"unknown": True}}
        vpn["validated_happ_prefs"](restoring=True)

    def test_unknown_preferences_never_modify_happ_or_expose_profile(self):
        vpn = self.vpn
        vpn.update(happ_bundle_version=lambda: "4.8.17")
        for prefs in (
            [],
            {},
            {"Preferences.lastSubscription": True},
            {**self.original, vpn["TUN"]: "secret"},
            {**self.original, vpn["PROXY"]: 2},
            {**self.original, vpn["SOCKS_KEY"]: "secret"},
            {**self.original, vpn["SOCKS_KEY"]: False},
            {**self.original, vpn["HTTP_KEY"]: 0},
            {**self.original, vpn["HTTP_KEY"]: 65536},
            {**self.original, vpn["HTTP_KEY"]: 10808},
            ValueError("secret"),
            subprocess.TimeoutExpired("secret", 5),
        ):
            vpn.update(prefs=Mock(side_effect=[prefs, prefs]))
            for check in (vpn["happ_compatibility"], vpn["local_happ"]):
                with self.assertRaisesRegex(RuntimeError, "provider.type=socks5") as error:
                    check()
                self.assertNotIn("secret", str(error.exception))
        vpn["run"].assert_not_called()
        vpn["quit_happ"].assert_not_called()
        vpn["save"].assert_not_called()


class HappMenuTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.v = runpy.run_path(str(SOURCE))["main"].__globals__
        self.provider = {"type": "happ", "subscription_id": "11"}
        self.current = self.server(-22)
        self.v.update(
            BASE=base, SETTINGS=base / "settings.json", STATE=base / "restore.json",
            STOP=base / "stop.request", PF_STATE=base / "guard", HAPP_ROUTING=base / "routing.json",
            prefs=lambda: self.current, happ_running=lambda: False, say=Mock(), run=Mock(),
            happ_bundle_version=Mock(return_value="4.8.17"), checkpoint=Mock(),
            happ_tun=lambda: False, socks=lambda *a: False, quit_happ=Mock(), connect_happ=Mock(),
            output=lambda *a: "", check_setup=lambda: {"provider": self.provider},
            session=Mock(),
        )
        self.v["SETTINGS"].write_text(json.dumps({"provider": self.provider}))
        self.v["HAPP_ROUTING"].write_text(json.dumps({"subConfigs": [
            {"subscriptionId": i, "selectedProfile": name}
            for i, name in [(33, "Demo VPN"), (-22, "Demo VPN"), (11, "https://secret-token")]
        ]}))

    def server(self, item):
        return {
            "Preferences.lastSubscription": item, "Preferences.lastServer": item + 1,
            "Preferences.lastServerGuid": f"12345678-0000-0000-0000-{abs(item):012}",
            "Preferences.lastServerHost": "node.example.org", "Preferences.lastServerName": "Node",
            "Preferences.lastServerPort": "443",
        }

    def start(self, *answers, action="start"):
        stdin = Mock()
        stdin.isatty.return_value = True
        stdin.readline.side_effect = answers
        with (
            patch("sys.argv", ["julis-vpn", action]), patch("os.getuid", return_value=501),
            patch("sys.stdin", stdin), patch("os.umask"), patch("signal.signal"),
            patch("select.select", return_value=([stdin], [], [])), patch("builtins.print"),
        ):
            self.v["main"]()
        return stdin

    def test_idle_numeric_menu_retries_invalid_choice_and_starts_selected(self):
        stdin = self.start("0", "4", "1")
        self.assertEqual(stdin.readline.call_count, 3)
        text = str(self.v["say"].mock_calls)
        self.assertIn("1. Demo VPN  ·  ID -22", text)
        self.assertIn("3. Demo VPN  ·  ID 33", text)
        self.assertNotIn("secret-token", text)
        self.assertEqual(self.provider["subscription_id"], "-22")
        self.v["session"].assert_called_once_with(False, selection=None)

    def test_active_happ_syncs_without_prompt_even_with_stale_pin(self):
        self.v.update(happ_running=lambda: True, socks=lambda port: True)
        self.start().readline.assert_not_called()
        self.assertIn("ID -22 (активна)", str(self.v["say"].mock_calls))
        self.assertEqual(self.provider["subscription_id"], "-22")
        self.v["session"].assert_called_once()

    def test_running_session_only_displays_list(self):
        self.v["STATE"].write_text('{"keys": {}}')
        with patch("fcntl.flock", side_effect=BlockingIOError):
            self.start().readline.assert_not_called()
        self.assertIn("Demo VPN", str(self.v["say"].mock_calls))
        self.v["session"].assert_not_called()
        self.assertFalse(self.v["STOP"].exists())

    def test_cancel_does_not_change_config_or_open_happ(self):
        original = self.v["SETTINGS"].read_bytes()
        for line in ("q", ""):
            with self.assertRaises(InterruptedError):
                self.start(line)
        self.assertEqual(self.v["SETTINGS"].read_bytes(), original)
        self.v["session"].assert_not_called()
        self.v["run"].assert_not_called()

    def test_first_selection_waits_for_matching_server_and_remembers_it(self):
        def wait(predicate, *args):
            self.assertFalse(predicate())
            self.current = {**self.current, "Preferences.lastSubscription": 33}
            self.assertFalse(predicate())
            self.current = self.server(33)
            self.assertTrue(predicate())

        self.v.update(wait_for=wait)
        self.start("3")
        self.assertEqual(self.provider["subscription_id"], "33")
        self.assertEqual(set(self.v["happ_servers"]()), {"-22", "33"})
        self.v["session"].assert_called_once_with(False, selection=None)
        self.v["run"].assert_called_once_with(["/usr/bin/open", "-b", "com.happ.www"])

    def test_known_selection_commits_only_after_happ_confirmation(self):
        other = self.server(33)
        self.v["remember_happ_server"](other)
        self.start("3")
        self.v["session"].assert_called_once_with(False, selection=other)
        self.assertEqual(self.provider["subscription_id"], "11")
        self.v["local_happ"](other)
        state = self.v["STATE"]
        self.assertEqual(json.loads(state.read_text())["keys"]["Preferences.lastSubscription"], -22)
        for key in self.v["HAPP_SERVER_KEYS"]:
            kind = "-int" if type(other[key]) is int else "-string"
            self.v["run"].assert_any_call(["/usr/bin/defaults", "write", "com.happ", key, kind, str(other[key])])
        self.current = other
        self.v["confirm_happ_server"](self.provider, other)
        self.assertEqual(self.provider["subscription_id"], "33")
        self.assertNotIn("Preferences.lastServerGuid", json.loads(state.read_text())["keys"])

    def test_wrong_server_rejected_and_previous_choice_restored(self):
        other = self.server(33)
        self.v["remember_happ_server"](other)
        self.v["local_happ"](other)
        self.current = dict(other, **{"Preferences.lastServerGuid": "changed"})
        with self.assertRaisesRegex(RuntimeError, "не подтвердил"):
            self.v["confirm_happ_server"](self.provider, other)
        self.assertNotIn("33", self.v["happ_servers"]())
        self.assertEqual(self.provider["subscription_id"], "11")
        self.v["restore"]()
        self.v["run"].assert_any_call([
            "/usr/bin/defaults", "write", "com.happ", "Preferences.lastSubscription", "-int", "-22"
        ])

    def test_failed_connection_drops_unusable_cache_record(self):
        other = self.server(33)
        self.v["remember_happ_server"](other)
        self.v["connect_happ"].side_effect = RuntimeError("SOCKS")
        with self.assertRaisesRegex(RuntimeError, "SOCKS"):
            self.v["activate_happ_server"](other)
        self.assertNotIn("33", self.v["happ_servers"]())
        self.assertIsNone(self.v["running_happ_state"]())
        self.assertEqual(self.provider["subscription_id"], "11")

    def test_failed_tun_keeps_selection_rollback_until_ready(self):
        other = self.server(33)
        self.v["connect_happ"].side_effect = lambda: setattr(self, "current", other)
        self.v.update(
            network_snapshot=lambda: "wifi", xray_profile=lambda port: ({}, 4321),
            trace=Mock(), launch=Mock(), prepare_tun=Mock(), pause_tun=Mock(),
            start_tun=Mock(side_effect=RuntimeError("DNS")), close_child=Mock(),
        )
        config = {"provider": self.provider, "expected_ip": "192.0.2.1"}
        with self.assertRaisesRegex(RuntimeError, "DNS"):
            self.v["run_session"](self.v["BASE"], config, Mock(), selection=other)
        self.assertEqual(self.v["start_tun"].call_args.args[1]["provider"]["subscription_id"], "33")
        self.assertEqual(json.loads(self.v["SETTINGS"].read_text())["provider"]["subscription_id"], "11")
        self.assertEqual(json.loads(self.v["STATE"].read_text())["keys"]["Preferences.lastSubscription"], -22)

    def test_restart_cannot_take_over_menu_or_change_guarded_subscription(self):
        self.v.update(xray_profile=lambda port: ({}, 4321), check_tun_config=Mock())
        with patch("fcntl.flock", side_effect=BlockingIOError):
            with self.assertRaisesRegex(RuntimeError, "идёт запуск"):
                self.start(action="restart")
            self.v["STATE"].write_text('{"keys": {}, "subscription_id": "33"}')
            self.v["PF_STATE"].touch()
            self.v["check_setup"] = lambda: {"provider": self.provider, "kill_switch": True}
            with self.assertRaisesRegex(RuntimeError, "смены подписки"):
                self.start(action="restart")
        self.assertFalse(self.v["STOP"].exists())
        self.assertEqual(self.provider["subscription_id"], "11")
        self.v["session"].assert_not_called()


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.vpn = runpy.run_path(str(SOURCE))["main"].__globals__
        self.vpn["physical_uplink"] = lambda: "en0"

    def test_first_run_preserves_existing_settings(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            config = folder / ".config/julis-vpn"
            settings = config / "settings.json"
            profile = config / "xray.json"
            self.vpn.update(SETTINGS=settings, XCONF=profile, XRAY="/bin/sh", SING="/bin/sh")
            with self.assertRaisesRegex(RuntimeError, "make init"):
                self.vpn["check_setup"]()

            def init():
                subprocess.run(
                    ["/usr/bin/make", "init", "HOME=" + name],
                    cwd=SOURCE.parent,
                    check=True,
                    capture_output=True,
                )

            init()
            self.assertIs(self.vpn["settings"]()["kill_switch"], False)
            self.assertEqual(config.stat().st_mode & 0o777, 0o700)
            for path in (settings, profile):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(ValueError, "xray.json"):
                self.vpn["check_setup"]()
            settings.write_text('{"provider":{"type":"happ"},"expected_ip":"192.0.2.10"}')
            profile.write_text('{"custom": true}')
            init()
            self.assertEqual(self.vpn["settings"]()["expected_ip"], "192.0.2.10")
            self.assertEqual(profile.read_text(), '{"custom": true}')

    def test_subscription_id_guards_current_selection(self):
        self.vpn.update(
            prefs=lambda: {"Preferences.lastSubscription": 12345},
            socks=lambda port: True,
        )
        for choice in ("", "12345"):
            self.assertEqual(
                self.vpn["upstream_port"]({"type": "happ", "subscription_id": choice}, True),
                10808,
            )
        with self.assertRaisesRegex(RuntimeError, "subscription_id"):
            self.vpn["upstream_port"]({"type": "happ", "subscription_id": "67890"}, True)

    def test_precedence(self):
        config = {
            "provider": {"type": "socks5", "port": 1080},
            "private_network": {"domains": ["office.example.org"], "dns": "10.23.0.53"},
            "direct_rules": ["geoip-ru", "geosite-vk", "geosite-ozon"],
        }
        profile = self.vpn["runtime_config"](config, 1234, 1235, "test", "rules.json")
        route = profile["route"]
        self.assertEqual(route["final"], "proxy")
        self.assertEqual(route["rules"][0]["action"], "hijack-dns")
        self.assertEqual(
            [r["outbound"] for r in route["rules"] if "outbound" in r],
            ["private", "private", "direct"],
        )
        self.assertEqual(profile["dns"]["servers"][0]["detour"], "proxy")
        self.assertEqual(profile["dns"]["servers"][1]["detour"], "private-dns")

    def test_no_private_network(self):
        config = {"provider": {"type": "socks5", "port": 1080}}
        profile = self.vpn["runtime_config"](config, 1234, 1235, "test", None)
        self.assertFalse(profile["route"]["rule_set"])
        self.assertFalse(profile["dns"]["rules"])
        self.assertFalse(any("outbound" in r for r in profile["route"]["rules"]))

    def test_default_dns_only(self):
        tun = "resolver #1\n  nameserver[0] : 172.16.0.2\n"
        other = "resolver #2\n  nameserver[0] : 192.0.2.1\n"
        for raw, expected in [
            (tun + other, True),
            (other + tun, False),
            (tun + "  nameserver[1] : 192.0.2.1\n", False),
            ("DNS configuration (for scoped queries)\n" + tun, False),
        ]:
            self.vpn["output"] = lambda _: raw
            self.assertEqual(self.vpn["system_dns_ready"](), expected)

    def test_local_provider_does_not_change_profile_file(self):
        profile = SOURCE.parent / "examples/xray.example.json"
        self.vpn["XCONF"] = profile
        self.vpn["select_xray_port"] = lambda _: 1234
        before = profile.read_bytes()
        config, port = self.vpn["xray_profile"](1080)
        self.assertEqual(port, 1234)
        self.assertEqual(config["outbounds"][1]["settings"]["servers"][0]["port"], 1080)
        self.assertEqual(profile.read_bytes(), before)

    def test_bad_chain_rejected_in_preflight_without_starting_happ(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "xray.json"
            self.vpn.update(
                SETTINGS=path,
                XCONF=path,
                XRAY="/bin/sh",
                SING="/bin/sh",
                settings=lambda: {"expected_ip": "192.0.2.1"},
            )
            for stream in (None, {"sockopt": None}, {"security": "tls"}):
                profile = {
                    "inbounds": [{"protocol": "socks", "listen": "127.0.0.1", "port": 19809}],
                    "outbounds": [{"streamSettings": stream}],
                }
                path.write_text(self.vpn["json"].dumps(profile))
                with self.assertRaises(ValueError):
                    self.vpn["check_setup"]()

    def test_external_client_cannot_reuse_temporary_happ_or_xray_port(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            run = folder / "run-test"
            run.mkdir()
            state = folder / "restore.json"
            state.touch()
            self.vpn.update(BASE=folder, STATE=state, socks=lambda port: True)
            (run / "xray.json").write_text(
                '{"inbounds":[{"port":5000}],"outbounds":[{"protocol":"socks",'
                '"settings":{"servers":[{"address":"127.0.0.1","port":6000}]}}]}'
            )
            for port in (5000, 6000):
                with self.assertRaisesRegex(RuntimeError, "временный порт"):
                    self.vpn["check_external_restart"](port)
            self.vpn["check_external_restart"](7000)
            state.unlink()
            self.vpn["check_external_restart"](6000)

    def test_restart_waits_for_previous_session(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            stop = folder / "stop.request"
            events = []

            def lock(file, flags):
                self.assertTrue(flags & self.vpn["fcntl"].LOCK_NB)
                if not stop.exists():
                    raise BlockingIOError
                events.append("released")

            self.vpn.update(
                BASE=folder,
                STOP=stop,
                PF_STATE=folder / "test.pf",
                STATE=folder / "restore.json",
                check_setup=lambda: {"provider": {"type": "socks5", "port": 1080}},
                socks=lambda port: True,
                happ_compatibility=Mock(side_effect=AssertionError("unexpected Happ access")),
                say=Mock(),
                xray_profile=Mock(return_value=({}, 4321)),
                check_tun_config=Mock(),
                run=Mock(),
                session=lambda check: events.append(("start", check)),
                restore=Mock(),
            )
            with (
                patch("sys.argv", ["julis-vpn", "restart"]),
                patch("os.getuid", return_value=501),
                patch("os.umask"),
                patch("signal.signal"),
                patch("fcntl.flock", side_effect=lock),
            ):
                self.vpn["main"]()
            self.assertEqual(events, ["released", ("start", False)])
            self.assertFalse(stop.exists())

    def test_stop_timeout_leaves_request_without_unlock_or_restore(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            self.vpn.update(
                BASE=folder, STOP=folder / "stop.request", PF_STATE=folder / "test.pf",
                say=Mock(), unlock=Mock(), restore=Mock(),
            )
            with (
                patch("sys.argv", ["julis-vpn", "stop"]),
                patch("os.getuid", return_value=501),
                patch("os.umask"), patch("signal.signal"),
                patch("time.monotonic", side_effect=[0, 1, 46]),
                patch("time.sleep"),
                patch("fcntl.flock", side_effect=BlockingIOError) as lock,
            ):
                with self.assertRaisesRegex(RuntimeError, "45 с"):
                    self.vpn["main"]()
            self.assertEqual(lock.call_count, 2)
            for attempt in lock.call_args_list:
                self.assertTrue(attempt.args[1] & self.vpn["fcntl"].LOCK_NB)
            self.assertTrue(self.vpn["STOP"].exists())
            self.vpn["unlock"].assert_not_called()
            self.vpn["restore"].assert_not_called()

    def test_helper_timeout_does_not_dump_script_or_retry_unlock(self):
        helper = Mock(protected=True, taking_over=False)
        helper.wait.side_effect = subprocess.TimeoutExpired(["sudo", "-c", self.vpn["WATCH"]], 15)
        self.vpn.update(interrupted=self.vpn["signal"].SIGINT, unlock=Mock(), STOP=Mock())
        with self.assertRaisesRegex(self.vpn["SupervisorLost"], "TUN.*15 с") as error:
            self.vpn["close_supervisor"](helper, True)
        self.assertLess(len(str(error.exception)), 200)
        helper.stdin.write.assert_called_once_with(b"Q")
        helper.stdout.close.assert_called_once()
        helper.kill.assert_not_called()
        self.vpn["unlock"].assert_not_called()

    def test_active_guarded_restart_never_requests_stop_or_restores_happ(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            marker = folder / "test.pf"
            marker.touch()
            config = {"provider": {"type": "socks5", "port": 1080}, "kill_switch": True}
            self.vpn.update(
                BASE=folder, STOP=folder / "stop.request", PF_STATE=marker,
                check_setup=lambda: config, socks=lambda port: True, say=Mock(),
                xray_profile=Mock(return_value=({}, 4321)), check_tun_config=Mock(),
                session=Mock(side_effect=RuntimeError("handoff")), run=Mock(), restore=Mock(),
                unlock=Mock(),
            )
            with (
                patch("sys.argv", ["julis-vpn", "restart"]),
                patch("os.getuid", return_value=501),
                patch("os.umask"), patch("signal.signal"),
                patch("fcntl.flock", side_effect=BlockingIOError),
            ):
                with self.assertRaisesRegex(RuntimeError, "handoff"):
                    self.vpn["main"]()
                config["kill_switch"] = False
                with self.assertRaisesRegex(RuntimeError, "Kill Switch"):
                    self.vpn["main"]()
            self.vpn["session"].assert_called_once_with(False, restart_lock=ANY)
            self.vpn["restore"].assert_not_called()
            self.vpn["unlock"].assert_not_called()
            self.assertFalse(self.vpn["STOP"].exists())

    def test_restart_checks_guard_and_owner_before_handoff(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            old = folder / "run-old"
            old.mkdir()
            marker = folder / "test.pf"
            marker.touch()
            (old / "guard-checked").touch()
            (old / "provider.json").write_text('["1.1.1.1"]')
            events, helper = Mock(), Mock()
            self.vpn.update(
                BASE=folder, PF_STATE=marker, STATE=folder / "restore.json",
                session_owner=Mock(side_effect=[123, 124, 123, 123]),
                helper_ack=events.ack, checkpoint=Mock(), say=Mock(),
            )
            args = ("lock", folder, {"provider": {"type": "socks5"}}, helper)
            with patch("os.kill", events.kill), patch("fcntl.flock", events.lock):
                with self.assertRaisesRegex(RuntimeError, "изменился"):
                    self.vpn["take_over"](*args)
                events.kill.assert_not_called()
                events.reset_mock()
                self.assertEqual(self.vpn["take_over"](*args), ({"1.1.1.1"}, None))
            self.assertEqual(events.mock_calls, [
                call.ack(helper, b"V"), call.kill(123, self.vpn["signal"].SIGTERM),
                call.lock("lock", self.vpn["fcntl"].LOCK_EX | self.vpn["fcntl"].LOCK_NB),
                call.ack(helper, b"A"),
            ])
            self.vpn.update(interrupted=self.vpn["signal"].SIGINT, close_child=Mock())
            self.vpn["close_supervisor"](helper, True)
            helper.stdin.write.assert_not_called()
            (old / "handoff-ready").touch()
            events.reset_mock()
            with patch("os.kill", events.kill), patch("fcntl.flock", events.lock):
                self.vpn["take_over"](*args)
            events.kill.assert_not_called()
            self.assertTrue((old / "handoff.request").exists())

    def test_restart_ignores_only_markers_older_than_current_pf_record(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            record = folder / "test.pf"
            record.touch()
            self.vpn.update(
                BASE=folder, PF_STATE=record, STATE=folder / "restore.json",
                helper_ack=Mock(), checkpoint=Mock(), say=Mock(), save=Mock(),
            )
            previous, active = folder / "run-previous", folder / "run-current"
            for path in (previous, active):
                path.mkdir()
                (path / "guard-checked").touch()
                (path / "handoff-ready").touch()
                (path / "provider.json").write_text('["1.1.1.1"]')
            args = ("lock", folder, {"provider": {"type": "socks5"}}, Mock())
            with patch("fcntl.flock"):
                with self.assertRaisesRegex(RuntimeError, "однозначный"):
                    self.vpn["take_over"](*args)
                self.vpn["helper_ack"].assert_not_called()
                self.vpn["os"].utime(previous / "guard-checked", (1, 1))
                self.vpn["take_over"](*args)
            self.assertFalse((previous / "handoff.request").exists())
            self.assertTrue((active / "handoff.request").exists())

    def test_happ_dns_uses_only_intersection_with_session_peers(self):
        self.vpn.update(
            happ_selection=lambda provider: {"Preferences.lastServerHost": "Vpn.Example.org."},
            save=Mock(), say=Mock(),
        )
        answer = Mock(returncode=0, stdout="alias.example.org.\n1.1.1.1\n8.8.8.8\n")
        with patch("subprocess.run", return_value=answer) as dig:
            saved = self.vpn["remember_happ"](Path("."), {}, {"1.1.1.1"})
            self.assertEqual(saved, ("vpn.example.org", ["1.1.1.1"]))
            self.assertIn("@172.16.0.2", dig.call_args.args[0])
            self.assertIsNone(self.vpn["remember_happ"](Path("."), {}, {"9.9.9.9"}))
        self.assertEqual(self.vpn["save"].call_count, 1)

    def test_restart_rejects_bad_sing_config_before_stop(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            self.vpn.update(
                BASE=folder, STOP=folder / "stop.request",
                check_setup=lambda: {"provider": {"type": "socks5", "port": 1080}},
                socks=lambda port: True, xray_profile=Mock(return_value=({}, 4321)),
                run=Mock(), check_tun_config=Mock(side_effect=RuntimeError("sing-box")),
            )
            with (
                patch("sys.argv", ["julis-vpn", "restart"]),
                patch("os.getuid", return_value=501),
                patch("os.umask"),
                patch("fcntl.flock") as lock,
                self.assertRaisesRegex(RuntimeError, "sing-box"),
            ):
                self.vpn["main"]()
            lock.assert_not_called()
            self.assertEqual(list(folder.iterdir()), [])

    def test_invalid_provider_peers_rejected_for_both_clients(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "settings.json"
            self.vpn["SETTINGS"] = path
            for client in ("happ", "socks5"):
                for peers in (None, "1.1.1.1", [123], ["10.0.0.1"], ["ff02::1"]):
                    provider = {"type": client, "port": 1080, "server_ips": peers}
                    path.write_text(self.vpn["json"].dumps(
                        {"expected_ip": "192.0.2.1", "provider": provider}
                    ))
                    with self.assertRaises(ValueError):
                        self.vpn["settings"]()

    def test_incompatible_client_does_not_interrupt_running_session(self):
        for provider in [
            {"type": "happ"},
            {"type": "happ", "subscription_id": "other"},
            {"type": "socks5", "port": 1080},
        ]:
            with self.subTest(provider=provider), tempfile.TemporaryDirectory() as name:
                folder = Path(name)
                self.vpn.update(
                    BASE=folder,
                    STOP=folder / "stop.request",
                    check_setup=lambda: {"provider": provider},
                    happ_compatibility=Mock(
                        side_effect=None if "subscription_id" in provider else RuntimeError("Happ")
                    ),
                    prefs=lambda: {"Preferences.lastSubscription": "current"},
                    socks=lambda port: False,
                    run=Mock(),
                    restore=Mock(),
                    session=Mock(),
                )
                with (
                    patch("sys.argv", ["julis-vpn", "restart"]),
                    patch("os.getuid", return_value=501),
                    patch("os.umask"),
                    self.assertRaises(RuntimeError),
                ):
                    self.vpn["main"]()
                self.assertEqual(list(folder.iterdir()), [])
                for action in ("run", "restore", "session"):
                    self.vpn[action].assert_not_called()

    def test_manual_dns_requires_soa_of_configured_zone_via_same_tunnel(self):
        private = {"client": "manual", "domains": ["office.example.org"], "dns": "10.0.0.2"}
        for zone, interface, expected in [
            ("", "utun3", False),
            ("other.example.org", "utun3", False),
            ("office.example.org", "en0", False),
            ("office.example.org", "utun3", True),
        ]:
            answer = ";; status: NOERROR\n"
            if zone:
                answer += f";; ANSWER SECTION:\n{zone}. 30 IN SOA ns.example.org.\n\n"
            self.vpn.update(
                output=Mock(side_effect=[" inet 10.0.0.4 --> 10.0.0.1", answer]),
                route_if=lambda ip: interface,
            )
            self.assertEqual(self.vpn["corp_dns_ok"]("utun3", private), expected)

    def test_openvpn_requires_soa_in_answer_not_authority(self):
        private = {"domains": ["office.example.org"], "dns": "10.0.0.2"}
        soa = "office.example.org. 30 IN SOA ns.example.org."
        for status, section, expected in [
            ("NOERROR", "", False),
            ("NOERROR", ";; AUTHORITY SECTION:\n" + soa, False),
            ("NOERROR", ";; ANSWER SECTION:\nother." + soa, False),
            ("SERVFAIL", ";; ANSWER SECTION:\n" + soa, False),
            ("NOERROR", ";; ANSWER SECTION:\n" + soa, True),
        ]:
            reply = f";; status: {status}\n{section}\n\n"
            self.vpn.update(
                output=Mock(side_effect=[" inet 10.0.0.4 --> 10.0.0.1", reply, reply]),
                route_if=lambda ip: "utun3",
            )
            with self.subTest(status=status, section=section):
                self.assertEqual(self.vpn["corp_dns_ok"]("utun3", private), expected)
                self.assertEqual(self.vpn["private_dns_ready"](private), expected)

    def test_wake_checks_healthy_tunnel_without_restart(self):
        for markers, clock in [([1, 2], [4, 5, 6]), ([None, None], [4, 105, 106])]:
            checks = Mock()
            xray = Mock()
            xray.poll.side_effect = [None, 0]
            self.vpn.update(
                checkpoint=Mock(),
                say=Mock(),
                tun_reply=Mock(return_value=None),
                network_snapshot=lambda: "wifi",
                stable_network=lambda p: "wifi",
                wake_marker=Mock(side_effect=markers),
                verify_tunnel=checks,
            )
            with patch("time.time", side_effect=clock), patch("time.sleep"):
                self.vpn["monitor"](None, 0, "", None, "helper", xray, {}, "wifi")
            checks.assert_called_once_with("helper", {}, timeout=10)

    def test_autojoin_only_probes_once_without_announcing_recovery(self):
        self.vpn.update(uplink_details=lambda: ("en0", "192.0.2.1", "192.0.2.8"))
        with patch(
            "subprocess.run",
            side_effect=[
                Mock(stdout=f"ProfileID : home\nSSID : home\nAutoJoinTimestamp : {stamp}")
                for stamp in (10, 20)
            ],
        ):
            old, new = self.vpn["network_snapshot"](), self.vpn["network_snapshot"]()
        checks, xray = Mock(), Mock()
        xray.poll.side_effect = [None, None, 0]
        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            tun_reply=Mock(return_value=None),
            network_snapshot=lambda: new,
            stable_network=Mock(side_effect=AssertionError("unexpected recovery")),
            wake_marker=lambda: 1,
            system_dns_ready=lambda: True,
            verify_routes=checks.routes, verify_dns=checks.dns, trace=checks.trace,
        )
        config = {"expected_ip": "192.0.2.4"}
        with patch("time.monotonic", side_effect=[0, 0, 4, 4]), patch("time.sleep"):
            reason = self.vpn["monitor"](None, 0, "", None, "helper", xray, config, old)
        self.assertIn("Xray", reason)
        self.vpn["say"].assert_not_called()
        self.assertEqual(checks.mock_calls, [
            call.routes(config), call.dns(quiet=True),
            call.trace("192.0.2.4", process="helper", timeout=4, quiet=True),
        ])

    def test_autojoin_failed_probe_confirms_failure_and_preserves_cancellation(self):
        old, new = ("wifi", 1), ("wifi", 2)
        for error in (RuntimeError("DNS"), InterruptedError(), self.vpn["SupervisorLost"]()):
            xray = Mock()
            xray.poll.return_value = None
            self.vpn.update(
                checkpoint=Mock(), say=Mock(), tun_reply=lambda p: None,
                network_snapshot=lambda: new, stable_network=Mock(return_value=new),
                wake_marker=lambda: 1, verify_routes=Mock(), verify_dns=Mock(side_effect=error),
                verify_tunnel=Mock(side_effect=RuntimeError("DNS повторно")),
            )
            args = (None, 0, "", None, "helper", xray, {}, old)
            if type(error) is RuntimeError:
                self.assertIn("DNS повторно", self.vpn["monitor"](*args))
                self.vpn["stable_network"].assert_called_once()
            else:
                with self.assertRaises(type(error)):
                    self.vpn["monitor"](*args)
                self.vpn["stable_network"].assert_not_called()

    def test_autojoin_does_not_reset_stability_counter(self):
        helper = Mock()
        helper.poll.return_value = None
        self.vpn.update(checkpoint=Mock(), delay=Mock(),
                        network_snapshot=Mock(side_effect=[("wifi", i) for i in range(5)]))
        self.assertEqual(self.vpn["stable_network"](helper), ("wifi", 4))

    def test_change_with_identical_ipv4_waits_for_stable_new_wifi(self):
        self.vpn.update(uplink_details=lambda: ("en0", "192.0.2.1", "192.0.2.8"))
        with patch(
            "subprocess.run",
            side_effect=[Mock(stdout="  ProfileID : first"), Mock(stdout="  ProfileID : second")],
        ):
            old, new = self.vpn["network_snapshot"](), self.vpn["network_snapshot"]()
        self.assertNotEqual(old, new)
        snapshots = Mock(side_effect=[None, None, old, new, new, None] + [new] * 5)
        helper, xray = Mock(), Mock()
        helper.poll.return_value = xray.poll.return_value = None
        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            tun_reply=Mock(return_value=None),
            network_snapshot=snapshots,
            delay=Mock(),
            wake_marker=lambda: 1,
        )
        reason = self.vpn["monitor"](None, 0, "", None, helper, xray, {}, old)
        self.assertIn("Изменилось", reason)
        self.assertEqual(snapshots.call_count, 11)
        self.assertEqual(self.vpn["delay"].call_count, 9)

    def test_wake_retries_transient_dns_errors_before_checking_exit(self):
        dns = Mock(side_effect=[subprocess.TimeoutExpired("dig", 4), RuntimeError("DNS"), None])
        trace = Mock()
        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            route_if=lambda address: "utun4",
            tun_reply=Mock(return_value=None),
            delay=Mock(),
            verify_dns=dns,
            trace=trace,
        )
        self.vpn["verify_tunnel"]("helper", {"expected_ip": "192.0.2.4"}, timeout=10)
        self.assertEqual(dns.call_count, 3)
        trace.assert_called_once_with("192.0.2.4", process="helper", timeout=10)

    def test_wake_dns_retry_stops_on_cancel_or_child_exit(self):
        for stop, reply, error in [
            (None, b"E", RuntimeError),
            (None, self.vpn["SupervisorLost"](), self.vpn["SupervisorLost"]),
            (InterruptedError(), None, InterruptedError),
        ]:
            dns = Mock(side_effect=subprocess.CalledProcessError(1, "dig"))
            self.vpn.update(
                checkpoint=Mock(side_effect=[None, stop]),
                say=Mock(),
                tun_reply=Mock(side_effect=[None, reply]),
                delay=Mock(),
                verify_dns=dns,
            )
            with self.assertRaises(error):
                self.vpn["verify_dns_with_retries"]("helper")
            dns.assert_called_once_with()

    def test_wake_dns_failure_is_bounded_and_blocks_exit_check(self):
        dns, trace = Mock(side_effect=RuntimeError("DNS")), Mock()
        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            route_if=lambda address: "utun4",
            tun_reply=Mock(return_value=None),
            delay=Mock(),
            verify_dns=dns,
            trace=trace,
        )
        with self.assertRaisesRegex(RuntimeError, "DNS"):
            self.vpn["verify_tunnel"]("helper", {"expected_ip": "192.0.2.4"}, timeout=10)
        self.assertEqual(dns.call_count, 3)
        self.assertEqual(self.vpn["delay"].call_count, 2)
        trace.assert_not_called()

    def test_stop_interrupts_offline_wait(self):
        helper = Mock()
        helper.poll.return_value = None
        self.vpn.update(
            network_snapshot=lambda: None,
            checkpoint=Mock(side_effect=[None, InterruptedError()]),
        )
        with self.assertRaises(InterruptedError):
            self.vpn["stable_network"](helper)

    def test_recovery_reuses_authorization_and_retries_failed_health_check(self):
        self.vpn.update(
            settings=lambda: {"provider": {"type": "happ"}, "expected_ip": "192.0.2.4"},
            say=Mock(),
            run=Mock(),
            output=lambda args: "",
            ensure_rules=Mock(),
            network_snapshot=lambda: "wifi",
            stable_network=Mock(),
            upstream_port=Mock(return_value=1234),
            xray_profile=lambda up: ({}, 4321),
            trace=Mock(),
            launch=Mock(return_value="xray"),
            prepare_tun=Mock(),
            authorize_tun=Mock(return_value="helper"),
            pause_tun=Mock(),
            close_child=Mock(),
            sync_guard=Mock(),
            start_tun=Mock(side_effect=[None, RuntimeError("DNS"), None]),
            monitor=Mock(side_effect=["wifi changed", InterruptedError()]),
            delay=Mock(),
        )
        with tempfile.TemporaryDirectory() as name:
            self.vpn.update(BASE=Path(name), STOP=Path(name) / "stop")
            with self.assertRaises(InterruptedError):
                self.vpn["session"](False)
        self.vpn["authorize_tun"].assert_called_once()
        self.assertEqual(self.vpn["pause_tun"].call_count, 3)
        self.vpn["delay"].assert_called_once_with(3)
        self.vpn["sync_guard"].assert_not_called()
        self.assertEqual(self.vpn["start_tun"].call_count, 3)
        self.assertEqual(self.vpn["monitor"].call_count, 2)
        self.assertEqual(
            [x.args[1] for x in self.vpn["upstream_port"].call_args_list], [False, True, False]
        )

    def test_initial_dns_timeout_without_pf_refreshes_routes_and_retries_only_once(self):
        config = {"provider": {"type": "happ"}, "expected_ip": "192.0.2.4"}
        timeout = self.vpn["TunnelDNSTimeout"]("DNS")
        for failures, expected in (
            ([timeout, None], InterruptedError),
            ([timeout, timeout], type(timeout)),
            ([RuntimeError("route")], RuntimeError),
        ):
            events = Mock()
            events.start.side_effect = failures
            events.monitor.side_effect = InterruptedError()
            self.vpn.update(
                checkpoint=Mock(), save=Mock(), say=Mock(), upstream_port=lambda *a: 1234,
                network_snapshot=lambda: "wifi", xray_profile=lambda port: ({}, 4321),
                launch=Mock(return_value="xray"), close_child=Mock(),
                trace=events.trace, prepare_tun=events.prepare, start_tun=events.start,
                pause_tun=events.pause, monitor=events.monitor, sync_guard=Mock(),
            )
            with tempfile.TemporaryDirectory() as name, self.assertRaises(expected):
                self.vpn["run_session"](Path(name), config, "helper")
            cycle = ["trace", "prepare", "start"]
            steps = cycle + ["pause"]
            if len(failures) == 2:
                steps += cycle
                self.assertEqual(events.trace.call_args, call("192.0.2.4", 4321, "xray", timeout=12))
                if failures[-1] is None:
                    steps.append("monitor")
                steps.append("pause")
            self.assertEqual([c[0] for c in events.mock_calls], steps)
            self.vpn["launch"].assert_called_once()
            self.vpn["sync_guard"].assert_not_called()

    def test_private_startup_order_and_degraded_status(self):
        config = {"provider": {"type": "happ"}, "expected_ip": "192.0.2.4",
                  "private_network": {"domains": ["office.example.org"]}, "kill_switch": False}
        relay = Mock()
        for ready, exited in ((True, False), (False, False), (None, False), (None, True)):
            relay.poll.return_value = 1 if exited else None
            events = Mock()
            events.prepare.return_value = ((relay, ("utun4", "10.0.0.1"))
                                           if ready is not None or exited else (None, None))
            events.dns.return_value = ready
            events.monitor.side_effect = InterruptedError()
            self.vpn.update(
                checkpoint=Mock(), save=Mock(), upstream_port=Mock(return_value=1234),
                network_snapshot=lambda: "wifi", xray_profile=lambda port: ({}, 4321),
                trace=Mock(), launch=Mock(), prepare_tun=Mock(), pause_tun=Mock(),
                prepare_private_proxy=events.prepare, start_tun=events.tun,
                private_dns_ready=events.dns, say=events.say, monitor=events.monitor,
                close_child=events.close,
            )
            helper = Mock()
            with tempfile.TemporaryDirectory() as name, self.assertRaises(InterruptedError):
                self.vpn["run_session"](Path(name), config, helper)
            calls = [c[0] for c in events.mock_calls]
            self.assertLess(calls.index("prepare"), calls.index("tun"))
            if ready is None:
                self.assertIsInstance(helper.private_offline, self.vpn["OfflineProxy"])
                self.assertNotIn("initial", events.monitor.call_args.kwargs)
                self.assertIn("прокси завершился" if exited else "Жду подключения частной сети",
                              events.say.call_args.args[0])
                if exited:
                    self.assertEqual(events.close.call_args_list.count(call(relay)), 1)
                self.assertNotIn("не подтверждён", events.say.call_args.args[0])
                events.dns.assert_not_called()
                continue
            self.assertIsNone(helper.private_offline)
            self.assertLess(calls.index("tun"), calls.index("dns"))
            self.assertIn(call.close(relay), events.mock_calls)
            self.assertEqual("пока не подтверждён" in events.say.call_args.args[0], not ready)
            self.assertEqual(events.monitor.call_args.kwargs.get("check_private_dns", False), not ready)

    def test_external_proxy_offline_backs_off_until_cancelled(self):
        pauses = []

        def delay(seconds):
            pauses.append(seconds)
            if len(pauses) == 7:
                raise InterruptedError()

        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            stable_network=Mock(),
            socks=lambda p: False,
            upstream_port=Mock(side_effect=[1234, RuntimeError("offline")]),
            pause_tun=Mock(),
            xray_profile=lambda up: ({}, 4321),
            trace=Mock(),
            launch=Mock(return_value="xray"),
            prepare_tun=Mock(),
            start_tun=Mock(),
            network_snapshot=lambda: "wifi",
            close_child=Mock(),
            monitor=lambda *args: "wifi changed",
            delay=delay,
        )
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            self.vpn["BASE"] = folder
            config = {"provider": {"type": "socks5", "port": 1234}, "expected_ip": "192.0.2.4"}
            with self.assertRaises(InterruptedError):
                self.vpn["run_session"](folder, config, "helper")
        self.vpn["pause_tun"].assert_not_called()
        self.assertEqual(pauses, [3, 6, 12, 24, 48, 60, 60])

    def test_dig_no_response_is_distinct_from_other_errors(self):
        self.vpn.update(system_dns_ready=lambda: True)
        for code, error in [(9, self.vpn["TunnelDNSTimeout"]), (1, subprocess.CalledProcessError)]:
            self.vpn["output"] = Mock(side_effect=subprocess.CalledProcessError(code, "dig"))
            with self.assertRaises(error):
                self.vpn["verify_dns"]()

    def test_first_guarded_dns_timeout_restarts_only_tun_once(self):
        events = Mock()
        config = {"expected_ip": "192.0.2.4"}
        timeout = self.vpn["TunnelDNSTimeout"]("DNS")
        self.vpn.update(
            wait_for_xray=events.ready, trace=events.trace, say=Mock(),
            start_tun=events.start, pause_tun=events.pause,
        )
        probe = [
            call.ready("x", 4321),
            call.trace(config["expected_ip"], 4321, "x", timeout=12),
            call.start("helper", config),
        ]
        for last in (None, timeout):
            events.reset_mock()
            events.start.side_effect = [timeout, last]
            args = ("helper", config, "x", 4321, False)
            if last:
                with self.assertRaises(type(timeout)):
                    self.vpn["start_guarded_tun"](*args)
            else:
                self.vpn["start_guarded_tun"](*args)
            pause = [call.pause("helper")]
            self.assertEqual(events.mock_calls, probe + pause + probe + (pause if last else []))

    def test_guarded_recovery_checks_exit_before_starting_tun(self):
        helper, xray, events = Mock(stable_snapshot=None), Mock(), Mock()
        xray.poll.return_value = None
        events.socks.return_value = True
        events.trace.side_effect = [None, None, RuntimeError("Выходной IP не подтверждён"), None, None]
        events.start_tun.side_effect = [None, RuntimeError("DNS"), None]
        events.monitor.side_effect = ["wifi changed", InterruptedError()]
        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            stable_network=Mock(),
            network_snapshot=lambda: "wifi",
            upstream_port=Mock(return_value=1234),
            xray_profile=lambda upstream: ({}, 4321),
            trace=events.trace,
            launch=Mock(return_value=xray),
            prepare_tun=Mock(return_value={"1.1.1.1"}),
            remember_happ=Mock(return_value=None),
            sync_guard=events.sync_guard,
            socks=events.socks,
            pause_tun=events.pause_tun,
            start_tun=events.start_tun,
            monitor=events.monitor,
            delay=events.delay,
            close_child=events.close_child,
        )
        config = {"provider": {"type": "happ"}, "expected_ip": "192.0.2.4", "kill_switch": True}
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            self.vpn["BASE"] = folder
            with self.assertRaises(InterruptedError):
                self.vpn["run_session"](folder, config, helper)

        calls = events.mock_calls
        recovery_probe = call.trace(config["expected_ip"], 4321, xray, timeout=12)
        self.assertEqual(calls.count(recovery_probe), 4)
        monitor = call.monitor(
            folder, ANY, ANY, folder / "private-routes.json", helper, xray, config, "wifi"
        )
        i = calls.index(monitor)
        self.assertEqual(
            calls[i + 1 :],
            [
                call.pause_tun(helper),
                call.close_child(xray),
                call.sync_guard(helper, folder, []),
                call.socks(4321),
                recovery_probe,
                call.pause_tun(helper),
                call.delay(3),
                call.close_child(xray),
                call.sync_guard(helper, folder, []),
                call.socks(4321),
                recovery_probe,
                call.start_tun(helper, config),
                call.pause_tun(helper),
                call.delay(6),
                call.close_child(xray),
                call.sync_guard(helper, folder, []),
                call.socks(4321),
                recovery_probe,
                call.start_tun(helper, config),
                monitor,
                call.pause_tun(helper, stopping=True),
                call.close_child(xray),
            ],
        )

    def test_guarded_retries_keep_provider_peers_separate_from_private_gateways(self):
        helper, xray = Mock(stable_snapshot=None), Mock()
        xray.poll.return_value = None
        failure = self.vpn["ExitProbeFailed"]("curl 35")
        first = {"1.1.1.1", "9.9.9.9"}
        snapshots = [first, {"1.1.1.1"}, set(), {"8.8.8.8"}]
        peers = Mock(side_effect=[[Mock(network_address=p) for p in s] for s in snapshots])
        transports = []
        upstream = Mock(return_value=1234)
        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            stable_network=Mock(),
            network_snapshot=lambda: "wifi",
            upstream_port=upstream,
            xray_profile=lambda port: ({}, 4321),
            trace=Mock(side_effect=[None, None, failure, failure, failure, None]),
            launch=Mock(return_value=xray),
            proxy_peers=peers,
            remember_happ=Mock(return_value=None),
            check_tun_config=Mock(side_effect=[{"4.4.4.4"}, set(), set(), set(), {"8.8.4.4"}]),
            sync_guard=lambda proc, folder, tunnels: transports.append(
                json.loads((folder / "transport.json").read_text())
            ),
            socks=lambda port: True,
            pause_tun=Mock(),
            start_tun=Mock(),
            monitor=Mock(side_effect=["wake", InterruptedError()]),
            delay=Mock(),
            close_child=Mock(),
        )
        config = {"provider": {"type": "happ"}, "expected_ip": "192.0.2.4", "kill_switch": True}
        with tempfile.TemporaryDirectory() as name:
            self.vpn["BASE"] = Path(name)
            with self.assertRaises(InterruptedError):
                self.vpn["run_session"](Path(name), config, helper)
        self.assertEqual(
            transports,
            [sorted(first | {"4.4.4.4"})] + [sorted(first)] * 3 + [sorted(first | {"8.8.4.4"})],
        )
        self.assertEqual(
            [c.args[1] for c in upstream.call_args_list], [False, True, True, True, False]
        )
        self.assertEqual(self.vpn["start_tun"].call_count, 2)
        messages = str(self.vpn["say"].mock_calls)
        self.assertIn("1 из 2", messages)
        self.assertIn("0 из 2", messages)
        for address in ("1.1.1.1", "9.9.9.9", "8.8.8.8"):
            self.assertNotIn(address, messages)

    def test_empty_tcp_snapshot_only_uses_process_rule_for_unguarded_happ(self):
        self.vpn.update(proxy_peers=lambda _: set(), check_tun_config=lambda *a: {"1.1.1.1"},
                        say=Mock(), selected_happ_peers=Mock(side_effect=AssertionError()))
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            self.vpn["BASE"] = folder
            config = {"provider": {"type": "happ"}, "kill_switch": False}
            args = (folder, config, 1234, 4321, 5678, "", folder / "private.json", None)
            self.assertIsNone(self.vpn["prepare_tun"](*args))
            self.assertEqual(json.loads((folder / "transport.json").read_text()), ["1.1.1.1"])
            for provider, guarded in [("socks5", False), ("happ", True), ("socks5", True)]:
                config.update(provider={"type": provider}, kill_switch=guarded)
                with self.assertRaisesRegex(RuntimeError, "provider.server_ips"):
                    self.vpn["prepare_tun"](*args)

    def test_transport_uses_explicit_peers_and_rediscovers_without_guard(self):
        peers = Mock(return_value=[Mock(network_address="1.1.1.1")])
        self.vpn.update(proxy_peers=peers, check_tun_config=Mock(return_value=set()))
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            self.vpn["BASE"] = folder
            config = {"provider": {"server_ips": ["9.9.9.9"]}, "kill_switch": True}
            args = (folder, config, 1234, 4321, 5678, "", folder / "private.json", None)
            self.assertEqual(self.vpn["prepare_tun"](*args), {"9.9.9.9"})
            peers.assert_not_called()
            config.update(provider={}, kill_switch=False)
            self.assertIsNone(self.vpn["prepare_tun"](*args))
            self.assertEqual(json.loads((folder / "transport.json").read_text()), ["1.1.1.1"])
            peers.return_value = []
            with self.assertRaisesRegex(RuntimeError, "provider.server_ips"):
                self.vpn["prepare_tun"](*args)

    def test_failed_wake_verification_requests_recovery(self):
        xray = Mock()
        xray.poll.return_value = None
        self.vpn.update(
            checkpoint=Mock(),
            say=Mock(),
            tun_reply=Mock(return_value=None),
            network_snapshot=lambda: "wifi",
            stable_network=lambda p: "wifi",
            wake_marker=Mock(side_effect=[1, 2]),
            verify_tunnel=Mock(side_effect=RuntimeError("DNS")),
        )
        reason = self.vpn["monitor"](None, 0, "", None, "helper", xray, {}, "wifi")
        self.assertIn("DNS", reason)

    def test_reconnect_keeps_original_happ_snapshot(self):
        with tempfile.TemporaryDirectory() as name:
            state = Path(name) / "restore.json"
            state.write_text("original")
            self.vpn.update(
                STATE=state,
                prefs=lambda: {"Preferences.lastSubscription": 12345},
                happ_bundle_version=Mock(return_value="4.8.17"),
                say=Mock(),
                quit_happ=Mock(),
                checkpoint=Mock(),
                connect_happ=Mock(),
                happ_tun=lambda: False,
                output=lambda args: "",
                run=Mock(),
            )
            self.vpn["local_happ"]()
            self.assertEqual(state.read_text(), "original")

    def test_helper_can_restart_same_child_and_recover_after_child_exit(self):
        # Реальный канал управления, без sudo, TUN и изменения маршрутов.
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            (folder / "transport.json").write_text("[]")
            marker = folder / "starts"
            self.vpn.update(STOP=folder / "stop")
            script = (
                "import sys,time,pathlib; f=pathlib.Path(sys.argv[1]); "
                "n=int(f.read_text())+1 if f.exists() else 1; "
                "f.write_text(str(n)); time.sleep(0 if n==2 else 60)"
            )
            helper = subprocess.Popen(
                [
                    "/usr/bin/python3",
                    "-I",
                    "-S",
                    "-c",
                    self.vpn["WATCH"],
                    "--wait-for-start",
                    "/usr/bin/python3",
                    "-I",
                    "-c",
                    script,
                    str(marker),
                ],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
            try:
                self.assertEqual(self.vpn["tun_reply"](helper, 4), b"R")
                for i in (1, 2, 3):
                    self.vpn["tun_command"](helper, b"S")
                    self.vpn["wait_for"](
                        lambda: marker.exists() and marker.read_text() == str(i), 4, "child failed"
                    )
                    if i == 2:
                        self.assertEqual(self.vpn["tun_reply"](helper, 4), b"E")
                    if i < 3:
                        self.vpn["pause_tun"](helper)
            finally:
                self.vpn["close_child"](helper)
            self.assertEqual(helper.returncode, 0)

    def test_close_supervisor_unlocks_only_on_stop_interrupt_or_failed_start(self):
        signal = self.vpn["signal"]
        for enabled, protected, stop, signum, unlock in (
            (True, True, True, None, True),
            (True, True, False, signal.SIGINT, True),
            (True, False, False, None, True),
            (True, True, False, None, False),
            (True, True, False, signal.SIGHUP, False),
            (True, True, False, signal.SIGTERM, False),
            (False, False, True, None, False),
        ):
            with self.subTest(enabled=enabled, protected=protected, stop=stop, signum=signum):
                helper = Mock(protected=protected)
                self.vpn.update(STOP=Mock(), interrupted=signum)
                self.vpn["STOP"].exists.return_value = stop
                self.vpn["close_supervisor"](helper, enabled)
                if unlock:
                    helper.stdin.write.assert_called_once_with(b"Q")
                    helper.stdin.flush.assert_called_once_with()
                else:
                    helper.stdin.write.assert_not_called()
                helper.stdin.close.assert_called_once_with()
                helper.wait.assert_called_once()

    def test_guard_records_tunnels_only_after_acknowledgement(self):
        helper = Mock(guard_tunnels=["utun1"])
        self.vpn.update(
            checkpoint=Mock(),
            uplink_details=lambda: ("en0", "192.0.2.1", "192.0.2.2"),
            save=Mock(),
            tun_reply=Mock(side_effect=[b"E", None, b"K"]),
        )
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            with self.assertRaisesRegex(RuntimeError, "sing-box"):
                self.vpn["sync_guard"](helper, folder, ["utun2"])
            self.assertFalse((folder / "guard-checked").exists())
            self.assertEqual(helper.guard_tunnels, ["utun1"])
            helper.stdin.write.assert_called_once_with(b"K")
            self.vpn["sync_guard"](helper, folder, ["utun2", None])
            self.assertTrue((folder / "guard-checked").is_file())
        self.assertEqual(helper.guard_tunnels, ["utun2"])
        self.assertEqual(self.vpn["tun_reply"].call_count, 3)

    def test_guard_stays_isolated_between_children_and_on_eof(self):
        # Реальный цикл команд WATCH. Вместо PF и TUN фиксируем порядок операций.
        watch = self.vpn["WATCH"].replace(self.vpn["PF_CODE"], "")
        for restart, end in ((True, b"Q"), (True, b""), (False, b"Q"), (False, b"")):
            with self.subTest(restart=restart, end=end), tempfile.TemporaryDirectory() as name:
                folder = Path(name)
                (folder / "transport.json").write_text("[]")
                events = []
                guard = Mock(gid=123, record=True)
                guard.apply.side_effect = lambda directory: events.append("apply")
                guard.isolate.side_effect = lambda: events.append("isolate")
                guard.release.side_effect = lambda: events.append("release")

                def spawn(*args, **kwargs):
                    events.append(("start", kwargs["group"]))
                    child = Mock(stdin=None)
                    child.poll.return_value = None
                    child.terminate.side_effect = lambda: events.append("stop")
                    return child

                commands = [b"K", b"S", b"K", b"P"]
                if restart:
                    commands.extend([b"S", b"K"])
                argv = ["watch", "--wait-for-start", "tun", str(folder / "tun")]
                with (
                    patch("sys.argv", argv),
                    patch("os.dup"),
                    patch("os.dup2"),
                    patch("os.read", side_effect=[*commands, end]),
                    patch("os.write", side_effect=lambda fd, reply: events.append(reply)),
                    patch("select.select", return_value=([0], [], [])),
                    patch("signal.signal"),
                    patch("subprocess.Popen", side_effect=spawn),
                    patch("subprocess.run", side_effect=AssertionError("unexpected command")),
                ):
                    exec(watch, {"Guard": lambda: guard})
                cycle = [("start", guard.gid), "apply", b"K", "stop", "isolate"]
                expected = [b"R", "apply", b"K", *cycle, b"P"]
                if restart:
                    expected.extend(cycle)
                if end == b"Q":
                    expected.append("release")
                self.assertEqual(events, expected)

    def test_local_happ_resolver_is_scoped_and_closed_on_pause_or_eof(self):
        watch = self.vpn["WATCH"].replace(self.vpn["PF_CODE"], "")
        for end in (b"P", b""):
            with self.subTest(end=end), tempfile.TemporaryDirectory() as name:
                folder = Path(name)
                (folder / "resolver.json").write_text('["first.example.org", 41234]')
                guard = Mock(record=True)
                resolver = Mock()
                resolver.poll.return_value = None
                with (
                    patch("sys.argv", ["watch", "--wait-for-start", "tun", str(folder / "tun")]),
                    patch("os.dup"), patch("os.dup2"), patch("signal.signal"),
                    patch("os.read", side_effect=[b"H", b"K", end, b""]),
                    patch("os.write") as write,
                    patch("subprocess.Popen", return_value=resolver),
                ):
                    exec(watch, {"Guard": lambda: guard})
                command = resolver.stdin.write.call_args.args[0]
                self.assertIn("ServerAddresses * 127.0.0.1", command)
                self.assertIn("ServerPort # 41234", command)
                self.assertIn("SupplementalMatchDomains * first.example.org\n", command)
                self.assertIn("/DNS temporary", command)
                write.assert_any_call(ANY, b"H")
                resolver.stdin.close.assert_called_once()
                guard.release.assert_not_called()

    def test_watcher_cleans_only_added_routes_and_temporary_dns(self):
        # Имитируем завершение родительского процесса после включения DNS.
        events = []
        child, store = Mock(), Mock()
        child.stdin = None
        child.poll.return_value = store.poll.return_value = None
        child.returncode = 0
        store.stdin.close.side_effect = lambda: events.append("dns closed")
        child.terminate.side_effect = lambda: events.append("tun stopped")

        def launch(argv, **kwargs):
            if argv[0] == "sing-box":
                events.append("tun started")
                return child
            return store

        def route(argv, **kwargs):
            events.append(argv)
            return subprocess.CompletedProcess(
                argv, 0, "", "File exists" if "64.0.0.0/2" in argv else ""
            )

        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            (folder / "transport.json").write_text("[]")
            with (
                patch(
                    "sys.argv", ["watch", "--wait-for-start", "sing-box", str(folder / "main.json")]
                ),
                patch("os.write"),
                patch("os.dup"),
                patch("os.dup2"),
                patch("os.read", side_effect=[b"B", b"D", b""]),
                patch("select.select", return_value=([0], [], [])),
                patch("signal.signal"),
                patch("subprocess.Popen", side_effect=launch),
                patch("subprocess.run", side_effect=route),
                patch(
                    "subprocess.check_output",
                    side_effect=["default 192.0.2.1 UG en0", "status: active", ""],
                ),
            ):
                exec(self.vpn["WATCH"], {})
        self.assertIn("/DNS temporary", store.stdin.write.call_args.args[0])
        self.assertLess(events.index("dns closed"), events.index("tun stopped"))
        self.assertEqual(len([v for v in events[:events.index("tun started")] if "add" in v]), 4)
        deleted = [cmd for cmd in events if "delete" in cmd]
        self.assertEqual(len(deleted), 3)
        self.assertTrue(all("-ifscope" in cmd and "64.0.0.0/2" not in cmd for cmd in deleted))


class PrivateNetworkTests(unittest.TestCase):
    def setUp(self):
        self.vpn = runpy.run_path(str(SOURCE))["main"].__globals__
        self.vpn["physical_uplink"] = lambda: "en0"

    def test_only_offline_local_private_refusals_are_combined(self):
        refused = (b"\x1b[31mERROR\x1b[0m[0604] connection: open connection to 10.0.2.3:853 "
                   b"using outbound/socks[private]: dial tcp 127.0.0.1:55179: connect: connection refused\n")
        others = (refused.replace(b"[private]", b"[proxy]") + refused.replace(b"55179", b"55180")
                  + refused.replace(b"ERROR", b"FATAL")
                  + refused.replace(b"refused", b"reset") + b"FATAL diagnostic\n")
        process, output = Mock(), io.BytesIO()
        first = self.vpn["OfflineProxy"](55179)
        second = self.vpn["OfflineProxy"](55179)
        process.stderr = io.BytesIO()
        chunks = iter([(None, b"Password: "), (first, refused[:42]),
                       (first, refused[42:] + refused + others), (None, refused),
                       (second, refused + b"end"), (second, b"")])

        def read(size):
            process.private_offline, chunk = next(chunks)
            return chunk

        process.stderr.read1 = read
        self.vpn["forward_tun_log"](process, output)
        notice = "Запрос к частной сети отклонён. Корпоративный прокси пока недоступен.\n".encode()
        self.assertEqual(output.getvalue(), b"Password: " + notice + others + refused + notice + b"end")

    def test_log_reader_drains_child_output_without_blocking_control_pipe(self):
        # Вместо sudo и sing-box обычный дочерний Python с теми же двумя каналами.
        script = (
            "import os; os.write(1,b'R'); os.read(0,1); "
            "os.write(2,b'ERROR[0001] connection: open connection to 10.0.2.3:853 "
            "using outbound/socks[private]: dial tcp 127.0.0.1:55179: connect: connection refused\\n'*2000); "
            "os.write(1,b'P'); os.read(0,1); os.write(2,b'last message')"
        )
        child = subprocess.Popen(
            ["/usr/bin/python3", "-I", "-S", "-c", script],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.vpn.update(launch=Mock(return_value=child), checkpoint=Mock())
        output = io.BytesIO()
        with patch("sys.stderr", Mock(buffer=output)):
            helper = self.vpn["authorize_tun"]("unused", private=True)
            try:
                helper.private_offline = self.vpn["OfflineProxy"](55179)
                self.vpn["tun_command"](helper, b"S")
                self.assertEqual(self.vpn["tun_reply"](helper, 4), b"P")
            finally:
                self.vpn["close_child"](helper)
        self.assertFalse(helper.log_thread.is_alive())
        self.assertEqual(output.getvalue().decode().count("Корпоративный прокси"), 1)
        self.assertTrue(output.getvalue().endswith(b"last message"))

    def settings(self, **fields):
        config = {
            "expected_ip": "192.0.2.10",
            "provider": {"type": "happ"},
            "private_network": {"domains": ["office.example.org"], "dns": "10.23.0.53", **fields},
        }
        source = Mock()
        source.read_text.return_value = self.vpn["json"].dumps(config)
        self.vpn["SETTINGS"] = source
        return self.vpn["settings"]()

    def test_only_probe_soa_skips_cache_before_suffix_rule(self):
        config = self.settings(domains=["one.example.org", "office.example.org"])
        profile = self.vpn["runtime_config"](config, 1234, 1235, "test", "rules", ["vpn.example.org"])
        dns = profile["dns"]
        self.assertFalse(dns.get("disable_cache"))
        self.assertEqual(dns["rules"], [
            {"domain": ["vpn.example.org"], "server": "doh"},
            {"domain": ["office.example.org"], "query_type": ["SOA"],
             "server": "corp", "disable_cache": True},
            {"domain_suffix": ["one.example.org", "office.example.org"], "server": "corp"},
        ])

    def test_private_dns_uses_its_own_local_transport(self):
        config = self.settings()
        profile = self.vpn["runtime_config"](config, 1234, 1235, "test", "rules")
        out = {o["tag"]: o for o in profile["outbounds"]}
        dns = {d["tag"]: d for d in profile["dns"]["servers"]}
        self.assertEqual(dns["corp"], {
            "type": "udp", "tag": "corp", "server": "10.23.0.53", "detour": "private-dns",
        })
        self.assertEqual(out["private-dns"], {
            **out["private"], "tag": "private-dns", "udp_over_tcp": True,
        })
        self.assertNotIn("udp_over_tcp", out["private"])
        self.assertEqual(dns["doh"]["detour"], "proxy")

    def test_manual_bootstrap_without_openvpn_or_learned_routes(self):
        config = self.settings(
            client="manual",
            subnets=["10.23.4.0/24", "fd00:1234::/48"],
            server_domains=["vpn.office.example.org"],
            server_ips=["9.9.9.9", "2620:fe::fe"],
        )
        private = config["private_network"]
        with patch.object(Path, "home", side_effect=AssertionError("unexpected OpenVPN access")):
            hosts, peers, networks = self.vpn["private_profile"](private)
        self.assertEqual(hosts, ["vpn.office.example.org"])
        self.assertEqual(peers, {"9.9.9.9", "2620:fe::fe"})
        self.assertEqual(networks, {"10.23.4.0/24", "fd00:1234::/48"})
        routes = self.vpn["private_rules"](networks | {"10.7.0.0/16"}, private)
        self.assertEqual(set(routes["rules"][0]["ip_cidr"]), networks | {"10.23.0.53/32"})
        profile = self.vpn["runtime_config"](config, 1234, 1235, "test", "rules", hosts)
        self.assertEqual(profile["dns"]["rules"][0], {"domain": hosts, "server": "doh"})
        outbound = [r for r in profile["route"]["rules"] if "outbound" in r]
        self.assertEqual(outbound[1], {"domain": hosts, "outbound": "direct"})
        self.assertEqual(outbound[2]["outbound"], "private")

    def test_manual_domains_only(self):
        private = self.settings(client="manual")["private_network"]
        self.assertEqual(self.vpn["private_profile"](private), ([], set(), set()))
        rules = self.vpn["private_rules"](set(), private)
        self.assertEqual(rules["rules"][0]["ip_cidr"], ["10.23.0.53/32"])

    def test_openvpn_default_merges_only_related_gateways_and_split_routes(self):
        self.assertEqual(
            self.settings()["private_network"],
            {"domains": ["office.example.org"], "dns": "10.23.0.53"},
        )
        private = self.settings(
            subnets=["fd00::/48"], server_ips=["9.9.9.9"], server_domains=["vpn.example.net"]
        )["private_network"]
        with (
            tempfile.TemporaryDirectory() as name,
            patch.object(Path, "home", return_value=Path(name)),
        ):
            folder = Path(name) / "Library/Application Support/OpenVPN Connect"
            (folder / "profiles").mkdir(parents=True)
            (folder / "log").mkdir()
            (folder / "profiles/example.ovpn").write_text(
                "remote gateway.office.example.org 443\nremote unrelated.example.net 443\n"
            )
            (folder / "log/ovpn.log").write_text(
                "Connecting to [gateway.office.example.org]:443 (1.1.1.1)\n"
                "[dhcp-option] [DNS] [10.23.0.53]\n"
                "[route] [10.23.0.0] [255.255.0.0]\n[route] [0.0.0.0] [128.0.0.0]\n"
                "Connecting to [unrelated.example.net]:443 (8.8.8.8)\n"
                "[dhcp-option] [DNS] [10.23.0.53]\n"
                "[route] [10.7.0.0] [255.255.0.0]\n"
                "Connecting to [gateway.office.example.org]:443 (1.1.1.1)\n"
                "[dhcp-option] [DNS] [10.23.0.53]\n"
                "[route] [0.0.0.0] [192.0.0.0]\n[route] [64.0.0.0] [192.0.0.0]\n"
            )
            hosts, peers, networks = self.vpn["private_profile"](private)
        self.assertEqual(hosts, ["gateway.office.example.org", "vpn.example.net"])
        self.assertEqual(peers, {"1.1.1.1", "9.9.9.9"})
        self.assertEqual(networks, {"10.23.0.0/16", "fd00::/48"})

    def test_invalid_manual_exceptions(self):
        for field, value in [
            ("client", "other"),
            ("server_ips", "9.9.9.9"),
            ("server_ips", ["10.1.0.1"]),
            ("server_ips", ["ff02::1"]),
            ("server_ips", ["2620:fe::fe%en0"]),
            ("server_domains", ["*.example.org"]),
            ("server_domains", ["https://example.org"]),
            ("server_domains", ["9.9.9.9"]),
            ("subnets", ["10.1.0.1"]),
            ("subnets", ["10.1.0.1/16"]),
            ("subnets", ["0.0.0.0/0"]),
            ("subnets", ["8000::/1"]),
            ("subnets", ["0.0.0.0/2", "64.0.0.0/2"]),
        ]:
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.settings(**{"client": "manual", field: value})

    def test_dns_route_must_use_a_separate_split_tunnel(self):
        private = self.settings(client="manual")["private_network"]
        self.vpn["route_if"] = lambda dns: "utun3"
        for inet, inet6, address, expected in [
            ("10.23.0/24 link#4 U utun3", "default fe80::1 UGcIg utun3", "10.1.1.2", "utun3"),
            ("10.23/16 link#4 U utun3", "", "172.16.0.1", None),
            ("10.23/16 link#4 U utun3", "", "169.254.10.2", None),
            ("10.23/16 link#4 U utun4", "", "10.1.1.2", None),
            ("10.23/16 link#4 U utun3\ndefault link#4 UG utun3", "", "10.1.1.2", None),
            ("10.23/16 link#4 U utun3\n128/1 link#4 U utun3", "", "10.1.1.2", None),
            ("10.23/16 link#4 U utun3", "default link#4 UG utun3", "10.1.1.2", "utun3"),
            (
                "10.23/16 link#4 U utun3",
                "::/2 link#4 U utun3\n4000::/2 link#4 U utun3",
                "10.1.1.2",
                None,
            ),
            ("10.23/16 link#4 U utun3", "::/1 link#4 U utun3", "10.1.1.2\n inet6 fd00::1", None),
        ]:
            with self.subTest(inet=inet, inet6=inet6, address=address):
                outputs = {"utun3": f"inet {address} -->", "inet": inet, "inet6": inet6}
                self.vpn["output"] = lambda args: outputs[args[-1]]
                self.assertEqual(self.vpn["corporate_interface"](private), expected)


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.vpn = runpy.run_path(str(SOURCE))["main"].__globals__
        self.ns = {}
        exec(self.vpn["PF_CODE"], self.ns)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.marker = self.folder / "pf"
        self.ns["PFSTATE"] = str(self.marker)
        self.anchor = self.ns["ANCHOR"]
        self.loaded = ""
        self.retained_anchor = ""
        self.calls = []
        self.root_rules = 'anchor "com.apple/*" all'
        self.ns.update(pf=self.pf, probe_pf=Mock(), drop_old_states=Mock())
        env = patch.dict("os.environ", SUDO_UID="501")
        env.start()
        self.addCleanup(env.stop)
        (self.folder / "transport.json").write_text('["9.9.9.9"]')
        (self.folder / "guard.json").write_text('{"gateway":"192.0.2.1","tunnels":["utun2"]}')

    def pf(self, *args, rules=None):
        self.calls.append(args)
        if args == ("-sr",):
            return self.root_rules
        if args == ("-a", "com.apple", "-s", "Anchors"):
            return self.anchor if self.loaded else self.retained_anchor
        if args == ("-E",):
            return "Token : 123456"
        if args == ("-s", "info"):
            return "Status: Enabled"
        if args == ("-a", self.anchor, "-sr"):
            return self.loaded
        if args == ("-a", self.anchor, "-R", "-o", "none", "-f", "-"):
            self.loaded = rules
        elif args == ("-a", self.anchor, "-F", "rules"):
            self.loaded = ""
        elif args not in (
            ("-n", "-a", self.anchor, "-R", "-o", "none", "-f", "-"),
            ("-X", "123456"),
        ):
            self.fail(f"unexpected pf command {args}")
        return ""

    def test_isolation_repair_and_emergency_unlock(self):
        guard = self.ns["Guard"]()
        guard.apply(self.folder)
        self.addCleanup(guard.record.close)
        self.assertEqual(self.marker.stat().st_mode & 0o777, 0o600)
        self.assertIn("on utun2 ", self.loaded)
        with self.assertRaises(BlockingIOError):
            self.ns["unlock_pf"]()
        guard.isolate()
        self.assertNotIn("utun", self.loaded)
        self.assertIn("julis-lock", self.loaded)
        guard.apply(self.folder)
        self.loaded = ""
        guard.apply(self.folder)
        self.assertIn("on utun2 ", self.loaded)
        self.assertEqual(self.calls.count(("-E",)), 1)
        self.root_rules = ""
        with self.assertRaisesRegex(RuntimeError, "com.apple"):
            guard.apply(self.folder)
        guard.record.close()
        with patch.dict("os.environ", SUDO_UID="502"), self.assertRaises(RuntimeError):
            self.ns["unlock_pf"]()
        self.assertTrue(self.marker.exists())
        self.ns["unlock_pf"]()
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.loaded, "")
        self.assertEqual(self.calls[-1], ("-X", "123456"))

    def test_restart_adopts_pf_without_flush_even_if_probe_fails(self):
        previous = self.ns["Guard"]()
        previous.apply(self.folder)
        previous.isolate()
        guard = self.ns["Guard"]()
        with self.assertRaises(BlockingIOError):
            guard.adopt()
        previous.record.close()
        with patch.dict("os.environ", SUDO_UID="502"), self.assertRaises(RuntimeError):
            guard.adopt()
        guard.adopt()
        self.addCleanup(guard.record.close)
        (self.folder / "guard.json").write_text('{"gateway":"192.0.2.1","tunnels":[]}')
        self.ns["probe_pf"].side_effect = self.ns["ProbeFailed"]("probe")
        with self.assertRaises(self.ns["ProbeFailed"]):
            guard.apply(self.folder)
        self.assertTrue(self.marker.exists())
        self.assertIn("julis-lock", self.loaded)
        self.assertNotIn("utun", self.loaded)
        self.assertEqual(self.calls.count(("-E",)), 1)
        self.assertNotIn(("-X", "123456"), self.calls)
        self.assertNotIn(("-a", self.anchor, "-F", "rules"), self.calls)
        guard.release()
        self.assertFalse(self.marker.exists())

    def test_rollback_of_failed_first_probe(self):
        self.ns["probe_pf"].side_effect = RuntimeError("no packet")
        with self.assertRaisesRegex(RuntimeError, "no packet"):
            self.ns["Guard"]().apply(self.folder)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.loaded, "")
        self.assertEqual(self.calls[-1], ("-X", "123456"))

    def test_restart_reuses_empty_pf_anchor_after_stop(self):
        for retained in ("", "  000.julis-vpn\n", "  " + self.anchor + "\n"):
            self.retained_anchor = retained
            guard = self.ns["Guard"]()
            guard.apply(self.folder)
            self.assertIn("julis-lock", self.loaded)
            self.assertTrue(self.marker.exists())
            guard.release()
            self.assertFalse(self.marker.exists())
            self.assertEqual(self.loaded, "")
        self.assertEqual(self.calls.count(("-E",)), 3)
        self.assertEqual(self.calls.count(("-X", "123456")), 3)
        self.assertEqual(self.ns["probe_pf"].call_count, 3)

    def test_anchor_name_and_pf_warnings_are_not_rules(self):
        self.retained_anchor = "com.apple/000.julis-vpn-other\n"
        self.assertFalse(self.ns["has_anchor"]())
        exec(self.vpn["PF_CODE"], self.ns)
        with patch(
            "subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0, "  " + self.anchor + "\n", "warning"),
                subprocess.CompletedProcess([], 0, "\n", "warning"),
                subprocess.CompletedProcess([], 0, "", "Token : 123456"),
            ],
        ):
            self.assertEqual(self.ns["anchor_rules"](), "")
            self.assertIn("Token : 123456", self.ns["pf"]("-E"))

    def test_existing_anchor_is_never_replaced(self):
        self.loaded = "foreign rule"
        with self.assertRaises(RuntimeError):
            self.ns["Guard"]().apply(self.folder)
        self.assertNotIn(("-E",), self.calls)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.loaded, "foreign rule")

    def test_external_replacement_during_session_is_not_changed_or_flushed(self):
        guard = self.ns["Guard"]()
        guard.apply(self.folder)
        self.addCleanup(guard.record.close)
        self.loaded = 'block out all label "julis-lock-other"'
        with self.assertRaises(self.ns["AnchorOccupied"]):
            guard.apply(self.folder)
        guard.isolate()
        guard.release()
        self.assertEqual(self.loaded, 'block out all label "julis-lock-other"')
        self.assertNotIn(("-a", self.anchor, "-F", "rules"), self.calls)
        self.assertEqual(self.calls[-1], ("-X", "123456"))

    def test_failed_rule_read_never_overwrites_anchor(self):
        self.retained_anchor = self.anchor
        self.ns["pf"] = Mock(
            side_effect=[self.root_rules, "", self.anchor, RuntimeError("PF read")]
        )
        with self.assertRaisesRegex(RuntimeError, "PF read"):
            self.ns["Guard"]().apply(self.folder)
        self.assertFalse(self.marker.exists())
        self.assertEqual(self.ns["pf"].call_count, 4)

    def test_conflict_reported_without_losing_control_channel(self):
        helper = Mock()
        self.vpn.update(
            checkpoint=Mock(),
            save=Mock(),
            uplink_details=lambda: ("en0", "192.0.2.1", "192.0.2.2"),
            tun_reply=Mock(return_value=b"C"),
        )
        with self.assertRaisesRegex(self.vpn["SupervisorLost"], "уже есть правила PF"):
            self.vpn["sync_guard"](helper, self.folder, [])
        self.assertFalse((self.folder / "guard-checked").exists())

    def private_interface_cycle(self, dns_ok, second=None, woke=False, autojoin=False):
        helper = Mock(guard_tun="utun1", guard_tunnels=["utun1"], guard_probe=None)
        xray = Mock()
        xray.poll.side_effect = [None, None, 1]
        relay = Mock()
        relay.poll.return_value = None
        rules = self.folder / "private-routes.json"
        rules.write_text('{"rules":[{"ip_cidr":[]}]}')
        seen = []

        def sync(process, folder, tunnels, dns_probe=None):
            seen.append((tunnels, dns_probe))
            process.guard_tunnels, process.guard_probe = tunnels, dns_probe

        self.vpn.update(
            checkpoint=Mock(),
            tun_reply=lambda p: None,
            wake_marker=Mock(side_effect=[1, 1, 2 if woke else 1]),
            stable_network=lambda process: ("wifi", 2),
            verify_tunnel=Mock(),
            network_snapshot=Mock(side_effect=[("wifi", 1), ("wifi", 2 if autojoin else 1)]),
            verify_routes=Mock(), verify_dns=Mock(), trace=Mock(),
            system_dns_ready=lambda: True,
            private_connection=Mock(side_effect=[("utun3", "10.0.0.4"), second]),
            corp_dns_ok=Mock(return_value=dns_ok),
            save=Mock(),
            run=Mock(),
            launch=Mock(return_value=relay),
            socks=Mock(return_value=True),
            networks_on=Mock(return_value=[]),
            close_child=Mock(),
            say=Mock(),
            sync_guard=sync,
        )
        config = {"kill_switch": True, "private_network": {"dns": "10.0.0.2"}, "expected_ip": "192.0.2.4"}
        with (
            patch("time.monotonic", return_value=0) as clock,
            patch("time.sleep", side_effect=lambda _: setattr(clock, "return_value", 5)),
        ):
            self.vpn["monitor"](self.folder, 1, "", rules, helper, xray, config, ("wifi", 1))
        if dns_ok and second:
            self.assertIsNone(helper.private_offline)
        elif dns_ok:
            self.assertIsInstance(helper.private_offline, self.vpn["OfflineProxy"])
        return seen, relay

    def test_autojoin_keeps_confirmed_private_proxy_and_guard(self):
        seen, relay = self.private_interface_cycle(True, ("utun3", "10.0.0.4"), autojoin=True)
        self.assertEqual(seen, [(["utun1"], ("utun3", "10.0.0.2")), (["utun1", "utun3"], None)])
        self.vpn["launch"].assert_called_once()
        self.vpn["corp_dns_ok"].assert_called_once()
        self.vpn["verify_tunnel"].assert_not_called()
        self.vpn["trace"].assert_called_once()
        self.vpn["close_child"].assert_called_once_with(relay)  # Выход из monitor.

    def test_wake_without_guard_revalidates_before_main_check(self):
        old = ("utun4", "10.1.0.2")
        for connection, dns_ok, expected in [
            (old, True, ["probe", "dns", "verify", "close-old"]),
            (old, False, ["probe", "close-old", "verify"]),
            (None, False, ["close-old", "verify"]),
            (("utun4", "10.1.0.3"), True,
             ["close-old", "probe", "start", "dns", "verify", "close-new"]),
            (("utun5", "10.1.0.2"), True,
             ["close-old", "probe", "start", "dns", "verify", "close-new"]),
        ]:
            with self.subTest(connection=connection, dns_ok=dns_ok):
                rules = self.folder / "private-routes.json"
                rules.write_text('{"rules":[{"ip_cidr":[]}]}')
                events = []
                first, second, xray = Mock(), Mock(), Mock()
                first.poll.return_value = second.poll.return_value = None
                xray.poll.side_effect = [None, 0]
                self.vpn.update(
                    checkpoint=Mock(), tun_reply=lambda p: None, say=Mock(),
                    network_snapshot=lambda: "wifi", stable_network=lambda p: "wifi",
                    wake_marker=Mock(side_effect=[1, 2]),
                    verify_tunnel=lambda *a, **k: events.append("verify"),
                    private_connection=lambda p: connection,
                    corp_dns_ok=lambda *a: events.append("probe") or dns_ok,
                    private_dns_ready=lambda p: events.append("dns") or True,
                    start_private_proxy=lambda *a: events.append("start") or second,
                    close_child=lambda p: events.append("close-old" if p is first else "close-new"),
                    networks_on=lambda *a: [], sync_guard=Mock(side_effect=AssertionError()),
                )
                config = {"kill_switch": False, "private_network": {"dns": "10.0.0.2"}}
                with patch("time.sleep"):
                    self.vpn["monitor"](self.folder, 1, "", rules, Mock(), xray, config, "wifi",
                                        initial=(first, old))
                self.assertEqual(events, expected)

    def test_private_dns_rechecked_after_wake_or_same_interface_with_new_address(self):
        for woke, address in [(True, "10.0.0.4"), (False, "10.0.0.5")]:
            seen, _ = self.private_interface_cycle(True, ("utun3", address), woke)
            self.assertEqual(self.vpn["corp_dns_ok"].call_count, 2)
            self.assertEqual(seen[-2], (["utun1"], ("utun3", "10.0.0.2")))
            self.assertEqual(seen[-1], (["utun1", "utun3"], None))

    def test_failed_private_dns_never_allows_the_whole_interface(self):
        seen, _ = self.private_interface_cycle(False)
        self.assertEqual(seen, [(["utun1"], ("utun3", "10.0.0.2")), (["utun1"], None)])
        self.vpn["launch"].assert_not_called()

    def test_private_interface_allowed_only_while_connected(self):
        seen, relay = self.private_interface_cycle(True)
        self.assertEqual(
            seen,
            [
                (["utun1"], ("utun3", "10.0.0.2")),
                (["utun1", "utun3"], None),
                (["utun1"], None),
            ],
        )
        self.vpn["close_child"].assert_called_once_with(relay)

    def test_outbound_probe_counter_only(self):
        self.ns["pf"] = Mock(
            return_value="julis-lock 888 800 0 0 0 800 0\njulis-probe 12 3 0 1 0 2 0"
        )
        self.assertEqual(self.ns["blocked_packets"](), 2)

    def test_existing_dns_and_physical_connections(self):
        rows = """ALL udp 192.0.2.7:40400 -> 192.0.2.1:53
ALL tcp 192.0.2.7:40401 -> 9.9.9.9:443
ALL tcp 192.0.2.7:40402 -> 1.1.1.1:443
ALL tcp 172.16.0.1:40403 -> 8.8.8.8:443
ALL udp 2001:db8::1[9001] -> 2001:db8::5[853]"""
        ips = "en0: flags\n inet 192.0.2.7 \n inet6 2001:db8::1 \nutun5: flags\n inet 172.16.0.1 "
        exec(self.vpn["PF_CODE"], self.ns)
        states = iter([rows, ""])
        self.ns["pf"] = Mock(side_effect=lambda *args: next(states) if args == ("-ss",) else "")
        with patch("subprocess.check_output", return_value=ips):
            self.ns["drop_old_states"](["9.9.9.9"])
        killed = {c.args for c in self.ns["pf"].call_args_list if c.args[0] == "-k"}
        self.assertEqual(
            killed,
            {
                ("-k", "192.0.2.7", "-k", "192.0.2.1"),
                ("-k", "192.0.2.7", "-k", "1.1.1.1"),
                ("-k", "2001:db8::1", "-k", "2001:db8::5"),
            },
        )

    def test_policy_scopes_dns_and_rejects_injection(self):
        rules = self.ns["firewall_rules"]
        peers = ["9.9.9.9", "2606:4700:4700::1111"]
        for invalid in ("en0", "utun1\npass all", "utun*"):
            with self.assertRaises(ValueError):
                rules(peers, [invalid], 1234, "192.0.2.1")
        text = rules(peers, ["utun4"], 1234, "192.0.2.1", ("utun5", "10.0.0.2"))
        self.assertIn("on utun5 inet proto { tcp udp } to 10.0.0.2 port 53", text)
        self.assertNotIn("on utun5 all", text)
        self.assertIn("user 0 group 1234", text)
        self.assertTrue(
            text.endswith('block drop out quick all ! tagged JULIS_OK label "julis-lock"\n')
        )
        if Path("/sbin/pfctl").exists():
            parsed = subprocess.run(
                ["/sbin/pfctl", "-nv", "-a", self.anchor, "-R", "-o", "none", "-f", "-"],
                input=text,
                text=True,
                capture_output=True,
                check=True,
            )
            self.assertIn('label "julis-lock"', parsed.stdout)
            self.assertIn('label "julis-probe"', parsed.stdout)


class DoctorTests(unittest.TestCase):
    def setUp(self):
        self.vpn = runpy.run_path(str(SOURCE))["doctor"].__globals__
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.settings_path = Path(temp.name) / "settings.json"
        self.routing_path = Path(temp.name) / "routing.json"
        self.config = {
            "provider": {"type": "socks5", "port": 1080},
            "expected_ip": "192.0.2.27",
            "private_network": {
                "client": "manual",
                "domains": ["private.example.org"],
                "dns": "10.0.0.2",
            },
        }
        source = (SOURCE.parent / "examples/xray.example.json").read_text()
        profile = Mock()
        profile.read_text.return_value = source.replace("REPLACE_WITH_", "TEST_")
        self.messages = []
        self.vpn.update(
            settings=lambda: self.config,
            SETTINGS=self.settings_path,
            STATE=self.settings_path.with_name("restore.json"),
            HAPP_ROUTING=self.routing_path,
            BASE=Mock(glob=Mock(return_value=[])),
            XCONF=profile,
            XRAY="/bin/sh",
            SING="/bin/sh",
            PF_STATE=Mock(exists=Mock(return_value=False)),
            doctor_session_active=Mock(return_value=False),
            socks=Mock(return_value=False),
            corporate_interface=Mock(return_value=None),
            route_if=Mock(return_value="utun2"),
            system_dns_ready=Mock(return_value=True),
            say=self.messages.append,
        )
        for name in (
            "select_xray_port",
            "launch",
            "update_rules",
            "trace",
            "corp_dns_ok",
            "verify_dns",
        ):
            forbidden = Mock()
            self.vpn[name] = forbidden
            self.addCleanup(forbidden.assert_not_called)

    def diagnose(self, expected):
        self.assertEqual(self.vpn["doctor"](), expected, self.messages)
        text = "\n".join(self.messages)
        for secret in (
            "192.0.2.27",
            "private.example.org",
            "10.0.0.2",
            "/private/",
            "secret-token",
        ):
            self.assertNotIn(secret, text)
        return text

    def test_idle_vpn_and_offline_private_network_are_normal(self):
        with patch("subprocess.run") as command:
            text = self.diagnose(0)
        command.assert_not_called()
        self.assertIn("остановлен", text)
        self.assertIn("частная сеть не обнаружена", text)
        self.vpn["route_if"].assert_not_called()
        self.vpn["system_dns_ready"].assert_not_called()

    def test_active_vpn_requires_dns_and_both_routes(self):
        self.vpn["doctor_session_active"].return_value = True
        self.vpn["socks"].return_value = True
        self.vpn["route_if"].side_effect = ["utun2", "utun2", "en0"]
        self.vpn["system_dns_ready"].return_value = False
        text = self.diagnose(1)
        self.assertIn("[OK] Контрольный маршрут IPv4", text)
        self.assertIn("[Ошибка] Маршрут IPv6", text)
        self.assertIn("[Ошибка] Системный DNS", text)

    def test_diagnostics_redact_client_and_profile_errors(self):
        self.config["provider"] = {"type": "happ"}
        failure = ValueError("/private/secret-token private.example.org")
        self.vpn["XCONF"].read_text.side_effect = failure
        self.vpn.update(happ_bundle_version=lambda: "1.0", prefs=Mock(side_effect=failure))
        text = self.diagnose(1)
        self.assertIn("профиль Xray", text)
        self.assertIn("подписку", text)
        self.vpn["socks"].assert_not_called()

    def test_happ_version_and_socks_fallback_do_not_disclose_untrusted_text(self):
        self.config["provider"] = {"type": "happ"}
        self.vpn.update(
            happ_bundle_version=Mock(side_effect=["1.2.3", "secret-token", ValueError("/private/")]),
            prefs=lambda: {self.vpn["TUN"]: False},
        )
        self.assertIn("Happ 1.2.3", self.diagnose(0))
        self.diagnose(0)
        self.assertIn("provider.type=socks5", self.diagnose(1))

    def test_happ_doctor_lists_numeric_ids_and_updates_only_selection_once(self):
        self.config["provider"] = {"type": "happ", "subscription_id": "11"}
        raw = dict(self.config, extra="secret-token")
        self.settings_path.write_text(json.dumps(raw))
        self.routing_path.write_text(json.dumps({
            "subConfigs": [{"subscriptionId": i} for i in (0, 11, "-22", True, "secret-token")],
            "routings": [{"subscriptionId": 11}, {"subscriptionId": 33}, None],
        }))
        self.vpn.update(happ_bundle_version=lambda: "4.8.17", prefs=lambda: {
            "Preferences.lastSubscription": -22,
            "Preferences.Subscriptions.subsCollapsedSections": '[11, 44, "secret-token"]',
        })
        text = self.diagnose(0)
        self.assertIn("ID -22 (выбрана)", text)
        for item in ("11", "33", "44"):
            self.assertEqual(text.count("ID " + item), 1)
        self.assertNotIn("ID 0", text)
        self.assertEqual(text.count(" ·  ID "), 4)
        self.config["provider"]["subscription_id"] = "-22"
        self.assertEqual(json.loads(self.settings_path.read_bytes()), raw)
        self.assertEqual(self.settings_path.stat().st_mode & 0o777, 0o600)
        with patch("os.replace") as replace:
            self.diagnose(0)
            replace.assert_not_called()

    def test_happ_doctor_does_not_save_unconfirmed_selection_after_crash(self):
        self.config["provider"] = {"type": "happ", "subscription_id": "11"}
        self.settings_path.write_text(json.dumps(self.config))
        self.vpn["STATE"].write_text('{"keys":{"Preferences.lastSubscription":11}}')
        self.vpn.update(happ_bundle_version=lambda: "4.8.17", prefs=lambda: {
            "Preferences.lastSubscription": -22,
        })
        self.assertIn("не завершено", self.diagnose(0))
        self.assertEqual(json.loads(self.settings_path.read_text())["provider"]["subscription_id"], "11")

    def test_happ_doctor_accepts_selection_without_index_and_handles_first_import(self):
        self.config["provider"] = {"type": "happ"}
        self.settings_path.write_text(json.dumps(self.config))
        self.routing_path.write_text("invalid secret-token")
        self.vpn.update(happ_bundle_version=lambda: "4.8.17", prefs=lambda: {
            "Preferences.lastSubscription": "123",
            "Preferences.Subscriptions.subsCollapsedSections": "invalid secret-token",
        })
        self.assertIn("ID 123 (выбрана)", self.diagnose(0))
        self.assertEqual(json.loads(self.settings_path.read_bytes())["provider"]["subscription_id"], "123")

    def test_happ_doctor_does_not_clear_pin_or_overwrite_concurrent_selection(self):
        self.config["provider"] = {"type": "happ", "subscription_id": "11"}
        self.vpn["happ_bundle_version"] = lambda: "4.8.17"
        for selected in (None, "", True, "secret-token", 44):
            with self.subTest(selected=selected):
                source = json.dumps({"provider": {"type": "happ", "subscription_id": "33" if selected == 44 else "11"}})
                self.settings_path.write_text(source)
                self.vpn["prefs"] = lambda: {
                    self.vpn["TUN"]: False, "Preferences.lastSubscription": selected,
                }
                self.diagnose(1)
                self.assertEqual(self.settings_path.read_text(), source)

    def test_stale_record_requires_explicit_unlock(self):
        self.vpn["PF_STATE"].exists.return_value = True
        with patch("subprocess.run") as command:
            self.assertIn("julis-vpn unlock", self.diagnose(1))
        command.assert_not_called()

    def test_running_with_unreadable_pf_never_claims_protection(self):
        self.config["kill_switch"] = True
        self.vpn["doctor_session_active"].return_value = True
        self.vpn["socks"].return_value = True
        self.vpn["PF_STATE"].exists.return_value = True
        with patch("subprocess.run", side_effect=PermissionError("secret-token")) as command:
            text = self.diagnose(0)
        self.assertEqual(command.call_args.args[0], ["/sbin/pfctl", "-s", "info"])
        self.assertTrue(command.call_args.kwargs["capture_output"])
        self.assertIn("не подтверждена", text)
        self.assertNotIn("[OK] PF", text)

    def test_only_one_recent_helper_check_is_reported_as_historical(self):
        self.vpn["doctor_session_active"].return_value = True
        self.vpn["socks"].return_value = True
        self.vpn["PF_STATE"].exists.return_value = True
        self.vpn["doctor_pf_rules"] = Mock(side_effect=PermissionError("/private/secret-token"))

        def mark(age):
            path = Mock()
            path.parent.is_symlink.return_value = path.is_symlink.return_value = False
            path.is_file.return_value = True
            path.stat.return_value = Mock(st_size=0, st_mtime=100 - age)
            return path

        cases = [([0], True), ([45, 80], True), ([46], False), ([-1], False), ([1, 2], False)]
        for ages, recent in cases:
            with self.subTest(ages=ages), patch("time.time", return_value=100):
                self.messages.clear()
                self.vpn["BASE"].glob.return_value = [mark(age) for age in ages]
                text = self.diagnose(0)
                self.assertEqual("последние 45 секунд" in text, recent)
                self.assertIn("не подтверждена", text)
                self.assertNotIn("[OK] PF", text)

    def test_readable_pf_checks_the_hook_and_the_rule_without_printing_them(self):
        self.vpn["doctor_session_active"].return_value = True
        self.vpn["socks"].return_value = True
        self.vpn["PF_STATE"].exists.return_value = True
        status = Mock(stdout="Status: Enabled")
        hook = Mock(stdout='anchor "com.apple/*" all')
        rule = Mock(stdout='block drop out quick all label "julis-lock"\nsecret-token')
        with patch("subprocess.run", side_effect=[status, hook, rule]):
            self.assertIn("[OK] PF", self.diagnose(0))
        with patch("subprocess.run", side_effect=[status, Mock(stdout="other")]):
            self.assertIn("неактивно", self.diagnose(1))

    def test_running_with_disabled_pf_or_missing_record_is_an_error(self):
        self.config["kill_switch"] = True
        self.vpn["doctor_session_active"].return_value = True
        self.vpn["socks"].return_value = True
        self.assertIn("запись отсутствует", self.diagnose(1))
        self.vpn["PF_STATE"].exists.return_value = True
        with patch("subprocess.run", return_value=Mock(stdout="Status: Disabled")):
            self.assertIn("неактивно", self.diagnose(1))


if __name__ == "__main__":
    unittest.main()
