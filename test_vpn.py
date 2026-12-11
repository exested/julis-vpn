"""Локальные проверки без изменения сети и без пользовательских конфигов."""

from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

SOURCE = Path(__file__).with_name("julis-vpn")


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
                    cwd=SOURCE.parent, check=True, capture_output=True,
                )

            init()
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
        self.assertEqual(profile["dns"]["servers"][1]["detour"], "private")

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

    def test_restart_waits_for_previous_session(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            stop = folder / "stop.request"
            events = []

            def lock(file, flags):
                if flags & self.vpn["fcntl"].LOCK_NB:
                    raise BlockingIOError
                self.assertTrue(stop.exists())
                events.append("released")

            self.vpn.update(
                BASE=folder,
                STOP=stop,
                STATE=folder / "restore.json",
                check_setup=Mock(),
                settings=lambda: {},
                say=Mock(),
                xray_profile=Mock(),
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

    def test_watcher_cleans_only_added_routes_and_temporary_dns(self):
        # Имитируем завершение родительского процесса после включения DNS.
        events = []
        child, store = Mock(), Mock()
        child.poll.return_value = store.poll.return_value = None
        child.returncode = 0
        store.stdin.close.side_effect = lambda: events.append("dns closed")
        child.terminate.side_effect = lambda: events.append("tun stopped")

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
                patch("os.dup2"),
                patch("os.read", side_effect=[b"S", b"B", b""]),
                patch("select.select", return_value=([0], [], [])),
                patch("signal.signal"),
                patch("subprocess.Popen", side_effect=[child, store]),
                patch("subprocess.run", side_effect=route),
                patch(
                    "subprocess.check_output",
                    side_effect=["default 192.0.2.1 UG en0", "status: active", ""],
                ),
                self.assertRaises(SystemExit) as result,
            ):
                exec(self.vpn["WATCH"], {})
        self.assertEqual(result.exception.code, 0)
        self.assertIn("/DNS temporary", store.stdin.write.call_args.args[0])
        self.assertLess(events.index("dns closed"), events.index("tun stopped"))
        deleted = [cmd for cmd in events if "delete" in cmd]
        self.assertEqual(len(deleted), 3)
        self.assertTrue(all("-ifscope" in cmd and "64.0.0.0/2" not in cmd for cmd in deleted))


if __name__ == "__main__":
    unittest.main()
