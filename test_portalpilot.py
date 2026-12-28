"""Run with: python -m unittest"""

import contextlib
import io
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import portalpilot


class DetectTests(unittest.TestCase):
    """Run detection against a local server that plays the network."""

    def probe(self, status, body="", headers=None, expected=(204, "")):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(status)
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/check"
            return portalpilot.detect(probes=[(url, *expected)], timeout=5)
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_online(self):
        self.assertEqual(self.probe(204).state, "online")

    def test_online_with_expected_body(self):
        result = self.probe(200, "success\n", expected=(200, "success"))
        self.assertEqual(result.state, "online")

    def test_redirect_to_login_page(self):
        result = self.probe(302, headers={"Location": "https://login.example/start?id=1"})
        self.assertEqual(result.state, "portal")
        self.assertEqual(result.login_url, "https://login.example/start?id=1")

    def test_login_page_with_meta_refresh(self):
        page = '<meta http-equiv="Refresh" content="0; URL=http://login.example/">'
        result = self.probe(200, page)
        self.assertEqual(result.state, "portal")
        self.assertEqual(result.login_url, "http://login.example/")

    def test_login_page_without_address(self):
        result = self.probe(511, "<h1>Please sign in</h1>")
        self.assertEqual(result, portalpilot.Detection("portal", None))

    def test_unsafe_address_is_ignored(self):
        result = self.probe(302, headers={"Location": "javascript:alert(1)"})
        self.assertEqual(result, portalpilot.Detection("portal", None))

    def test_server_error_is_not_a_login_page(self):
        self.assertEqual(self.probe(503).state, "offline")

    def test_no_connection(self):
        with HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as server:
            port = server.server_port  # Closed again below, so nothing answers.
        result = portalpilot.detect(probes=[(f"http://127.0.0.1:{port}/", 204, "")], timeout=5)
        self.assertEqual(result.state, "offline")


GOOD_WIFI = """\
network:
  version: 2
  renderer: networkd
  wifis:
    wlan0:
      dhcp4: true
      access-points:
        "Dorm WiFi":
          password: "long enough"
        "Hotel Guest": {}
"""


class NetplanTests(unittest.TestCase):
    def messages(self, text, level="error"):
        return [f.message for f in portalpilot.check_netplan(text) if f.level == level]

    def assert_one_error(self, text, expected):
        messages = self.messages(text)
        self.assertEqual(len(messages), 1, messages)
        self.assertIn(expected, messages[0])

    def device(self, settings):
        return f"network:\n  version: 2\n  ethernets:\n    eth0: {settings}\n"

    def test_good_file(self):
        self.assertEqual(portalpilot.check_netplan(GOOD_WIFI), [])

    def test_good_static_address(self):
        text = self.device(
            "{addresses: [192.168.1.5/24, {10.0.0.5/8: {label: x}}, 'fd00::5/64'],"
            " nameservers: {addresses: [1.1.1.1]}}"
        )
        self.assertEqual(portalpilot.check_netplan(text), [])

    def test_tab(self):
        self.assert_one_error("network:\n\tversion: 2\n", "line 2: indented with a tab")

    def test_missing_network(self):
        self.assert_one_error("version: 2\n", "'network:'")

    def test_wrong_version(self):
        self.assert_one_error("network:\n  version: 1\n", "version must be 2")

    def test_renderer_case(self):
        self.assert_one_error("network:\n  renderer: networkmanager\n", "case matters")

    def test_address_without_prefix(self):
        self.assert_one_error(self.device("{addresses: [192.168.1.5]}"), "/24")

    def test_invalid_address(self):
        self.assert_one_error(self.device("{addresses: [192.168.1.500/24]}"), "not a valid")

    def test_nameserver_with_prefix(self):
        self.assert_one_error(
            self.device("{nameservers: {addresses: [1.1.1.1/32]}}"), "without a prefix"
        )

    def test_dhcp_value(self):
        self.assert_one_error(self.device("{dhcp4: enabled}"), "true or false")

    def test_deprecated_gateway(self):
        text = self.device("{dhcp4: true, gateway4: 192.168.1.1}")
        self.assertIn("deprecated", self.messages(text, "warning")[0])

    def test_wifi_without_dhcp(self):
        text = GOOD_WIFI.replace("      dhcp4: true\n", "")
        self.assertIn("neither DHCP", self.messages(text, "warning")[0])

    def test_wifi_without_access_points(self):
        text = "network:\n  wifis:\n    wlan0: {dhcp4: true}\n"
        self.assertIn("access-points", self.messages(text, "warning")[0])

    def test_short_password_is_reported_but_not_shown(self):
        text = GOOD_WIFI.replace("long enough", "hunter2")
        self.assert_one_error(text, "8 to 63 characters")
        self.assertNotIn("hunter2", self.messages(text)[0])

    def test_yaml_error_does_not_show_password(self):
        # An unquoted * starts a YAML alias, whose name is in the parser's message.
        text = GOOD_WIFI.replace('"long enough"', "*secretpass")
        self.assert_one_error(text, "not valid YAML")
        self.assertNotIn("secretpass", self.messages(text)[0])


class ExampleTests(unittest.TestCase):
    def test_examples_pass_the_check(self):
        files = sorted(Path(__file__).parent.glob("examples/*.yaml"))
        self.assertEqual(len(files), 3)
        for path in files:
            with self.subTest(path.name):
                self.assertEqual(portalpilot.check_netplan(path.read_text("utf-8")), [])


class CommandLineTests(unittest.TestCase):
    def run_netplan(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "config.yaml")
            path.write_text(text, encoding="utf-8")
            path.chmod(0o600)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = portalpilot.main(["netplan", str(path)])
        return code, output.getvalue()

    def test_good_file(self):
        code, output = self.run_netplan(GOOD_WIFI)
        self.assertEqual(code, 0)
        self.assertIn("no known problems", output)

    def test_bad_file(self):
        code, output = self.run_netplan("network:\n  version: 1\n")
        self.assertEqual(code, 1)
        self.assertIn("error: network.version", output)

    def test_missing_file(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(portalpilot.main(["netplan", "does-not-exist.yaml"]), 2)


if __name__ == "__main__":
    unittest.main()
