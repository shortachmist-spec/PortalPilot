"""Tests for the guided sign-in, against a local server that plays the portal."""

import contextlib
import io
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
from urllib.parse import parse_qs

import portalpilot

LOGIN_PAGE = """
<html><head><title>x</title><script>ignored()</script></head><body>
<h1>Dorm network</h1><p>Please accept the rules.\x1b[2J</p>
<a href="/terms">Terms of use</a>
<form action="/submit" method="post">
  <input type="hidden" name="token" value="abc">
  <input name="username">
  <input type="password" name="password">
  <select name="building"><option value="a">A</option><option value="b">B</option></select>
  <input type="checkbox" name="accept">
  <input type="submit" name="go" value="Sign in">
</form></body></html>
"""


class Portal(BaseHTTPRequestHandler):
    pages: dict = {}
    received: list = []

    def do_GET(self):
        self._reply(self.pages.get(self.path.split("?")[0], "Not found"))

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        data = parse_qs(self.rfile.read(length).decode())
        self.received.append((data, self.headers.get("Cookie")))
        self._reply("<p>Welcome</p>")

    def _reply(self, body):
        self.send_response(200)
        self.send_header("Set-Cookie", "session=1")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


class LoginTests(unittest.TestCase):
    def setUp(self):
        Portal.received = []
        Portal.pages = {"/": LOGIN_PAGE}
        self.server = HTTPServer(("127.0.0.1", 0), Portal)
        thread = threading.Thread(target=self.server.serve_forever)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_port}/"

    def run_login(self, answers, secret="s3cret-pass"):
        """Answer the questions in order and return (sent, output)."""
        replies = iter(answers)
        output = io.StringIO()
        offline = mock.patch.object(
            portalpilot, "detect", return_value=portalpilot.Detection("offline")
        )
        with offline, contextlib.redirect_stdout(output):
            sent = portalpilot.login(
                self.url, ask=lambda _: next(replies), ask_secret=lambda _: secret
            )
        return sent, output.getvalue()

    def test_sends_answers_with_cookie(self):
        sent, output = self.run_login(["kim", "2", "y", "y"])
        self.assertTrue(sent)
        data, cookie = Portal.received[0]
        self.assertEqual(
            data,
            {
                "token": ["abc"],
                "username": ["kim"],
                "password": ["s3cret-pass"],
                "building": ["b"],
                "accept": ["on"],
                "go": ["Sign in"],
            },
        )
        self.assertEqual(cookie, "session=1")
        self.assertNotIn("s3cret-pass", output)

    def test_nothing_is_sent_without_yes(self):
        sent, output = self.run_login(["kim", "", "y", ""])
        self.assertFalse(sent)
        self.assertEqual(Portal.received, [])
        self.assertIn("Nothing was sent", output)

    def test_box_is_not_ticked_automatically(self):
        self.run_login(["kim", "", "", "y"])
        data, _ = Portal.received[0]
        self.assertNotIn("accept", data)
        self.assertEqual(data["building"], ["a"])

    def test_shows_page_safely_and_warns_without_encryption(self):
        _, output = self.run_login(["kim", "", "", "n"])
        self.assertIn("Please accept the rules.", output)
        self.assertIn(self.url + "terms", output)
        self.assertIn("not encrypted", output)
        self.assertNotIn("\x1b", output)
        self.assertNotIn("ignored()", output)

    def test_follows_meta_refresh(self):
        Portal.pages = {
            "/": '<meta http-equiv="refresh" content="0; url=/real">',
            "/real": LOGIN_PAGE,
        }
        sent, _ = self.run_login(["kim", "", "y", "y"])
        self.assertTrue(sent)

    def test_page_without_form(self):
        Portal.pages = {"/": "<div id=app></div><script>render()</script>"}
        sent, output = self.run_login([])
        self.assertFalse(sent)
        self.assertIn("JavaScript", output)

    def test_form_with_unsafe_target_is_refused(self):
        Portal.pages = {"/": '<form action="file:///etc/passwd"><input name=a></form>'}
        sent, output = self.run_login([])
        self.assertFalse(sent)
        self.assertIn("will not use", output)

    def test_disabled_fields_are_not_sent(self):
        Portal.pages = {
            "/": '<form method="post"><input name="a" value="1">'
            '<input type="hidden" name="b" value="2" disabled>'
            '<button name="c" value="3" disabled>Off</button>'
            '<button name="d" value="4">On</button></form>'
        }
        self.run_login(["", "y"])
        data, _ = Portal.received[0]
        self.assertEqual(data, {"a": ["1"], "d": ["4"]})

    def test_selected_option_without_value_is_the_default(self):
        Portal.pages = {
            "/": '<form method="post"><select name="s">'
            "<option>One</option><option selected>Two</option></select></form>"
        }
        self.run_login(["", "y"])
        data, _ = Portal.received[0]
        self.assertEqual(data, {"s": ["Two"]})

    def test_base_address_of_the_page_is_used(self):
        Portal.pages = {
            "/": '<base href="/portal/"><a href="terms">Terms</a>'
            '<form action="go"><input name="a"></form>'
        }
        _, output = self.run_login(["x", "n"])
        self.assertIn(self.url + "portal/terms", output)

    def questions(self, html, answers):
        """Return the questions asked for a page, with everything printed."""
        Portal.pages = {"/": html}
        asked = []
        replies = iter(answers)

        def ask(question):
            asked.append(question)
            return next(replies)

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            portalpilot.login(self.url, ask=ask, ask_secret=ask)
        return asked, output.getvalue()

    def test_questions_use_the_labels_of_the_page(self):
        asked, _ = self.questions(
            '<form><label for="u">Room number:</label><input id="u" name="f1">'
            '<label>Access code <input type="password" name="f2"></label>'
            '<input name="f3" placeholder="E-mail">'
            '<label><input type="checkbox" name="f4"> I accept the rules</label>'
            '<input name="f5"></form>',
            ["", "", "", "", "", "n"],
        )
        self.assertEqual(
            asked[:5],
            [
                "Room number (f1): ",
                "Access code (f2) (hidden): ",
                "E-mail (f3): ",
                "Tick the box 'I accept the rules (f4)'? [y/N] ",
                "f5: ",
            ],
        )

    def test_choices_show_their_text(self):
        _, output = self.questions(
            '<form><select name="s"><option value="1">North house</option></select>'
            '<input type="radio" name="r" value="7" id="a"><label for="a">One day</label>'
            "</form>",
            ["", "", "n"],
        )
        self.assertIn("1. North house", output)
        self.assertIn("1. One day", output)

    def test_portal_that_answers_in_place_can_be_opened(self):
        # The login page comes back directly, without a redirect or an address.
        real_detect = portalpilot.detect
        probes = [(self.url, 204, "")]
        with mock.patch.object(
            portalpilot, "detect", lambda **_: real_detect(probes=probes)
        ), mock.patch.object(portalpilot, "login", return_value=False) as login:
            with contextlib.redirect_stdout(io.StringIO()):
                portalpilot.main(["login"])
        self.assertEqual(login.call_args.args[0], self.url)

    def test_address_must_be_web_address(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(portalpilot.main(["login", "--url", "file:///etc/passwd"]), 2)


if __name__ == "__main__":
    unittest.main()
