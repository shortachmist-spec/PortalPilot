"""PortalPilot: find network login pages and common Netplan mistakes.

Usage:
    portalpilot detect
    portalpilot login [--url ADDRESS]
    portalpilot netplan [FILE ...]
"""

from __future__ import annotations

import argparse
import http.client
import http.cookiejar
import ipaddress
import re
import stat
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from getpass import getpass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlencode, urljoin, urlsplit

try:
    import yaml
except ImportError:  # "detect" must also work on a server that cannot install it.
    yaml = None

__version__ = "0.1.0.dev0"

# Plain HTTP on purpose: a login page can only intercept unencrypted requests.
# Each entry is (address, expected status, expected body).
PROBES = (
    ("http://connectivitycheck.gstatic.com/generate_204", 204, ""),
    ("http://detectportal.firefox.com/success.txt", 200, "success"),
)
MAX_BODY = 64 * 1024

ONLINE, PORTAL, OFFLINE = "online", "portal", "offline"
EXIT_CODES = {ONLINE: 0, PORTAL: 1, OFFLINE: 3}


# --- Login page detection ---------------------------------------------------


@dataclass
class Detection:
    state: str
    login_url: str | None = None
    # Set if the login page came back in place of the test page, without a redirect.
    page_url: str | None = field(default=None, compare=False)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class _MetaRefresh(HTMLParser):
    """Find the target of <meta http-equiv="refresh" content="0; url=...">."""

    target: str | None = None

    def handle_starttag(self, tag, attrs):
        values = {name: value or "" for name, value in attrs}
        if tag != "meta" or values.get("http-equiv", "").lower() != "refresh":
            return
        match = re.search(r"url\s*=\s*['\"]?([^'\"]+)", values.get("content", ""), re.I)
        if match and self.target is None:
            self.target = match.group(1).strip()


def _fetch(url: str, timeout: float) -> tuple[int, str | None, str]:
    """Return (status, Location header, body) without following redirects."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect()
    )
    request = urllib.request.Request(url, headers={"Cache-Control": "no-cache"})
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error  # Redirects and error statuses still carry a response.
    with response:
        body = response.read(MAX_BODY).decode("utf-8", "replace")
        return response.status, response.headers.get("Location"), body


def _clean_url(base: str, target: str | None) -> str | None:
    """Resolve a URL sent by the network and make it safe to print."""
    if not target:
        return None
    try:
        url = urljoin(base, target)
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return "".join(char for char in url if char.isprintable())


def detect(probes=PROBES, timeout: float = 5.0) -> Detection:
    """Check whether the network is open, behind a login page, or offline."""
    for url, expected_status, expected_body in probes:
        try:
            status, location, body = _fetch(url, timeout)
        except (OSError, http.client.HTTPException, ValueError):
            continue
        if status == expected_status and body.strip() == expected_body:
            return Detection(ONLINE)
        if 300 <= status < 400 or status in (200, 511):
            parser = _MetaRefresh()
            parser.feed(body)
            login_url = _clean_url(url, location) or _clean_url(url, parser.target)
            in_place = url if status in (200, 511) and not login_url else None
            return Detection(PORTAL, login_url, in_place)
        # Any other status is probably a problem with the probe: try the next.
    return Detection(OFFLINE)


# --- Guided sign-in ---------------------------------------------------------

MAX_PAGE = 512 * 1024
MAX_STEPS = 5
TEXT_LINES = 30


def _safe(text: str) -> str:
    """Remove control characters, so a page cannot manipulate the terminal."""
    return "".join(char for char in text if char.isprintable())


@dataclass
class Field:
    name: str
    kind: str  # "text", "password", "hidden", "checkbox", "radio", "select", ...
    value: str = ""
    checked: bool = False
    options: tuple = ()
    names: tuple = ()  # what the page shows for each option
    id: str = ""
    label: str = ""  # text of the <label>, placeholder or aria-label


@dataclass
class Form:
    action: str
    method: str
    fields: list
    button: tuple | None = None  # (name, value) of the first submit button


class _Page(HTMLParser):
    """Collect forms and readable text from a login page."""

    SKIP = ("script", "style", "title")

    def __init__(self):
        super().__init__()
        self.forms: list[Form] = []
        self.text: list[str] = []
        self.links: list[str] = []
        self.base: str | None = None  # from <base href="...">
        self.labels: dict[str, str] = {}  # <label for="id">
        self._label: tuple | None = None  # (for, text parts, fields inside)
        self._in_option = False
        self._option_selected = False
        self._form: Form | None = None
        self._select: Field | None = None
        self._selected = False
        self._textarea: Field | None = None
        self._option: str | None = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        values = {name: value or "" for name, value in attrs}
        if tag in self.SKIP:
            self._skip += 1
        elif tag == "base" and values.get("href") and self.base is None:
            self.base = values["href"]
        elif tag == "label":
            self._label = (values.get("for", ""), [], [])
        elif tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "form":
            method = values.get("method", "get").lower()
            self._form = Form(values.get("action", ""), method, [])
            self.forms.append(self._form)
        elif self._form is None:
            return
        elif "disabled" in values and tag in ("input", "button", "select", "textarea"):
            return  # A browser does not send disabled fields either.
        elif tag == "input":
            self._add_input(values)
        elif tag == "button" and values.get("type", "submit").lower() == "submit":
            self._add_button(values)
        elif tag == "select" and values.get("name"):
            self._select = Field(values["name"], "select")
            self._selected = False
            self._add_field(self._select, values)
        elif tag == "option" and self._select:
            value = values.get("value")
            self._option = value
            self._option_selected = "selected" in values
            self._in_option = True
            if value is not None:
                self._add_option(value, "selected" in values)
        elif tag == "textarea" and values.get("name"):
            self._textarea = Field(values["name"], "text")
            self._add_field(self._textarea, values)

    def _add_input(self, values):
        kind = values.get("type", "text").lower()
        name = values.get("name", "")
        if kind in ("submit", "image"):
            self._add_button(values)
        elif name and kind not in ("button", "reset", "file"):
            default = "on" if kind in ("checkbox", "radio") else ""
            item = Field(name, kind, values.get("value", default), "checked" in values)
            self._add_field(item, values)

    def _add_field(self, field, values):
        field.id = values.get("id", "")
        field.label = values.get("aria-label") or values.get("placeholder", "")
        self._form.fields.append(field)
        if self._label:
            self._label[2].append(field)

    def _add_button(self, values):
        if values.get("name") and self._form.button is None:
            self._form.button = (values["name"], values.get("value", ""))

    def _add_option(self, value, selected):
        self._select.options += (value,)
        self._select.names += (value,)
        if selected or (len(self._select.options) == 1 and not self._selected):
            self._select.value = value
            self._selected = self._selected or selected

    def handle_endtag(self, tag):
        if tag in self.SKIP:
            self._skip = max(0, self._skip - 1)
        elif tag == "form":
            self._form = None
        elif tag == "select":
            self._select = None
        elif tag == "textarea":
            self._textarea = None
        elif tag == "option":
            self._in_option = False
        elif tag == "label" and self._label:
            target, parts, fields = self._label
            text = " ".join(parts).rstrip(" :*")
            if text and target:
                self.labels[target] = text
            elif text:
                for field in fields:
                    field.label = text
            self._label = None

    def handle_data(self, data):
        if self._textarea:
            self._textarea.value += data
            return
        text = " ".join(_safe(part) for part in data.split())
        if not text or self._skip:
            return
        if self._select and self._option is None:
            self._add_option(text, self._option_selected)  # <option>No value</option>
            self._option = text
        if self._select and self._in_option:
            self._select.names = self._select.names[:-1] + (text,)
        elif self._label:
            self._label[1].append(text)
        self.text.append(text)


def _open_page(opener, url: str, timeout: float, data: dict | None = None):
    """Return (final URL, page) after following redirects."""
    body = urlencode(data).encode() if data is not None else None
    request = urllib.request.Request(url, data=body)
    try:
        response = opener.open(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error  # Many login pages answer with an error status.
    with response:
        html = response.read(MAX_PAGE).decode("utf-8", "replace")
        final_url = response.geturl()
    page = _Page()
    page.feed(html)
    refresh = _MetaRefresh()
    refresh.feed(html)
    page.refresh = _clean_url(final_url, refresh.target)
    return final_url, page


def _choose_form(forms: list) -> Form | None:
    """Prefer the form that asks for a password, then the one with most fields."""
    if not forms:
        return None
    return max(
        forms,
        key=lambda form: (any(f.kind == "password" for f in form.fields), len(form.fields)),
    )


def _fill_form(form: Form, labels: dict, ask, ask_secret) -> dict:
    """Ask the user for every visible field. Nothing is ticked automatically."""
    data: dict[str, str] = {}
    radios: dict[str, list] = {}
    for field in form.fields:
        # Keep the internal name: a page could label its fields misleadingly.
        text = _safe(labels.get(field.id) or field.label)
        label = f"{text} ({_safe(field.name)})" if text else _safe(field.name)
        if field.kind == "hidden":
            data[field.name] = field.value
        elif field.kind == "radio":
            radios.setdefault(field.name, []).append(field)
        elif field.kind == "checkbox":
            answer = ask(f"Tick the box '{label}'? [y/N] ")
            if answer.strip().lower() in ("y", "yes"):
                data[field.name] = field.value
        elif field.kind == "password":
            data[field.name] = ask_secret(f"{label} (hidden): ")
        elif field.kind == "select":
            data[field.name] = _choose(label, field.options, field.names, field.value, ask)
        else:
            default = f" [{_safe(field.value)}]" if field.value else ""
            data[field.name] = ask(f"{label}{default}: ") or field.value
    for name, choices in radios.items():
        values = tuple(f.value for f in choices)
        default = next((f.value for f in choices if f.checked), values[0])
        shown = tuple(labels.get(f.id) or f.label or f.value for f in choices)
        data[name] = _choose(_safe(name), values, shown, default, ask)
    if form.button:
        data[form.button[0]] = form.button[1]
    return data


def _choose(label: str, options: tuple, names: tuple, default: str, ask) -> str:
    if not options:
        return default
    print(f"{label}:")
    for number, shown in enumerate(names, 1):
        print(f"  {number}. {_safe(shown)}")
    answer = ask(f"Number [{options.index(default) + 1 if default in options else 1}]: ").strip()
    if answer.isdigit() and 1 <= int(answer) <= len(options):
        return options[int(answer) - 1]
    return default


def _show_page(url: str, page: _Page) -> None:
    print(f"\n--- {_safe(url)}")
    for line in page.text[:TEXT_LINES]:
        print(f"  {line}")
    if len(page.text) > TEXT_LINES:
        print("  ... (page text shortened)")
    base = _clean_url(url, page.base) or url
    links = [link for link in (_clean_url(base, href) for href in page.links) if link]
    if links:
        print("Links on this page:")
        for link in links[:8]:
            print(f"  {link}")
    print("---")


def login(url: str, ask=input, ask_secret=getpass, timeout: float = 15.0) -> bool:
    """Walk through the forms of a login page. Return True if one was sent."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
    )
    url, page = _open_page(opener, url, timeout)
    sent = False
    for _ in range(MAX_STEPS):
        form = _choose_form(page.forms)
        if form is None:
            if not page.refresh:
                break
            url, page = _open_page(opener, page.refresh, timeout)
            continue

        # An empty action means the page itself, even if it sets a base address.
        base = _clean_url(url, page.base) or url
        target = _clean_url(base, form.action) if form.action else url
        if target is None:
            print("This form points to an address that PortalPilot will not use.")
            break
        _show_page(url, page)
        data = _fill_form(form, page.labels, ask, ask_secret)

        parts = urlsplit(target)
        print(f"\nYour answers will be sent to: {_safe(parts.netloc)}")
        if parts.scheme != "https":
            print("WARNING: this connection is not encrypted. Others may read what you send.")
        if ask("Send? [y/N] ").strip().lower() not in ("y", "yes"):
            print("Nothing was sent.")
            break

        if form.method == "post":
            url, page = _open_page(opener, target, timeout, data)
        else:
            query = urlencode(data)
            url, page = _open_page(opener, parts._replace(query=query, fragment="").geturl(), timeout)
        sent = True
        if not _choose_form(page.forms) and not page.refresh:
            break
        if detect(timeout=5.0).state == ONLINE:
            break
    if not sent and not _choose_form(page.forms):
        print("No form found. This login page probably needs JavaScript.")
        print("See the README for how to open it from another computer.")
    return sent


# --- Netplan checks ---------------------------------------------------------


@dataclass
class Finding:
    level: str  # "error" or "warning"
    message: str


DEVICE_SECTIONS = ("ethernets", "wifis", "bonds", "bridges", "vlans")
BOOLEANS = {"true", "on", "yes", "y", "false", "off", "no", "n"}
TRUE_VALUES = {"true", "on", "yes", "y"}


def check_netplan(text: str) -> list[Finding]:
    """Check one Netplan file. Messages never contain passwords."""
    for number, line in enumerate(text.splitlines(), 1):
        indent = line[: len(line) - len(line.lstrip())]
        if "\t" in indent and line.strip():
            return [Finding("error", f"line {number}: indented with a tab, use spaces")]

    try:
        # BaseLoader keeps every value as text, as it was written in the file.
        data = yaml.load(text, Loader=yaml.BaseLoader)
    except yaml.YAMLError as error:
        # The parser's own message can quote the file, including passwords.
        mark = getattr(error, "problem_mark", None)
        where = f"near line {mark.line + 1}: " if mark else ""
        return [
            Finding("error", f"{where}not valid YAML, check indentation, colons and quotes")
        ]

    if not data:
        return [Finding("warning", "file is empty")]
    if not isinstance(data, dict) or not isinstance(data.get("network"), dict):
        return [Finding("error", "the top-level 'network:' section is missing or empty")]

    network = data["network"]
    findings: list[Finding] = []
    if network.get("version", "2") != "2":
        findings.append(Finding("error", "network.version must be 2"))
    _check_renderer(network, "network", findings)

    for section in DEVICE_SECTIONS:
        devices = network.get(section)
        if devices is None:
            continue
        if not isinstance(devices, dict):
            findings.append(Finding("error", f"{section}: must contain named interfaces"))
            continue
        for name, device in devices.items():
            where = f"{section}.{name}"
            if not isinstance(device, dict):
                findings.append(Finding("error", f"{where}: has no settings, check indentation"))
                continue
            _check_device(device, where, findings)
            if section == "wifis":
                _check_wifi(device, where, findings)
    return findings


def _check_renderer(settings: dict, where: str, findings: list[Finding]) -> None:
    if settings.get("renderer", "networkd") not in ("networkd", "NetworkManager"):
        findings.append(
            Finding(
                "error",
                f"{where}.renderer: must be 'networkd' or 'NetworkManager' (case matters)",
            )
        )


def _check_device(device: dict, where: str, findings: list[Finding]) -> None:
    _check_renderer(device, where, findings)

    for key in ("dhcp4", "dhcp6"):
        value = device.get(key)
        if value is not None and str(value).lower() not in BOOLEANS:
            findings.append(Finding("error", f"{where}.{key}: must be true or false"))

    for key in ("gateway4", "gateway6"):
        if key in device:
            findings.append(
                Finding("warning", f"{where}.{key}: deprecated, use 'routes' with 'to: default'")
            )

    addresses = device.get("addresses")
    if addresses is not None and not isinstance(addresses, list):
        findings.append(Finding("error", f"{where}.addresses: must be a list"))
    for entry in addresses if isinstance(addresses, list) else []:
        # An entry can also be a mapping with options, such as a label.
        address = next(iter(entry), "") if isinstance(entry, dict) else str(entry)
        if "/" not in address:
            findings.append(
                Finding("error", f"{where}.addresses: '{address}' needs a prefix length such as /24")
            )
        elif not _is_valid(ipaddress.ip_interface, address):
            findings.append(
                Finding("error", f"{where}.addresses: '{address}' is not a valid address")
            )

    nameservers = device.get("nameservers")
    servers = nameservers.get("addresses") if isinstance(nameservers, dict) else None
    for server in servers if isinstance(servers, list) else []:
        if not _is_valid(ipaddress.ip_address, str(server)):
            findings.append(
                Finding(
                    "error",
                    f"{where}.nameservers: '{server}' must be a plain IP address without a prefix",
                )
            )


def _check_wifi(device: dict, where: str, findings: list[Finding]) -> None:
    points = device.get("access-points")
    if not points:
        findings.append(
            Finding("warning", f"{where}: no 'access-points' here, so no Wi-Fi name is set")
        )
        return
    if not isinstance(points, dict):
        findings.append(
            Finding("error", f"{where}.access-points: each Wi-Fi name must end with a colon")
        )
        return

    uses_dhcp = any(str(device.get(key)).lower() in TRUE_VALUES for key in ("dhcp4", "dhcp6"))
    if not uses_dhcp and not device.get("addresses"):
        findings.append(
            Finding("warning", f"{where}: neither DHCP nor a fixed address, try 'dhcp4: true'")
        )

    for ssid, settings in points.items():
        if not isinstance(settings, dict):
            continue
        auth = settings.get("auth")
        auth = auth if isinstance(auth, dict) else {}
        password = auth.get("password", settings.get("password"))
        if password is None or auth.get("key-management", "psk") != "psk":
            continue
        password = str(password)
        is_raw_key = re.fullmatch(r"[0-9a-fA-F]{64}", password)
        if not is_raw_key and not 8 <= len(password.encode()) <= 63:
            findings.append(
                Finding(
                    "error",
                    f"{where}: the password for '{ssid}' must have 8 to 63 characters",
                )
            )


def _is_valid(parse, value: str) -> bool:
    try:
        parse(value)
    except ValueError:
        return False
    return True


# --- Command line -----------------------------------------------------------


def _run_detect(args: argparse.Namespace) -> int:
    result = detect(timeout=args.timeout)
    if result.state == ONLINE:
        print("Online: no login page found.")
    elif result.state == PORTAL:
        print("Login page found: this network wants you to sign in.")
        if result.login_url:
            print(f"Address: {result.login_url}")
        else:
            print("The network did not say where its login page is.")
        print("To sign in here, run: portalpilot login")
    else:
        print("Offline: no answer from the internet or from a login page.")
        print("Check the connection, then try: portalpilot netplan")
    return EXIT_CODES[result.state]


def _run_login(args: argparse.Namespace) -> int:
    url = args.url
    if url is None:
        result = detect()
        if result.state == ONLINE:
            print("Already online, there is nothing to sign in to.")
            return 0
        url = result.login_url or result.page_url
        if url is None:
            print("No login page address found. If you know it, use: portalpilot login --url ADDRESS")
            return EXIT_CODES[result.state]
    elif _clean_url(url, url) is None:
        print("The address must start with http:// or https://", file=sys.stderr)
        return 2

    try:
        sent = login(url, timeout=args.timeout)
    except (OSError, http.client.HTTPException, ValueError) as error:
        print(f"Could not open the login page: {_safe(str(error))}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.")
        return 2

    state = detect().state
    if state == ONLINE:
        print("Online: you are connected.")
    elif sent:
        print("Still not online. Check your details, or try again.")
    return EXIT_CODES[state]


def _run_netplan(args: argparse.Namespace) -> int:
    if yaml is None:
        print("This check needs PyYAML (Debian/Ubuntu package: python3-yaml).", file=sys.stderr)
        return 2

    paths = args.files or sorted(Path("/etc/netplan").glob("*.yaml"))
    if not paths:
        print("No Netplan files found in /etc/netplan.", file=sys.stderr)
        return 2

    exit_code = 0
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8")
            mode = path.stat().st_mode
        except PermissionError:
            print(f"{path}: permission denied, try again with sudo", file=sys.stderr)
            exit_code = 2
            continue
        except (OSError, UnicodeDecodeError):
            print(f"{path}: cannot read this file", file=sys.stderr)
            exit_code = 2
            continue

        findings = check_netplan(text)
        if sys.platform != "win32" and mode & (stat.S_IRWXG | stat.S_IRWXO):
            findings.append(
                Finding("warning", "other users can access this file, use 'chmod 600'")
            )
        if not findings:
            print(f"{path}: no known problems found")
        for finding in findings:
            print(f"{path}: {finding.level}: {finding.message}")
        if any(finding.level == "error" for finding in findings):
            exit_code = max(exit_code, 1)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="portalpilot",
        description="Find network login pages and common Netplan mistakes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    detect_parser = commands.add_parser("detect", help="check for a network login page")
    detect_parser.add_argument(
        "--timeout", type=float, default=5.0, help="seconds to wait per check (default: 5)"
    )
    detect_parser.set_defaults(run=_run_detect)

    login_parser = commands.add_parser("login", help="sign in on a login page, step by step")
    login_parser.add_argument("--url", help="address of the login page (default: detect it)")
    login_parser.add_argument(
        "--timeout", type=float, default=15.0, help="seconds to wait per page (default: 15)"
    )
    login_parser.set_defaults(run=_run_login)

    netplan_parser = commands.add_parser("netplan", help="check Netplan files, changes nothing")
    netplan_parser.add_argument(
        "files", nargs="*", type=Path, help="files to check (default: /etc/netplan/*.yaml)"
    )
    netplan_parser.set_defaults(run=_run_netplan)

    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
