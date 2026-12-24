"""PortalPilot: find network login pages and common Netplan mistakes.

Usage:
    portalpilot detect
    portalpilot netplan [FILE ...]
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import re
import stat
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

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
            return Detection(PORTAL, login_url)
        # Any other status is probably a problem with the probe: try the next.
    return Detection(OFFLINE)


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
        print("See the README for a way to open it from another computer.")
    else:
        print("Offline: no answer from the internet or from a login page.")
        print("Check the connection, then try: portalpilot netplan")
    return EXIT_CODES[result.state]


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

    netplan_parser = commands.add_parser("netplan", help="check Netplan files, changes nothing")
    netplan_parser.add_argument(
        "files", nargs="*", type=Path, help="files to check (default: /etc/netplan/*.yaml)"
    )
    netplan_parser.set_defaults(run=_run_netplan)

    args = parser.parse_args(argv)
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
