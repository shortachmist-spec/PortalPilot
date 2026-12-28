# PortalPilot

Connect headless Linux servers to Wi-Fi and wired networks that require a login page.

> **Status: early development.** PortalPilot can detect login pages and check Netplan files. The guided sign-in is experimental: it works with plain HTML forms, not with pages that need JavaScript. There is no release, and it has not been tested on real hotel, campus or dormitory networks.

## The problem

Hotels, campuses and dormitories often put a login page (a "captive portal") in front of their network. These pages usually expect a desktop browser. A headless server does not have one, so it stays offline even when its network connection is otherwise fine.

On systems that use Netplan, a small configuration mistake can cause similar symptoms, which makes it hard to tell what is actually wrong.

I ran into this problem myself and want to build a simple, well-documented solution that everyone can use for free.

## Getting started

You need Python 3.10 or newer. The Netplan check also needs PyYAML (`python3-yaml` on Debian and Ubuntu).

PortalPilot is a single file. If your server is offline, download [portalpilot.py](portalpilot.py) on another computer and copy it over, for example with a USB stick.

### Check for a login page

```sh
python3 portalpilot.py detect
```

On a network with a login page, the output looks like this:

```text
Login page found: this network wants you to sign in.
Address: https://login.example/start
To sign in here, run: portalpilot login
```

PortalPilot requests a small test page from Google and, if that fails, one from Mozilla. A login page changes the answer, and that is how it is recognised.

Exit codes: `0` online, `1` login page found, `3` offline.

### Sign in from the terminal (experimental)

```sh
python3 portalpilot.py login
```

PortalPilot shows the text and links of the login page, asks you for each field, and tells you where your answers will go. Nothing is ticked or sent without your "yes". Passwords are not shown or stored. If the address is not found automatically, use `login --url ADDRESS`.

### Check your Netplan files

```sh
sudo python3 portalpilot.py netplan
```

This reads `/etc/netplan/*.yaml` and changes nothing. You can also name a file. It looks for:

- tabs, invalid YAML and a missing `network:` section
- a wrong `version` or `renderer`
- addresses without a prefix length such as `/24`, and invalid addresses
- DNS servers written with a prefix
- the deprecated `gateway4` and `gateway6` settings
- Wi-Fi without a network name or without an address
- Wi-Fi passwords with an invalid length (the password itself is never shown)
- files that other users can access

Each file is checked on its own, although Netplan combines them. A clean result does not guarantee that the configuration works.

Exit codes: `0` no errors, `1` errors found, `2` a file could not be checked.

## Signing in from another computer

If the guided sign-in does not work, an SSH tunnel can help. You need a second connection to the server, such as a network cable to your laptop.

1. On your laptop, run `ssh -D 1080 user@server`.
2. In Firefox, set a manual SOCKS v5 proxy: host `127.0.0.1`, port `1080`. Turn on DNS through the proxy.
3. Open the address that `detect` printed and sign in.
4. Turn the proxy off again, then run `detect` once more.

The login page then sees the server instead of your laptop. This does not work on every network.

## Roadmap

- [x] Detect captive portals
- [x] Check for common Netplan errors
- [x] Guided sign-in for simple login forms (experimental)
- [ ] Test on real hotel, campus and dormitory networks
- [ ] Suggest fixes for Netplan errors
- [ ] First release

## Scope

PortalPilot is for signing in to networks you are allowed to use, with your own access details. Bypassing logins, payment or access controls is not a goal.

## Help

See [troubleshooting](docs/troubleshooting.md) and the [example Netplan files](examples/).

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Ideas and experience reports are welcome. If a login page has kept your server offline, please open an issue and describe the type of network, your Linux distribution and what happened. Remove passwords, room numbers and other personal details first.

To run the tests:

```sh
python3 -m unittest
```

## License

[MIT](LICENSE)
