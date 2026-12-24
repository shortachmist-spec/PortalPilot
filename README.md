# PortalPilot

Connect headless Linux servers to Wi-Fi and wired networks that require a login page.

> **Status: planning.** There is no working release yet. This page describes what PortalPilot is meant to do, not what it can do today.

## The problem

Hotels, campuses and dormitories often put a login page (a "captive portal") in front of their network. These pages usually expect a desktop browser. A headless server does not have one, so it stays offline even when its network connection is otherwise fine.

On systems that use Netplan, a small configuration mistake can cause similar symptoms, which makes it hard to tell what is actually wrong.

I ran into this problem myself and want to build a simple, well-documented solution that everyone can use for free.

## Planned features

- **Detect the login page:** find out whether a captive portal is blocking the connection.
- **Sign in from the terminal:** guide you through the login without a desktop browser.
- **Help with Netplan:** spot common configuration errors and help you fix them.

## Who it is for

- Students in dormitories and on campus networks
- Travellers who carry a small server or single-board computer
- Home lab users
- Linux beginners

## Roadmap

- [ ] Choose the programming language and supported distributions
- [ ] Detect captive portals
- [ ] Guided sign-in for simple login forms
- [ ] Checks for common Netplan errors
- [ ] Installation guide and troubleshooting documentation
- [ ] First release

## Scope

PortalPilot is for signing in to networks you are allowed to use, with your own access details. Bypassing logins, payment or access controls is not a goal.

## Contributing

Ideas and experience reports are welcome. If a login page has kept your server offline, please open an issue and describe the type of network, your Linux distribution and what happened. Remove passwords, room numbers and other personal details first.

## License

[MIT](LICENSE)
