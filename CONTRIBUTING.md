# Contributing

Thank you for helping. The most useful contribution right now is a report from a real login page.

## Reporting a login page

Open an issue with the "Login page report" template. Never post passwords, tokens, room numbers, names or other personal details. Login page addresses often contain your device's MAC address, so remove everything after the `?`.

## Changing code

```sh
git clone https://github.com/shortachmist-spec/PortalPilot.git
cd PortalPilot
pip install .
python3 -m unittest
```

- Keep PortalPilot a single file, so it can be copied to an offline server.
- `detect` and `login` use only the Python standard library.
- Add a test for every fix or feature.
- Never print passwords, never tick boxes or send forms without asking, and never skip certificate checks.

Changes that bypass logins, payment or access controls will not be accepted.
