# Changelog

## Unreleased

- `detect`: find out whether a network is open, behind a login page, or offline.
- `login`: experimental guided sign-in for login pages with plain HTML forms.
- `netplan`: check Netplan files for common mistakes.
- Example Netplan files and a troubleshooting guide.
- Fixed in `login`: disabled fields are no longer sent, a preselected option without a value stays the default, and `<base href>` is respected.
- `login` asks with the labels of the login page and shows the text of each choice.
- Fixed: `login` now also opens a login page that is shown directly, without a redirect.
