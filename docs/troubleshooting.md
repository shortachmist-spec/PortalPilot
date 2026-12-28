# Troubleshooting

Work from the bottom up: interface, address, then login page.

## 1. Is the interface there and up?

```sh
ip link
```

Wi-Fi interfaces usually start with `wl`. If there is none, the system does not see your adapter, often because of a missing driver.

## 2. Does it have an address?

```sh
ip address
```

No address on the interface means the connection itself is not working yet. Check your Netplan files:

```sh
sudo python3 portalpilot.py netplan
sudo netplan try
```

`netplan try` rolls the change back if you do not confirm it, which protects you from locking yourself out. Starting points are in [examples](../examples/).

For Wi-Fi with `networkd`, the package `wpasupplicant` must be installed.

## 3. Is there a login page?

```sh
python3 portalpilot.py detect
```

| Result | Meaning |
| --- | --- |
| `Online` | The connection works. |
| `Login page found` | Run `python3 portalpilot.py login`. |
| `Offline` | No answer. Check steps 1 and 2 and name resolution (`resolvectl status`). |

## 4. The guided sign-in does not work

- **"No form found"**: the page is built with JavaScript. Use the SSH tunnel described in the [README](../README.md#signing-in-from-another-computer).
- **Certificate error**: do not ignore it. Check that the date on your server is right with `date`. A wrong clock makes valid certificates look invalid.
- **Still not online after sending**: the portal may need an extra step, such as a code by SMS, or it may limit the number of devices.

## Company and university Wi-Fi (802.1X)

Networks such as eduroam ask for a user name and password when connecting, not on a web page. PortalPilot does not handle them. Netplan supports them through the `auth` setting.
