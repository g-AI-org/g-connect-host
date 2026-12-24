# G-Connect Host

G-Connect Host is the computer side of a remote desktop session. The first
target is a Linux laptop that can boot more than one operating system. A
trusted Mac or web browser should be able to see which installation started,
request login and connect to the desktop.

**Status** · v1 design agreed. There is no installable host yet.

## Two ways to connect

- **My computer.** Install the host once and enroll each OS with your
  G-Connect account. A small service starts at boot. If no client is online,
  the computer stays locked. Returning devices can connect within their
  current permissions without another G-Connect password.
- **One-time help.** Launch the host without installing a service or creating
  an account. Share a short code or prefilled link, approve the guest locally
  and end access at any time. An invitation works once and expires after two
  minutes. It grants no login, enrollment or boot permissions.

## What runs at boot

The host announces availability and reports the current installation to an
authenticated client. Local login remains available without a network.
Opening the client checks status. An explicit connection request starts
the configured login flow. The desktop worker runs only during a session.

The planned [Smart Boot Menu integration](https://github.com/smart-boot-menu/sbm-agent)
handles a confirmed one-time switch to another OS or SBM Recovery.
The destination must establish a fresh session.

## Design and implementation order

1. Pair a client, report a boot and enforce per-installation permissions.
2. Connect to an existing desktop and support temporary guests.
3. Integrate the OS login screen, then add confirmed one-time boot changes.

See the [v1 host and session design](docs/proposals/v1.html) and the
[macOS and web client](https://github.com/g-AI-org/g-connect-client).

G-Connect v1 uses the [0SFS connection model](https://github.com/0SFS/rc/blob/main/docs/phone-controller.md).
PeerJS provides signaling for WebRTC. A user-configured TURN relay can help
where direct connections fail. No VPN, Firebase or G-Connect account server
is required. An optional cloud service is deferred.

## License

This project uses [g-licence](https://github.com/g-AI-org/g-licence/tree/577228965a57c1b1e7edf561ed33ebb347a80cdc).
The [notice](NOTICE) applies [AGPL-3.0-only](LICENSE) to original work.
The [commercial policy](COMMERCIAL_LICENSE.md) is voluntary.
