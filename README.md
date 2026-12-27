# G-Connect Host

G-Connect Host is the computer side of a remote desktop session. The first
target is a multi-boot Linux laptop. A trusted Mac or web browser can verify
which installation booted, check lock state without unlocking, request OS login,
connect to an existing Wayland desktop, or join a one-time guest help session.

**Status** · v1 core workspace implemented and verified (protocol v1, PeerJS +
WebRTC transport with optional TURN relay, on-demand Wayland + VA-API H.264
worker, narrow PAM auth helper, simulated login/SBM adapters, systemd user
packaging). Live Smart Boot Menu switching remains disabled until `sbm-agent`
confirms host support.

## Workspace layout

| Path | Responsibility |
|---|---|
| `protocol/v1/` | Canonical session contract, JSON Schema, and shared test fixtures |
| `crates/gconnect-protocol` | Versioned envelopes, P-256 ECDSA + DTLS channel binding, grants, guest invitations |
| `crates/gconnect-signaling` | PeerJS 1.5.x signaling client, local test PeerServer, pure-Rust RFC 5766 TURN server |
| `crates/gconnect-host-core` | Session state machine, per-installation store, simulated + helper login & SBM adapters |
| `crates/gconnect-hostd` | Lightweight resident daemon (`g-connect-host`) & CLI; supervises worker on demand |
| `crates/gconnect-worker` | Separate unprivileged Wayland `zwlr_screencopy` + VA-API/`libx264` + WebRTC H.264 worker |
| `crates/gconnect-auth-helper` | Narrow OS authentication helper (`probe`, `simulated`, Linux `libpam.so.0`) |
| `crates/gconnect-client-ffi` | Native Rust WebRTC client core & C-ABI bridge (`libgconnect_client_ffi`) for macOS |
| `packaging/systemd/` | Non-root `systemd --user` unit and install/uninstall scripts |

## Quick start

```sh
# Run unit, shared protocol fixture, PeerJS, signaling-outage, and forced-TURN tests
cargo test --workspace

# Run direct / forced-TURN / blocked-without-relay H.264 transport decision benchmark
cargo run -p gconnect-worker -- --transport-bench

# Initialize installation identity, pair locally, and start resident daemon
cargo run -p gconnect-hostd -- init
cargo run -p gconnect-hostd -- pair --label "My Mac"
cargo run -p gconnect-hostd -- daemon

# Start a temporary one-time guest session (in-memory only, leaves no config or service)
cargo run -p gconnect-hostd -- guest --mode link
```

## Two ways to connect

- **My computer.** Install the host once and enroll each OS with your
  G-Connect account. A small service starts at boot. If no client is online,
  the computer stays locked. Returning devices connect within their current
  permissions without another G-Connect password.
- **One-time help.** Launch `g-connect-host guest` without installing a service
  or creating an account. Share a short code or prefilled `#fragment` link,
  approve the guest locally, and end access at any time. Invitations work once,
  expire after two minutes, and grant no login, enrollment, or boot permissions.

## Design documents

See the [v1 implementation plan](docs/proposals/implementation-plan.html),
the [v1 host and session design](docs/proposals/v1.html), the
[protocol v1 contract](protocol/v1/README.md), and the
[macOS and web client](https://github.com/g-AI-org/g-connect-client).

G-Connect v1 uses PeerJS signaling and WebRTC with STUN by default, plus an
optional user-configured TURN relay where direct paths fail. No VPN, Firebase,
or G-Connect account server is required. An optional cloud service is deferred.

## License

This project uses [g-licence v1.0](https://github.com/g-AI-org/g-licence/tree/b0079c45ae99c91404f7150a8da6b69bc40abb4b)
([LICENSE](LICENSE), [NOTICE](NOTICE)): free with share-alike and network source
sharing for non-commercial use and revenue up to US$1,000/month. A separate
[Commercial License](COMMERCIAL_LICENSE.md) is required above US$1,000/month or
for closed-source use.
