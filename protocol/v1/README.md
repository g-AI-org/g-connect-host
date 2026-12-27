# G-Connect Protocol v1

This directory is the canonical v1 session contract shared by `g-connect-host`,
`g-connect-client/macos`, and `g-connect-client/web`.

## Cryptographic primitives and RFC 8827-aligned identity binding

- **Device & installation keys**: ECDSA over NIST P-256 (`secp256r1`) with
  SHA-256 (`ecdsa-p256-sha256`).
  - Public key wire encoding: base64url (unpadded) of the 65-byte uncompressed
    SEC1 point (`0x04 || X || Y`). Compatible natively with Rust `p256`,
    Apple `CryptoKit.P256` / Keychain, and browser Web Crypto API
    (`extractable: false` keys stored in IndexedDB).
  - Signature wire encoding: base64url (unpadded) of the 64-byte IEEE P1363
    fixed-width `(r || s)` encoding.
  - Key ID (`device_id` / `installation_id`): lowercase hex SHA-256 of the raw
    65-byte uncompressed public key, truncated to 32 hex chars (128 bits),
    prefixed with `dev_` (client) or `inst_` (host installation).
- **Channel binding**: PeerJS signaling IDs are opaque routing addresses only.
  Every authenticated handshake signs a canonical transcript binding BOTH
  endpoints' live WebRTC DTLS certificate fingerprints (`sha-256` uppercase hex
  colon-separated, normalized) and fresh 32-byte nonces:

  ```text
  g-connect/v1/auth
  role=<client|host>
  session_id=<session_id>
  client_id=<client_device_id>
  host_id=<installation_id>
  client_nonce=<b64url>
  host_nonce=<b64url>
  client_dtls_fp=<sha256-hex>
  host_dtls_fp=<sha256-hex>
  ```

  A signaling server or network MITM cannot forge or replay an authenticated
  session because the DTLS fingerprints belong to the active end-to-end DTLS
  session.

- **Separate media transport binding**: When desktop streaming runs in a
  separate on-demand `g-connect-worker` process, the host signs a `media_bind`
  payload over the already-verified control channel binding `session_id`,
  `media_session_id`, `worker_dtls_fp`, `client_dtls_fp`, `boot_id`, and
  `daemon_instance_id`. Both sides verify DTLS fingerprints before transmitting
  any media frames or accepting input.

## Separate grants (host-enforced)

Every grant is evaluated independently on the host against the current
`grant_revision`:

- `status`: Inspect verified OS, lock state, boot ID, and capabilities.
- `view`: Receive live desktop video frames from an unlocked graphical session.
- `input`: Send pointer and keyboard input during a desktop session.
- `os_login`: Initiate interactive OS authentication (PAM/greeter/locker).
- `auto_login`: Use preconfigured automatic login (requires BOTH client grant
  AND local per-installation/per-user opt-in).
- `enroll`: Authorize enrollment or revocation of additional account devices.
- `boot_select`: Stage a one-time Smart Boot Menu target selection.
- `restart`: Request a graceful OS restart (e.g., to enter staged target).

Temporary guests are strictly limited to `view` (and optionally `input`, only
if explicitly approved by the local user) and can never hold `os_login`,
`auto_login`, `enroll`, `boot_select`, or `restart`.

## Failure codes

All protocol rejections carry an explicit machine-readable `code` from
`messages.schema.json`:

- `unsupported_protocol_version`
- `unauthenticated`
- `unknown_client`
- `invalid_signature`
- `channel_binding_mismatch`
- `host_identity_changed`
- `client_revoked`
- `stale_grant_revision`
- `permission_denied`
- `duplicate_request`
- `stale_boot_id`
- `daemon_restarted`
- `invitation_invalid`
- `invitation_expired`
- `invitation_consumed`
- `invitation_rate_limited`
- `guest_declined`
- `session_locked`
- `local_login_preempted`
- `auto_login_disabled`
- `login_failed`
- `login_cancelled`
- `capability_unavailable`
- `boot_target_not_allowed`
- `restart_inhibited`
- `boot_mismatch`
- `signaling_unavailable`
- `relay_required`
