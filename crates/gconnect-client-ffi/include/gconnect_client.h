#ifndef GCONNECT_CLIENT_H
#define GCONNECT_CLIENT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Returns the static protocol version string (do not free). */
const char *gconnect_client_version(void);

/**
 * Opens a PeerJS + WebRTC DataChannel session to a G-Connect host and performs
 * optional mutual P-256 DTLS channel-bound authentication.
 * `config_json` is a UTF-8 JSON object containing signaling, ice_servers, host_peer_id, etc.
 * Returns a newly allocated JSON response string containing `handle` or `error` (free with `gconnect_string_free`).
 */
char *gconnect_session_open(const char *config_json);

/**
 * Sends a Protocol v1 JSON envelope on an open session and awaits the host's response envelope(s).
 * Returns newly allocated JSON string (free with `gconnect_string_free`).
 */
char *gconnect_session_request(uint64_t handle, const char *envelope_json, uint32_t timeout_ms);

/**
 * Returns the actual selected WebRTC ICE candidate pair route (`direct`, `relay`, `unknown`)
 * for an active session (free with `gconnect_string_free`).
 */
char *gconnect_session_route(uint64_t handle);

/** Closes and frees the native WebRTC session handle. */
void gconnect_session_close(uint64_t handle);

/** Frees any string returned by this library. */
void gconnect_string_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
