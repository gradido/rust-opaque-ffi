/*
 * rust-opaque-ffi: OPAQUE (RFC 9807) behind a C interface. github.com/gradido/rust-opaque-ffi
 *
 * A login with a password that the server never sees: not at registration, not at login, not in
 * its log. The client stretches the password with argon2id; the server does a few curve
 * operations. What the server stores, the record, is of no use for guessing the password to
 * anybody who does not also have the server's setup.
 *
 *   registration                                      login
 *   client  ropq_client_register_start  -> request    client  ropq_client_login_start  -> request
 *   server  ropq_server_register_response -> response server  ropq_server_login_start  -> response
 *   client  ropq_client_register_finish -> record     client  ropq_client_login_finish -> finish
 *   server  ropq_server_record_check, store it        server  ropq_server_login_finish -> session key
 *
 * The suite is fixed: ristretto255-SHA512, 3DH, argon2id with a salt of zeros and one lane. No
 * context and no identities are set, so the two public keys are what identifies both sides.
 *
 * There is no handle and no state: what one step hands to the next is bytes that the caller keeps.
 * Every function is thread-safe and hands nothing across but bytes and lengths: no Rust type, no
 * buffer the caller frees. A panic is caught at the boundary and becomes ROPQ_ERR_PANIC.
 *
 * Every input is a pointer and a length, and a length that is not the right one is an error.
 * Every output is an array of exactly the size its constant says, is written only when the answer
 * is ROPQ_OK, and may overlap an input.
 *
 * The ABI is not stable: this header and the module in the same archive belong together. Whoever
 * moves to another version reads CHANGELOG.md and recompiles. ropq_abi_version() ==
 * ROPQ_ABI_VERSION at start finds a header and a module that do not belong together.
 */
#ifndef RUST_OPAQUE_FFI_H
#define RUST_OPAQUE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ROPQ_ABI_VERSION 1

/* Status codes. */
#define ROPQ_OK 0
/* A null pointer, an empty or overlong password or credential id, or argon2 parameters outside
 * the bounds below. */
#define ROPQ_ERR_INVALID_ARGUMENT -1
/* What the other side sent is not such a message. On a server: refuse it, nothing is broken. */
#define ROPQ_ERR_MESSAGE -2
#define ROPQ_ERR_NO_MEMORY -3
/* What the caller kept -- setup, record or state -- is not what this module handed out. On a
 * server this is a broken configuration or database, never something a client can cause. */
#define ROPQ_ERR_STORED -4
/* The password is wrong, or the messages were tampered with; which of them cannot be told. */
#define ROPQ_ERR_REFUSED -5
#define ROPQ_ERR_INTERNAL -6
#define ROPQ_ERR_PANIC -99

/* SECRET, one per installation. Lost, no member can log in again; stolen together with the
 * records, passwords can be guessed offline. */
#define ROPQ_SERVER_SETUP_BYTES 128
#define ROPQ_SERVER_PUBLIC_KEY_BYTES 32
/* What the server stores per member instead of a password hash. */
#define ROPQ_RECORD_BYTES 192

/* Messages. */
#define ROPQ_REGISTER_REQUEST_BYTES 32
#define ROPQ_REGISTER_RESPONSE_BYTES 64
#define ROPQ_LOGIN_REQUEST_BYTES 96
#define ROPQ_LOGIN_RESPONSE_BYTES 320
#define ROPQ_LOGIN_FINISH_BYTES 64

/* SECRET: what a side keeps between its two steps. For one attempt only. */
#define ROPQ_CLIENT_REGISTER_STATE_BYTES 64
#define ROPQ_CLIENT_LOGIN_STATE_BYTES 192
#define ROPQ_SERVER_LOGIN_STATE_BYTES 128

/* SECRET. The session key is new with every login and the same on both sides. The export key is
 * the same with every login until the password is registered anew, and the server never learns it:
 * the client can encrypt with it what the server is to keep and not to read. */
#define ROPQ_SESSION_KEY_BYTES 64
#define ROPQ_EXPORT_KEY_BYTES 64

/* argon2id. A login needs the very parameters its registration used, so the server stores them
 * beside the record and sends them along with the response. The defaults are OWASP's first choice.
 * Less than every one of OWASP's minimums (47104 KiB and 1 iteration, 19456 and 2, 12288 and 3,
 * 9216 and 4, 7168 and 5) is refused: a server cannot talk a client into a weak record. */
#define ROPQ_DEFAULT_MEMORY_KIB 47104u
#define ROPQ_DEFAULT_ITERATIONS 1u
#define ROPQ_MAX_MEMORY_KIB 1048576u
#define ROPQ_MAX_ITERATIONS 64u

uint32_t ropq_abi_version(void);

/* A static, NUL-terminated English text for a status code; never NULL. For logs. */
const char *ropq_status_string(int32_t status);

/* ---- Server ---- */

/* Once per installation; the result is kept like a private key. */
int32_t ropq_server_setup_create(uint8_t setup[ROPQ_SERVER_SETUP_BYTES]);

/* What a client can compare the server_public_key it got with. */
int32_t ropq_server_public_key(const uint8_t *setup, size_t setup_len,
                               uint8_t public_key[ROPQ_SERVER_PUBLIC_KEY_BYTES]);

/* credential_id: 1 to 65535 bytes that name the member and never change, for the record works
 * only with the id it was made with. An id, then, and not an e-mail address. */
int32_t ropq_server_register_response(const uint8_t *setup, size_t setup_len,
                                      const uint8_t *credential_id, size_t credential_id_len,
                                      const uint8_t *request, size_t request_len,
                                      uint8_t response[ROPQ_REGISTER_RESPONSE_BYTES]);

/* Whether a record a client sent is one, before it is stored: ROPQ_OK or ROPQ_ERR_MESSAGE. That
 * the client may set this member's password is for the caller to know. */
int32_t ropq_server_record_check(const uint8_t *record, size_t record_len);

/* record: NULL and 0 for a member that does not exist. The response then looks like any other and
 * the login fails at the client as with a wrong password, so nobody learns who is a member -- as
 * long as the caller uses the same credential_id every time that name is asked for, and sends the
 * same argon2 parameters as for real members. */
int32_t ropq_server_login_start(const uint8_t *setup, size_t setup_len, const uint8_t *record,
                                size_t record_len, const uint8_t *credential_id,
                                size_t credential_id_len, const uint8_t *request,
                                size_t request_len, uint8_t state[ROPQ_SERVER_LOGIN_STATE_BYTES],
                                uint8_t response[ROPQ_LOGIN_RESPONSE_BYTES]);

/* ROPQ_OK is the proof that the client knows the password; ROPQ_ERR_REFUSED is the opposite. The
 * caller deletes the state with the first attempt, whatever the answer. */
int32_t ropq_server_login_finish(const uint8_t *state, size_t state_len, const uint8_t *finish,
                                 size_t finish_len, uint8_t session_key[ROPQ_SESSION_KEY_BYTES]);

/* ---- Client ----
 *
 * The password is 1 to 65535 bytes, UTF-8 in Unicode normalization form C: the browser client
 * normalizes it, and any other client has to do the same or the member's umlauts will not match.
 * The two finish functions take as long as argon2 does; not for an event loop. */

int32_t ropq_client_register_start(const uint8_t *password, size_t password_len,
                                   uint8_t state[ROPQ_CLIENT_REGISTER_STATE_BYTES],
                                   uint8_t request[ROPQ_REGISTER_REQUEST_BYTES]);

int32_t ropq_client_register_finish(const uint8_t *password, size_t password_len,
                                    const uint8_t *state, size_t state_len, const uint8_t *response,
                                    size_t response_len, uint32_t memory_kib, uint32_t iterations,
                                    uint8_t record[ROPQ_RECORD_BYTES],
                                    uint8_t export_key[ROPQ_EXPORT_KEY_BYTES],
                                    uint8_t server_public_key[ROPQ_SERVER_PUBLIC_KEY_BYTES]);

int32_t ropq_client_login_start(const uint8_t *password, size_t password_len,
                                uint8_t state[ROPQ_CLIENT_LOGIN_STATE_BYTES],
                                uint8_t request[ROPQ_LOGIN_REQUEST_BYTES]);

/* ROPQ_ERR_REFUSED: the password is wrong. The server does not hear of it unless it is told, so a
 * limit on attempts counts ropq_server_login_start and not failed finishes. */
int32_t ropq_client_login_finish(const uint8_t *password, size_t password_len, const uint8_t *state,
                                 size_t state_len, const uint8_t *response, size_t response_len,
                                 uint32_t memory_kib, uint32_t iterations,
                                 uint8_t finish[ROPQ_LOGIN_FINISH_BYTES],
                                 uint8_t session_key[ROPQ_SESSION_KEY_BYTES],
                                 uint8_t export_key[ROPQ_EXPORT_KEY_BYTES],
                                 uint8_t server_public_key[ROPQ_SERVER_PUBLIC_KEY_BYTES]);

#ifdef __cplusplus
}
#endif

#endif
