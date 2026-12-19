/* One registration and one login through the shipped object, and a login that has to fail. What it
 * proves is the link and the C interface -- tests/protocol.rs covers the cases. */
#include <stdio.h>
#include <string.h>

#include "rust_opaque_ffi.h"

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "smoke: failed at line %d: %s\n", __LINE__, #cond);                    \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

static const uint8_t member[] = "member 1";
static const uint8_t password[] = "Aa12345_";
static const uint8_t wrong[] = "Aa12345-";

int main(void)
{
    uint8_t setup[ROPQ_SERVER_SETUP_BYTES], record[ROPQ_RECORD_BYTES];
    uint8_t register_state[ROPQ_CLIENT_REGISTER_STATE_BYTES];
    uint8_t register_request[ROPQ_REGISTER_REQUEST_BYTES];
    uint8_t register_response[ROPQ_REGISTER_RESPONSE_BYTES];
    uint8_t client_state[ROPQ_CLIENT_LOGIN_STATE_BYTES], server_state[ROPQ_SERVER_LOGIN_STATE_BYTES];
    uint8_t request[ROPQ_LOGIN_REQUEST_BYTES], response[ROPQ_LOGIN_RESPONSE_BYTES];
    uint8_t finish[ROPQ_LOGIN_FINISH_BYTES];
    uint8_t client_key[ROPQ_SESSION_KEY_BYTES], server_key[ROPQ_SESSION_KEY_BYTES];
    uint8_t export_key[ROPQ_EXPORT_KEY_BYTES], export_key_again[ROPQ_EXPORT_KEY_BYTES];
    uint8_t public_key[ROPQ_SERVER_PUBLIC_KEY_BYTES], expected[ROPQ_SERVER_PUBLIC_KEY_BYTES];

    CHECK(ropq_abi_version() == ROPQ_ABI_VERSION);
    CHECK(strcmp(ropq_status_string(ROPQ_ERR_REFUSED), "wrong password") == 0);

    CHECK(ropq_server_setup_create(setup) == ROPQ_OK);
    CHECK(ropq_server_public_key(setup, sizeof(setup), expected) == ROPQ_OK);

    CHECK(ropq_client_register_start(password, 8, register_state, register_request) == ROPQ_OK);
    CHECK(ropq_server_register_response(setup, sizeof(setup), member, 8, register_request,
                                        sizeof(register_request), register_response) == ROPQ_OK);
    CHECK(ropq_client_register_finish(password, 8, register_state, sizeof(register_state),
                                      register_response, sizeof(register_response),
                                      ROPQ_DEFAULT_MEMORY_KIB, ROPQ_DEFAULT_ITERATIONS, record,
                                      export_key, public_key) == ROPQ_OK);
    CHECK(memcmp(public_key, expected, sizeof(expected)) == 0);
    CHECK(ropq_server_record_check(record, sizeof(record)) == ROPQ_OK);

    CHECK(ropq_client_login_start(password, 8, client_state, request) == ROPQ_OK);
    CHECK(ropq_server_login_start(setup, sizeof(setup), record, sizeof(record), member, 8, request,
                                  sizeof(request), server_state, response) == ROPQ_OK);
    CHECK(ropq_client_login_finish(password, 8, client_state, sizeof(client_state), response,
                                   sizeof(response), ROPQ_DEFAULT_MEMORY_KIB,
                                   ROPQ_DEFAULT_ITERATIONS, finish, client_key, export_key_again,
                                   public_key) == ROPQ_OK);
    CHECK(ropq_server_login_finish(server_state, sizeof(server_state), finish, sizeof(finish),
                                   server_key) == ROPQ_OK);
    CHECK(memcmp(client_key, server_key, sizeof(server_key)) == 0);
    CHECK(memcmp(export_key, export_key_again, sizeof(export_key)) == 0);

    CHECK(ropq_client_login_start(wrong, 8, client_state, request) == ROPQ_OK);
    CHECK(ropq_server_login_start(setup, sizeof(setup), record, sizeof(record), member, 8, request,
                                  sizeof(request), server_state, response) == ROPQ_OK);
    CHECK(ropq_client_login_finish(wrong, 8, client_state, sizeof(client_state), response,
                                   sizeof(response), ROPQ_DEFAULT_MEMORY_KIB,
                                   ROPQ_DEFAULT_ITERATIONS, finish, client_key, export_key_again,
                                   public_key) == ROPQ_ERR_REFUSED);

    printf("ok: registered, logged in, and refused a wrong password\n");
    return 0;
}
