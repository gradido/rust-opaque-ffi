# Changelog

What somebody who pinned an earlier prebuild has to know before pinning the next one:

```text
ABI      the C header and the JavaScript interface. Not stable: every entry says what changed.
         ROPQ_ABI_VERSION moves with every change a compiled caller would notice.
records  whether records stored with an earlier version still log in. If not, every member has to
         register the password again.
build    what the archives hold and what the caller's link line needs.
```

## 0.1.0

The first release.

- **ABI** `ROPQ_ABI_VERSION` 1. The server's half: `ropq_server_setup_create`,
  `ropq_server_public_key`, `ropq_server_register_response`, `ropq_server_record_check`,
  `ropq_server_login_start`, `ropq_server_login_finish`. The client's half, in C and in the browser:
  start and finish of registration and login.
- **records** opaque-ke 4.0.1, pinned exactly: OPAQUE as in RFC 9807 with ristretto255-SHA512 and
  3DH; argon2id with one lane, no identities.
- **build** One archive per target and the npm package `rust-opaque-ffi-client`.
