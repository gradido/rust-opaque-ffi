# rust-opaque-ffi

[opaque-ke](https://github.com/facebook/opaque-ke) behind a C interface, as a prebuilt object, and
its client half as WebAssembly for the browser.

One job: **log in with a password that the server never sees** -- OPAQUE,
[RFC 9807](https://www.rfc-editor.org/rfc/rfc9807.html). The browser stretches the password with
argon2id, the server does a few curve operations, and at the end both hold the same session key.
What the server stores per member, the record, is useless for guessing the password to anybody who
does not also have the server's setup.

First user: [gradido](https://github.com/gradido/gradido), whose server computes argon2 for every
login today.

It holds mechanism and no policy. Sessions, limits on attempts, who may register and which argon2
parameters are used are the caller's -- except that parameters below OWASP's minimums are refused.

## The protocol

```text
registration    browser  registerStart                      -> request
                server   ropq_server_register_response      -> response
                browser  registerFinish                     -> record
                server   ropq_server_record_check, store it

login           browser  loginStart                         -> request
                server   ropq_server_login_start            -> response, keeps its state
                browser  loginFinish                        -> finish, session key, export key
                server   ropq_server_login_finish           -> session key: the password was right
```

Login is two requests. Between them the server keeps 128 bytes of state, for a short time and for
one attempt.

## On the server

`include/rust_opaque_ffi.h` is the one file a C caller reads. In short:

```c
uint8_t state[ROPQ_SERVER_LOGIN_STATE_BYTES], response[ROPQ_LOGIN_RESPONSE_BYTES];
int32_t status = ropq_server_login_start(setup, setup_len, record, record_len, member_id,
                                         member_id_len, request, request_len, state, response);
/* keep state; send response and the argon2 parameters the member registered with */

uint8_t session_key[ROPQ_SESSION_KEY_BYTES];
status = ropq_server_login_finish(state, state_len, finish, finish_len, session_key);
/* ROPQ_OK: logged in. ROPQ_ERR_REFUSED: wrong password. ROPQ_ERR_MESSAGE: not from a client.
 * ROPQ_ERR_STORED: our own setup, record or state is broken. */
```

No handle, no state in the module, no buffer the caller frees. Every function is thread-safe; a
panic is caught at the boundary and becomes `ROPQ_ERR_PANIC`.

What the caller has to get right:

- **The setup is the secret of the installation.** `ropq_server_setup_create`, once. Lost, no
  member can log in any more; stolen together with the records, passwords can be guessed offline,
  at one argon2 per guess.
- **The credential id never changes.** A record works only with the id it was made with, so it is
  the member's id and not the e-mail address.
- **Unknown members get an answer too.** Pass `NULL` for the record: the response looks like any
  other and the login fails as with a wrong password. It only helps if the same name always gets
  the same id and the argon2 parameters a real member would have.
- **Attempts are counted at `login_start`.** The client finds out by itself that the password was
  wrong and need not say so.
- **The state is for one attempt.** Delete it with the first `login_finish`, whatever the answer.
- **TLS stays.** OPAQUE protects the password, not the page that asks for it.

## In the browser

```js
import { OpaqueClient } from 'rust-opaque-ffi-client'
import wasmUrl from 'rust-opaque-ffi-client/opaque_client.wasm?url' // Vite

const opaque = await OpaqueClient.load(await fetch(wasmUrl))
const { state, request } = opaque.loginStart(password)
// send request, receive response, memoryKib and iterations
const loggedIn = opaque.loginFinish(password, state, response, { memoryKib, iterations })
// null: wrong password. Otherwise send loggedIn.finish.
```

Everything but the password is a `Uint8Array`. The package is a release asset and installs from its
URL: `bun add https://github.com/gradido/rust-opaque-ffi/releases/download/v0.1.0/rust-opaque-ffi-client-0.1.0.tgz`.

- `registerFinish` and `loginFinish` compute argon2 and block for that long. On a phone that
  belongs into a Web Worker.
- A page with a Content-Security-Policy needs `'wasm-unsafe-eval'` in `script-src`.
- The password is normalized to Unicode form C, so that an umlaut is the same on every device. A
  client of another kind has to do the same.
- `exportKey` is the same with every login until the password is registered anew, and the server
  never learns it: a key to encrypt what the server is to keep and not to read.

## What it costs

Measured on one machine under some load, so the ratios are firmer than the numbers. The client, one
login, median of 11, in milliseconds:

```text
argon2id                  Chromium 156   Firefox 157   WebKit 27.2
46 MiB, 1 iteration (default)       37            47            51
19 MiB, 2 iterations                28            38            40
64 MiB, 2 iterations                98           117           133
```

A cheap phone has not been measured; expect a multiple. Do it before choosing parameters: a member
keeps the ones of the registration until the next one.

The server: 0.2 ms per login, some 4900 logins per second and core. The client is 40 KB compressed,
and 2 KB of JavaScript.

**The compiler matters.** Rust 1.85 makes WebAssembly of argon2 that takes 1.4 times as long as that
of 1.92, from the same source. `rust-toolchain.toml` pins it.

## What it does not protect against

- **A server that ships other JavaScript.** Whoever controls the page can read the password as it is
  typed. OPAQUE helps against stolen databases, logs and backups, not against this.
- **Weak passwords, once setup and records are both stolen.** argon2 slows guessing down; it does
  not make `Sommer2026!` a good password. And it has to be checked in the browser that a password
  is good enough: the server cannot see it.
- **Traces in memory.** The module wipes its buffers, the states and argon2's memory. opaque-ke
  4.0.1 does not wipe some intermediate secrets
  ([#445](https://github.com/facebook/opaque-ke/issues/445)), among them ones that stand for the
  password, and the string with the password in JavaScript cannot be wiped at all.

Not audited. opaque-ke was, by NCC Group in 2021, in an earlier version; this crate and the version
it uses were not.

## Choices that cannot be changed later

Every stored record depends on them, so changing one means that every member registers again:

- ristretto255-SHA512 with 3DH, and argon2id with a salt of 16 zero bytes, as RFC 9807 recommends.
- One argon2 lane where the RFC has four: a browser computes on one thread, and lanes would only
  help an attacker who has more.
- No identities are set: the two public keys identify both sides.

## Layout

```text
include/rust_opaque_ffi.h   the interface
src/ffi.rs                  the extern "C" functions: pointers become slices here
src/client.rs, server.rs    the two halves -- safe Rust over slices
src/stretching.rs           argon2id, its bounds, and wiping its memory
src/suite.rs                the cipher suite
src/random.rs               the system's randomness, or the browser's
js/                         the npm package around the WebAssembly client
scripts/localize.sh         release build -> dist/<target>/ the object, .h, NATIVE_LIBS.txt, SHA256SUMS
scripts/wasm.sh             release build -> dist/wasm32-client/ the npm package
scripts/c-smoke.sh          links tests/c/smoke.c against the object with cc and zig cc
scripts/release-version.sh  what makes a merge a release
scripts/audit.sh            Cargo.lock against the RustSec advisory database
tests/protocol.rs           both halves through the C interface: what has to work, and what has to fail
tests/header.rs             the header's constants against the Rust ones
tests/js/client.test.mjs    the WebAssembly client against the native server
examples/server.rs          the server's half on the command line, for that test
```

## Build and test

```sh
cargo test                            # needs a C compiler for the header test
scripts/localize.sh                   # dist/host/rust_opaque_ffi.o
scripts/c-smoke.sh                    # the shipped object, linked from C and run
scripts/wasm.sh                       # dist/wasm32-client
node --test tests/js/client.test.mjs  # that client against the native server
scripts/audit.sh                      # known vulnerabilities in the dependencies
```

`.github/workflows/test.yml` runs all but the last on every pull request, `audit.yml` the last, and
once a week without one. opaque-ke and argon2 are pinned to exact versions in `Cargo.toml`, the rest
by `Cargo.lock`, and everything builds with `--locked`. `.cargo/audit.toml` excepts two advisories
that do not reach this module, with the reasons; they go when opaque-ke 5 is stable.

argon2 is held to what libsodium computes (`src/stretching.rs`).

## What ships

As in [rust-image-ffi](https://github.com/gradido/rust-image-ffi), whose scripts these are: a caller
links `rust_opaque_ffi.o`, a single relocatable object in which only the `ropq_` functions are
global, so that it can sit in one binary with another Rust staticlib. `scripts/localize.sh` carries
the reasons at the lines they apply to. `NATIVE_LIBS.txt` is what the caller's link line needs
beside it. The object is 1.2 MB on x86_64 Linux, and there is no C in it.

```text
x86_64-unknown-linux-gnu     aarch64-unknown-linux-gnu      rust_opaque_ffi.o
x86_64-unknown-linux-musl    aarch64-unknown-linux-musl     rust_opaque_ffi.o     Alpine
x86_64-apple-darwin          aarch64-apple-darwin           rust_opaque_ffi.o
x86_64-pc-windows-msvc       aarch64-pc-windows-msvc        rust_opaque_ffi.lib
x86_64-pc-windows-gnu                                       librust_opaque_ffi.a  mingw-w64 gcc
x86_64-pc-windows-gnullvm    aarch64-pc-windows-gnullvm     librust_opaque_ffi.a  zig, llvm-mingw
browser                                                     rust-opaque-ffi-client-<version>.tgz
```

A zig build for Windows takes `-gnullvm`, and links with `-lunwind` on Linux.

## Releases

The same rule as rust-image-ffi: a release is a pull request whose **title says "release"** and whose
**`Cargo.toml` version has not been released before**. `scripts/release-version.sh` is that rule,
`release-gate.yml` runs it on the open pull request and `prebuild.yml` again at merge, then builds,
tests and smoke-links every target and publishes one archive per target, the npm package, and a
`SHA256SUMS` over them. Make the checks *release version* and *test* required on the default branch.
[`CHANGELOG.md`](CHANGELOG.md) says per version what moved.

## License

Apache-2.0. The crates in it that are under other licenses are listed in
[`THIRD_PARTY_LICENSES.txt`](THIRD_PARTY_LICENSES.txt), which every archive carries.
