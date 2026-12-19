/** Thrown for everything but a wrong password. `status` is a ROPQ_ERR_* of the C header. */
export declare class OpaqueError extends Error {
  readonly status: number
}

/** Sizes in bytes of what the client hands out. */
export declare const SIZES: Readonly<
  Record<
    | 'CLIENT_REGISTER_STATE'
    | 'CLIENT_LOGIN_STATE'
    | 'REGISTER_REQUEST'
    | 'LOGIN_REQUEST'
    | 'LOGIN_FINISH'
    | 'RECORD'
    | 'SESSION_KEY'
    | 'EXPORT_KEY'
    | 'SERVER_PUBLIC_KEY',
    number
  >
>

/** The argon2id parameters. A login needs the ones its registration used. */
export interface Stretching {
  memoryKib: number
  iterations: number
}

/** OWASP's first choice: 46 MiB, one iteration. */
export declare const DEFAULT_STRETCHING: Readonly<Stretching>

export interface Started {
  /** Secret: kept for the second step, never sent. */
  state: Uint8Array
  /** For the server. */
  request: Uint8Array
}

export interface Registered {
  /** For the server, which stores it. */
  record: Uint8Array
  /** Secret: the same with every login until the next registration, unknown to the server. */
  exportKey: Uint8Array
  serverPublicKey: Uint8Array
}

export interface LoggedIn {
  /** For the server: the proof of the password. */
  finish: Uint8Array
  /** Secret: new with every login, and the same on the server. */
  sessionKey: Uint8Array
  /** Secret: see {@link Registered.exportKey}. */
  exportKey: Uint8Array
  serverPublicKey: Uint8Array
}

/**
 * The WebAssembly module, loaded. One instance serves the whole page.
 *
 * The two finish functions compute argon2 and block for that long: some 40 ms on a desktop and a
 * multiple of it on a phone, where they belong into a Web Worker.
 */
export declare class OpaqueClient {
  private constructor()
  /** `source`: opaque_client.wasm, as a fetched Response, its bytes, or a compiled module. */
  static load(source: Response | BufferSource | WebAssembly.Module): Promise<OpaqueClient>
  registerStart(password: string): Started
  registerFinish(
    password: string,
    state: Uint8Array,
    response: Uint8Array,
    stretching: Stretching,
  ): Registered
  loginStart(password: string): Started
  /** null: the password is wrong. */
  loginFinish(
    password: string,
    state: Uint8Array,
    response: Uint8Array,
    stretching: Stretching,
  ): LoggedIn | null
}
