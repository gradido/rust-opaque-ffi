// The browser's half of OPAQUE: opaque_client.wasm behind functions that take and return bytes.
// opaque_client.d.ts documents them; include/rust_opaque_ffi.h has the protocol.

const ABI_VERSION = 1

// The sizes of the header. tests/js/client.test.mjs holds them to it.
export const SIZES = {
  CLIENT_REGISTER_STATE: 64,
  CLIENT_LOGIN_STATE: 192,
  REGISTER_REQUEST: 32,
  LOGIN_REQUEST: 96,
  LOGIN_FINISH: 64,
  RECORD: 192,
  SESSION_KEY: 64,
  EXPORT_KEY: 64,
  SERVER_PUBLIC_KEY: 32,
}

export const DEFAULT_STRETCHING = { memoryKib: 47104, iterations: 1 }

const NO_MEMORY = -3
const REFUSED = -5

export class OpaqueError extends Error {
  constructor(status, message) {
    super(message)
    this.name = 'OpaqueError'
    this.status = status
  }
}

// Form C, or an umlaut typed on a Mac is not the one typed on a phone.
function passwordBytes(password) {
  return new TextEncoder().encode(password.normalize('NFC'))
}

export class OpaqueClient {
  // The functions and the memory of the WebAssembly module.
  #wasm

  // JavaScript has no private constructor: only load() has this key.
  static #key = Symbol()

  constructor(key, wasm) {
    if (key !== OpaqueClient.#key) {
      throw new TypeError('use OpaqueClient.load()')
    }
    this.#wasm = wasm
  }

  static async load(source) {
    const module =
      source instanceof WebAssembly.Module
        ? source
        : await WebAssembly.compile(source instanceof Response ? await source.arrayBuffer() : source)
    const instance = await WebAssembly.instantiate(module, {
      env: {
        ropq_random(pointer, length) {
          crypto.getRandomValues(new Uint8Array(instance.exports.memory.buffer, pointer, length))
        },
      },
    })
    if (instance.exports.ropq_abi_version() !== ABI_VERSION) {
      throw new Error('opaque_client.js and opaque_client.wasm are not from the same version')
    }
    return new OpaqueClient(OpaqueClient.#key, instance.exports)
  }

  registerStart(password) {
    const [state, request] = this.#call(
      'ropq_client_register_start',
      [passwordBytes(password)],
      [],
      [SIZES.CLIENT_REGISTER_STATE, SIZES.REGISTER_REQUEST],
    )
    return { state, request }
  }

  registerFinish(password, state, response, { memoryKib, iterations }) {
    const [record, exportKey, serverPublicKey] = this.#call(
      'ropq_client_register_finish',
      [passwordBytes(password), state, response],
      [memoryKib, iterations],
      [SIZES.RECORD, SIZES.EXPORT_KEY, SIZES.SERVER_PUBLIC_KEY],
    )
    return { record, exportKey, serverPublicKey }
  }

  loginStart(password) {
    const [state, request] = this.#call(
      'ropq_client_login_start',
      [passwordBytes(password)],
      [],
      [SIZES.CLIENT_LOGIN_STATE, SIZES.LOGIN_REQUEST],
    )
    return { state, request }
  }

  loginFinish(password, state, response, { memoryKib, iterations }) {
    try {
      const [finish, sessionKey, exportKey, serverPublicKey] = this.#call(
        'ropq_client_login_finish',
        [passwordBytes(password), state, response],
        [memoryKib, iterations],
        [SIZES.LOGIN_FINISH, SIZES.SESSION_KEY, SIZES.EXPORT_KEY, SIZES.SERVER_PUBLIC_KEY],
      )
      return { finish, sessionKey, exportKey, serverPublicKey }
    } catch (error) {
      if (error instanceof OpaqueError && error.status === REFUSED) {
        return null
      }
      throw error
    }
  }

  // Calls a function of src/ffi.rs. The order of all of them: inputs as pointer and length, numbers,
  // outputs.
  #call(name, inputs, numbers, outputSizes) {
    const size = [...inputs.map((input) => input.length), ...outputSizes].reduce((a, b) => a + b, 0)
    const block = this.#wasm.ropq_wasm_alloc(size)
    if (block === 0) {
      throw this.#error(NO_MEMORY)
    }
    try {
      let at = block
      const inputArguments = inputs.flatMap((input) => {
        this.#view(at, input.length).set(input)
        at += input.length
        return [at - input.length, input.length]
      })
      const outputs = outputSizes.map((length) => {
        at += length
        return [at - length, length]
      })
      const outputPointers = outputs.map(([pointer]) => pointer)
      const status = this.#wasm[name](...inputArguments, ...numbers, ...outputPointers)
      if (status !== 0) {
        throw this.#error(status)
      }
      return outputs.map(([pointer, length]) => this.#view(pointer, length).slice())
    } finally {
      // Wipes it too.
      this.#wasm.ropq_wasm_free(block, size)
    }
  }

  // The memory's buffer is replaced when it grows, so every access takes the current one.
  #view(pointer, length) {
    return new Uint8Array(this.#wasm.memory.buffer, pointer, length)
  }

  #error(status) {
    const text = this.#view(this.#wasm.ropq_status_string(status))
    return new OpaqueError(status, new TextDecoder().decode(text.subarray(0, text.indexOf(0))))
  }
}
