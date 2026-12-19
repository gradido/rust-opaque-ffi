// The WebAssembly client that ships, against the native server: scripts/wasm.sh first, then
//   node --test tests/js/client.test.mjs
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const root = new URL('../../', import.meta.url)
const { OpaqueClient, OpaqueError, SIZES, DEFAULT_STRETCHING } = await import(
  new URL('dist/wasm32-client/opaque_client.js', root)
)
const wasm = readFileSync(new URL('dist/wasm32-client/opaque_client.wasm', root))
const client = await OpaqueClient.load(wasm)

const hex = (bytes) => Buffer.from(bytes).toString('hex')
const unhex = (text) => new Uint8Array(Buffer.from(text, 'hex'))
const server = (...args) =>
  execFileSync('cargo', ['run', '--quiet', '--locked', '--example', 'server', '--', ...args], {
    cwd: fileURLToPath(root),
    encoding: 'utf8',
  }).trim()

const member = '20e14cd8-ab09-4f4b-87a8-06d2e2e9ff68'
const setup = server('setup')

function register(password, stretching = DEFAULT_STRETCHING) {
  const { state, request } = client.registerStart(password)
  const response = unhex(server('register', setup, member, hex(request)))
  return client.registerFinish(password, state, response, stretching)
}

function login(password, record, stretching = DEFAULT_STRETCHING) {
  const { state, request } = client.loginStart(password)
  const stored = record ? [hex(record)] : []
  const [serverState, response] = server('login', setup, member, hex(request), ...stored).split(' ')
  return { serverState, loggedIn: client.loginFinish(password, state, unhex(response), stretching) }
}

test('a member registers in the browser and logs in at the native server', () => {
  const { record, exportKey, serverPublicKey } = register('Grüße-42')
  assert.equal(hex(serverPublicKey), server('public-key', setup))

  const { serverState, loggedIn } = login('Grüße-42', record)
  assert.equal(server('finish', serverState, hex(loggedIn.finish)), hex(loggedIn.sessionKey))
  assert.deepEqual(loggedIn.exportKey, exportKey)
  assert.deepEqual(loggedIn.serverPublicKey, serverPublicKey)
})

test('a wrong password and an unknown member get the same answer', () => {
  const { record } = register('right')
  assert.equal(login('wrong', record).loggedIn, null)
  assert.equal(login('right', undefined).loggedIn, null)
})

test('a password typed as composed or decomposed characters is the same password', () => {
  const [composed, decomposed] = ['NFC', 'NFD'].map((form) => 'Grüße'.normalize(form))
  assert.notEqual(composed, decomposed)
  const { record } = register(composed)
  assert.notEqual(login(decomposed, record).loggedIn, null)
})

test('what cannot work is an error with its status', () => {
  const { state, request } = client.registerStart('password')
  const response = unhex(server('register', setup, member, hex(request)))
  const finish = (state, response, stretching) => () =>
    client.registerFinish('password', state, response, stretching)
  const status = (status) => (error) => error instanceof OpaqueError && error.status === status
  assert.throws(() => client.registerStart(''), status(-1))
  assert.throws(finish(state, response, { memoryKib: 8, iterations: 1 }), status(-1))
  assert.throws(finish(state, response.slice(1), DEFAULT_STRETCHING), status(-2))
  assert.throws(finish(state.slice(1), response, DEFAULT_STRETCHING), status(-4))
})

test('randomness is all the module asks for, and memory is given back', async () => {
  const module = await WebAssembly.compile(wasm)
  assert.deepEqual(
    WebAssembly.Module.imports(module).map(({ name }) => name),
    ['ropq_random'],
  )
  const instance = await WebAssembly.instantiate(module, { env: { ropq_random: () => {} } })
  const { ropq_wasm_alloc: alloc, ropq_wasm_free: free, memory } = instance.exports
  free(alloc(1 << 20), 1 << 20)
  const before = memory.buffer.byteLength
  for (let round = 0; round < 1000; round++) free(alloc(1 << 20), 1 << 20)
  assert.equal(memory.buffer.byteLength, before)
})

test('the sizes are the ones of the header', () => {
  const header = readFileSync(new URL('include/rust_opaque_ffi.h', root), 'utf8')
  const defined = (name) =>
    Number.parseInt(header.split('#define ROPQ_' + name + ' ')[1], 10)
  for (const [name, size] of Object.entries(SIZES)) {
    assert.equal(size, defined(name + '_BYTES'), name)
  }
  assert.deepEqual(DEFAULT_STRETCHING, {
    memoryKib: defined('DEFAULT_MEMORY_KIB'),
    iterations: defined('DEFAULT_ITERATIONS'),
  })
})

test('only load() makes a client', () => {
  assert.throws(() => new OpaqueClient(), TypeError)
  assert.throws(() => new OpaqueClient(undefined, {}), TypeError)
})
