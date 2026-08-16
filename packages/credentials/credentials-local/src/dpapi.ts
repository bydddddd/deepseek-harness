/**
 * Windows DPAPI protection for credential values at rest.
 *
 * Credential values in `$DSH_HOME/.credentials.yaml` are stored as
 * `enc:dpapi:<base64>` on Windows: the value is encrypted with the current
 * user's DPAPI key (CryptProtectData) so the plaintext exists only in the
 * provider's memory and is bound to the OS user account, surviving neither a
 * raw file copy nor a different account. On POSIX the file's owner-only mode
 * (0600, enforced by the provider's `assertOwnerOnly`) is the protection
 * boundary, so values are stored verbatim there and this module is a no-op.
 *
 * The koffi native FFI dependency is loaded lazily and only on Windows, so a
 * non-Windows process never loads it.
 * @module @deepseek-ai/dsh-credentials-local/dpapi
 */

/** Stored-value prefix marking a DPAPI-encrypted blob. */
export const DPAPI_PREFIX = 'enc:dpapi:'

/** Whether a stored value carries the DPAPI encryption prefix. */
export function isEncryptedValue(value: string): boolean {
  return value.startsWith(DPAPI_PREFIX)
}

/**
 * Minimal koffi surface used here; the full FFI library has far more API
 * than this module needs, and importing its types would widen the surface.
 */
interface DpapiKoffi {
  load(name: string): {
    func(convention: string, name: string, result: string, args: unknown[]): (...args: unknown[]) => number
  }
  struct(name: string, def: Record<string, string>): unknown
  array(type: string, length: number): unknown
  out(type: string): unknown
  alloc(type: string, length: number): unknown
  encode(ptr: unknown, type: unknown, value: Buffer): void
  decode(ptr: unknown, type: unknown): number[]
  free(ptr: unknown): void
}

interface Win32Bindings {
  koffi: DpapiKoffi
  cryptProtectData: (...args: unknown[]) => number
  cryptUnprotectData: (...args: unknown[]) => number
  localFree: (ptr: unknown) => void
  getLastError: () => number
}

/** Lazily loaded Win32 bindings; set only on Windows. */
let bindings: Win32Bindings | undefined

async function loadBindings(): Promise<Win32Bindings> {
  if (bindings !== undefined) return bindings
  const koffi = (await import('koffi')).default as DpapiKoffi
  const crypt32 = koffi.load('crypt32.dll')
  koffi.struct('DATA_BLOB', { cbData: 'uint32', pbData: 'void*' })
  const cryptProtectData = crypt32.func('__stdcall', 'CryptProtectData', 'int', [
    'DATA_BLOB*',
    'str16',
    'DATA_BLOB*',
    'void*',
    'void*',
    'uint32',
    koffi.out('DATA_BLOB*'),
  ]) as (...args: unknown[]) => number
  const cryptUnprotectData = crypt32.func('__stdcall', 'CryptUnprotectData', 'int', [
    'DATA_BLOB*',
    'str16*',
    'DATA_BLOB*',
    'void*',
    'void*',
    'uint32',
    koffi.out('DATA_BLOB*'),
  ]) as (...args: unknown[]) => number
  const kernel32 = koffi.load('kernel32.dll')
  const localFree = kernel32.func('__stdcall', 'LocalFree', 'void*', ['void*']) as (ptr: unknown) => void
  const getLastError = kernel32.func('__stdcall', 'GetLastError', 'uint', []) as () => number
  bindings = { koffi, cryptProtectData, cryptUnprotectData, localFree, getLastError }
  return bindings
}

/**
 * Encrypt one plaintext credential value for storage, or pass it through on
 * POSIX where the owner-only file mode is the protection boundary.
 * @param plain - the plaintext value to store.
 * @returns the storable text (`enc:dpapi:<base64>` on Windows, verbatim elsewhere).
 */
export async function protectSecret(plain: string): Promise<string> {
  if (process.platform !== 'win32') return plain
  const { koffi, cryptProtectData, getLastError, localFree } = await loadBindings()
  const bytes = Buffer.from(plain, 'utf8')
  const inBlob = {
    cbData: bytes.length,
    pbData: koffi.alloc('uint8', bytes.length),
  }
  try {
    koffi.encode(inBlob.pbData, koffi.array('uint8', bytes.length), bytes)
    const outBlob = { cbData: 0, pbData: null }
    const ok = cryptProtectData(inBlob, null, null, null, null, 0, outBlob)
    if (!ok) throw new Error(`credentials-local: CryptProtectData failed (Win32 ${getLastError()})`)
    const encoded = koffi.decode(outBlob.pbData, koffi.array('uint8', outBlob.cbData))
    const b64 = Buffer.from(encoded).toString('base64')
    localFree(outBlob.pbData)
    return DPAPI_PREFIX + b64
  } finally {
    koffi.free(inBlob.pbData)
  }
}

/**
 * Decrypt one stored credential value. Values without the DPAPI prefix are
 * legacy plaintext (or POSIX-stored) and pass through; a prefixed value on a
 * non-Windows platform cannot be decrypted and fails loud rather than
 * serving ciphertext as a credential.
 * @param stored - the value read from the credentials document.
 * @returns the plaintext credential value.
 */
export async function unprotectSecret(stored: string): Promise<string> {
  if (!isEncryptedValue(stored)) return stored
  if (process.platform !== 'win32') {
    throw new Error('credentials-local: a stored credential is Windows DPAPI-encrypted and cannot be decrypted on this platform')
  }
  const { koffi, cryptUnprotectData, getLastError, localFree } = await loadBindings()
  const bytes = Buffer.from(stored.slice(DPAPI_PREFIX.length), 'base64')
  const inBlob = {
    cbData: bytes.length,
    pbData: koffi.alloc('uint8', bytes.length),
  }
  try {
    koffi.encode(inBlob.pbData, koffi.array('uint8', bytes.length), bytes)
    const outBlob = { cbData: 0, pbData: null }
    const ok = cryptUnprotectData(inBlob, null, null, null, null, 0, outBlob)
    if (!ok) throw new Error(`credentials-local: CryptUnprotectData failed (Win32 ${getLastError()})`)
    const decoded = koffi.decode(outBlob.pbData, koffi.array('uint8', outBlob.cbData))
    const plain = Buffer.from(decoded).toString('utf8')
    localFree(outBlob.pbData)
    return plain
  } finally {
    koffi.free(inBlob.pbData)
  }
}
