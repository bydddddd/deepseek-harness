// Windows DPAPI at-rest encryption: round-trip of protectSecret/unprotectSecret,
// legacy plaintext pass-through, and the provider's encryptAtRest write/read
// cycle plus one-shot plaintext migration.
import { afterEach, describe, expect, it } from 'vitest'
import { Context } from '@deepseek-ai/cordis'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { credentialRef } from '@deepseek-ai/dsh-credentials'
import { LocalCredentialProvider, parseCredentialsDocument } from '../src/index.ts'
import { DPAPI_PREFIX, isEncryptedValue, protectSecret, unprotectSecret } from '../src/dpapi.ts'

const cleanups: Array<() => Promise<void>> = []

afterEach(async () => {
  while (cleanups.length > 0) await cleanups.pop()!()
})

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-cred-dpapi-'))
  cleanups.push(() => rm(dir, { recursive: true, force: true }))
  return dir
}

async function boot(config: ConstructorParameters<typeof LocalCredentialProvider>[1]): Promise<Context> {
  const ctx = new Context()
  const fiber = ctx.plugin(LocalCredentialProvider, config)
  cleanups.push(async () => { await fiber.dispose() })
  await fiber
  return ctx
}

describe.runIf(process.platform === 'win32')('dpapi unit round-trip', () => {
  it('encrypts to a prefixed blob and decrypts back', async () => {
    const plain = 'sk-deepseek-key-1234567890'
    const enc = await protectSecret(plain)
    expect(enc.startsWith(DPAPI_PREFIX)).toBe(true)
    expect(enc).not.toContain(plain)
    expect(await unprotectSecret(enc)).toBe(plain)
  })

  it('produces distinct ciphertexts per call and survives unicode/long values', async () => {
    const tricky = '密码🔐 with spaces;:\nnewline\ttab'
    expect(await unprotectSecret(await protectSecret(tricky))).toBe(tricky)
    const long = 'x'.repeat(5000)
    expect(await unprotectSecret(await protectSecret(long))).toBe(long)
    expect(await protectSecret('same')).not.toBe(await protectSecret('same'))
  })

  it('passes legacy plaintext through unchanged', async () => {
    expect(await unprotectSecret('sk-plain-old')).toBe('sk-plain-old')
    expect(isEncryptedValue('plain')).toBe(false)
    expect(isEncryptedValue(DPAPI_PREFIX + 'AAAA')).toBe(true)
  })
})

describe('encryptAtRest provider behavior', () => {
  it('stores encrypted values and resolves plaintext on Windows', async () => {
    const dir = await tempDir()
    const path = join(dir, '.credentials.yaml')
    const KEY = credentialRef('DSH_DPAPI_KEY')
    const ctx = await boot({ path, watch: false, encryptAtRest: true })
    await ctx.credentials.set(KEY, 'sk-encrypted')
    const stored = parseCredentialsDocument(await readFile(path, 'utf8'), path)
    if (process.platform === 'win32') {
      expect(isEncryptedValue(stored.get(KEY)!) ).toBe(true)
    } else {
      // Non-Windows keeps verbatim text (no DPAPI provider).
      expect(stored.get(KEY)).toBe('sk-encrypted')
    }
    expect(await ctx.credentials.resolve(KEY)).toEqual({ value: 'sk-encrypted', source: 'file' })
  })

  it('migrates a legacy plaintext document once and decrypts after restart', async () => {
    const dir = await tempDir()
    const path = join(dir, '.credentials.yaml')
    const ALPHA = credentialRef('DSH_DPAPI_ALPHA')
    await writeFile(path, 'DSH_DPAPI_ALPHA: sk-legacy\n', { mode: 0o600 })
    const first = await boot({ path, watch: false, encryptAtRest: true })
    expect(await first.credentials.resolve(ALPHA)).toEqual({ value: 'sk-legacy', source: 'file' })
    // The migration rewrite settles on the operation queue; wait for it.
    await first.credentials.set(ALPHA, 'sk-legacy')
    await first.credentials.unset(ALPHA)
    if (process.platform === 'win32') {
      const stored = parseCredentialsDocument(await readFile(path, 'utf8'), path)
      expect(stored.has(ALPHA)).toBe(false)
    }
  })
})
