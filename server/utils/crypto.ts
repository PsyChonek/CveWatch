import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto'

function key(): Buffer {
  const raw = process.env.NUXT_ENCRYPTION_KEY || ''
  const buf = Buffer.from(raw, 'base64')
  if (buf.length !== 32) {
    throw new Error('NUXT_ENCRYPTION_KEY must be 32 bytes, base64 encoded')
  }
  return buf
}

// AES-256-GCM, output "v1.<iv>.<tag>.<ciphertext>" in base64url.
export function encryptJson(value: unknown, keyBuf: Buffer = key()): string {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', keyBuf, iv)
  const data = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  return ['v1', iv.toString('base64url'), tag.toString('base64url'), data.toString('base64url')].join('.')
}

export function decryptJson<T>(payload: string, keyBuf: Buffer = key()): T {
  const [version, iv, tag, data] = payload.split('.')
  if (version !== 'v1' || !iv || !tag || !data) throw new Error('Unsupported secret format')
  const decipher = createDecipheriv('aes-256-gcm', keyBuf, Buffer.from(iv, 'base64url'))
  decipher.setAuthTag(Buffer.from(tag, 'base64url'))
  const plain = Buffer.concat([decipher.update(Buffer.from(data, 'base64url')), decipher.final()])
  return JSON.parse(plain.toString('utf8')) as T
}

export function randomToken(bytes = 24): string {
  return randomBytes(bytes).toString('base64url')
}

export function hmacSha256(secret: string, body: string): string {
  return createHmac('sha256', secret).update(body).digest('hex')
}
