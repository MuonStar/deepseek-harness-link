// DLS1 浏览器端解密：scrypt 派生 + AES-256-GCM。
// scrypt 使用 @noble/hashes（经过审计的纯 JS 实现）。
//
// ── 参数是**跨端契约**，不要随手改 ──────────────────────────────────────────
// 这些参数必须与 relay/relay/dls1.py（Python）和 plugin/crypto/dls1.js（Node）
// 三方完全一致，任何一端改了都会让另一端解不开票据；而且 DLS1 blob 里
// **不携带** scrypt 参数（只有 salt/iv/tag/ct），改参数没有平滑迁移的可能。
// 所以它们被集中在这里的常量里，只是为了让"改错的风险"一眼可见，不是配置项。
//
//   N=16384 (2^14)  内存 ≈ 128 * N * r = 16 MiB
//   r=8             库默认值；n*r*128 = 16MiB，浏览器端可接受
//   p=1             生产环境不需要 >1
//   dkLen=32        AES-256
//
// 参数强度取舍：N 越大越抗暴力破解，但浏览器端是纯 JS 实现，
// 移动端把 N 翻倍会让一次解密从 ~200ms 涨到 ~400ms 以上（超出用户可感知范围），
// 所以这里保持 16384。要提强度的话应当引入带版本号的 DLS2 格式（blob 里带
// 参数或版本号），而不是原地改这几个数字。

import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js'

/** 版本前缀，出现在 blob 里，跨端共用 */
const VERSION = 'DLS1'
/** 布局：salt(16) + iv(12) + tag(16) + ct(*) */
const SALT_LEN = 16
const IV_LEN = 12
const TAG_LEN = 16
/** scrypt 输出长度 = AES-256 密钥长度 */
const KEY_LEN = 32

/** scrypt CPU/内存代价参数，见文件头说明；改动前先读上面的兼容性警告 */
const SCRYPT_PARAMS = {
  /** 2^14，内存 ≈ 16 MiB */
  N: 16384,
  /** 块大小，与 N 共同决定内存占用 */
  r: 8,
  /** 并行度，需与其余两端一致 */
  p: 1,
} as const

/** base64url 解码为 Uint8Array */
function b64urlToBytes(text: string): Uint8Array {
  const norm = text.replace(/-/g, '+').replace(/_/g, '/')
  const pad = '='.repeat((4 - (norm.length % 4)) % 4)
  const bin = atob(norm + pad)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) {out[i] = bin.charCodeAt(i)}
  return out
}

/** 字节转 base64url（无填充） */
function bytesToB64url(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) {bin += String.fromCharCode(bytes[i])}
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** 用口令和盐派生 32 字节密钥 */
function deriveKey(password: string, salt: Uint8Array): Uint8Array {
  return nobleScrypt(new TextEncoder().encode(password), salt, {
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
    dkLen: KEY_LEN,
  })
}

/**
 * 解密 DLS1.xxx 载荷。
 * 密码错误或密文被篡改时抛错。
 */
export async function decryptDls1(payload: string, password: string): Promise<string> {
  if (typeof payload !== 'string') {throw new Error('密文格式错误')}
  const dot = payload.indexOf('.')
  if (dot < 0) {throw new Error('密文缺少版本前缀')}

  const version = payload.slice(0, dot)
  if (version !== VERSION) {throw new Error('不支持的密文版本：' + version)}

  const blob = b64urlToBytes(payload.slice(dot + 1))
  if (blob.length < SALT_LEN + IV_LEN + TAG_LEN) {throw new Error('密文长度不足')}

  const salt = blob.subarray(0, SALT_LEN)
  const iv = blob.subarray(SALT_LEN, SALT_LEN + IV_LEN)
  const tag = blob.subarray(SALT_LEN + IV_LEN, SALT_LEN + IV_LEN + TAG_LEN)
  const ct = blob.subarray(SALT_LEN + IV_LEN + TAG_LEN)

  const rawKey = deriveKey(password, salt)
  // WebCrypto 的 BufferSource 要求 ArrayBuffer，而 noble 返回 Uint8Array<ArrayBufferLike>，
  // 需要显式复制成独立 ArrayBuffer。
  const keyBytes = new Uint8Array(rawKey).buffer
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt'])

  // WebCrypto 的 AES-GCM 期望 tag 附在密文末尾
  const combined = new Uint8Array(ct.length + TAG_LEN)
  combined.set(ct, 0)
  combined.set(tag, ct.length)

  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv).buffer },
      key,
      new Uint8Array(combined).buffer,
    )
    return new TextDecoder().decode(plain)
  } catch {
    throw new Error('解密失败：密码错误或密文被篡改')
  }
}

/**
 * 加密成 DLS1.xxx 票据。连接口令只在本地参与派生，不随票据上传。
 */
export async function encryptDls1(plaintext: string, password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN))
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN))
  const rawKey = deriveKey(password, salt)
  const keyBytes = new Uint8Array(rawKey).buffer
  const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt'])
  const encrypted = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: new Uint8Array(iv).buffer },
      key,
      new TextEncoder().encode(plaintext),
    ),
  )
  // WebCrypto 的密文末尾自带 16 字节 tag，DLS1 要求 tag 位于密文之前
  const ct = encrypted.subarray(0, encrypted.length - TAG_LEN)
  const tag = encrypted.subarray(encrypted.length - TAG_LEN)
  const blob = new Uint8Array(SALT_LEN + IV_LEN + TAG_LEN + ct.length)
  blob.set(salt, 0)
  blob.set(iv, SALT_LEN)
  blob.set(tag, SALT_LEN + IV_LEN)
  blob.set(ct, SALT_LEN + IV_LEN + TAG_LEN)
  return VERSION + '.' + bytesToB64url(blob)
}

/** 供测试：导出派生函数 */
export { deriveKey as __deriveKeyForTest }