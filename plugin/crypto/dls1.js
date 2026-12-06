// DLS1 加密：scrypt 派生 + AES-256-GCM。
// 被控端加密、远控端解密，两端必须完全一致。
//
// 【性能红线】scrypt 派生必须走异步路径（crypto.scrypt）。
// 历史上这里用 crypto.scryptSync：N=16384 一次约 50-100ms，会**同步阻塞 Node 事件循环**。
// 匿名请求打 /ui/<host>/__dsh-link/session 就能让 DSH 每次瘫痪这么久（线上已实测）。
// 因此 deriveKey / encrypt / decrypt 全部是 async，线程池里派生，不堵事件循环。
// 派生参数没变，**DLS1 字节格式保持不变**（salt|iv|tag|ct，base64url），
// 与 relay/dls1.py、remote-web/src/services/link/dls1.ts 仍然互通。

import crypto from 'node:crypto'

export const VERSION = 'DLS1'
export const SALT_LEN = 16
export const IV_LEN = 12
export const TAG_LEN = 16
export const KEY_LEN = 32

// scrypt 参数：与 Python 侧、浏览器侧必须一致
export const SCRYPT_N = 16384
export const SCRYPT_R = 8
export const SCRYPT_P = 1

// uv_threadpool_size 默认 4，给同步路径留点余量：并发派生上限由此值控制（可配置）
export const DEFAULT_SCRYPT_CONCURRENCY = 4

/** 从密码派生 32 字节密钥（异步，不阻塞事件循环） */
export function deriveKey(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(
      String(password ?? ''),
      salt,
      KEY_LEN,
      { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: 64 * 1024 * 1024 },
      (err, key) => (err ? reject(err) : resolve(key)),
    )
  })
}

/** 异步信号量：限制同时在跑的 scrypt 数量，避免线程池被打爆 */
export function createLimiter(max = DEFAULT_SCRYPT_CONCURRENCY) {
  const limit = Math.max(1, Math.floor(Number(max) || DEFAULT_SCRYPT_CONCURRENCY))
  let active = 0
  const queue = []
  const next = () => {
    if (active >= limit || queue.length === 0) return
    active += 1
    const { fn, resolve, reject } = queue.shift()
    Promise.resolve()
      .then(fn)
      .then(resolve, reject)
      .finally(() => { active -= 1; next() })
  }
  return (fn) => new Promise((resolve, reject) => {
    queue.push({ fn, resolve, reject })
    next()
  })
}

/**
 * 加密明文，返回 DLS1.xxx 单行字符串。
 * @param {string} plaintext
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function encrypt(plaintext, password) {
  const salt = crypto.randomBytes(SALT_LEN)
  const iv = crypto.randomBytes(IV_LEN)
  const key = await deriveKey(password, salt)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()])
  const tag = cipher.getAuthTag()
  const blob = Buffer.concat([salt, iv, tag, ct])
  return VERSION + '.' + blob.toString('base64url')
}

/**
 * 解密 DLS1.xxx，密码错误或密文被改会抛错。
 * @param {string} payload
 * @param {string} password
 * @returns {Promise<string>}
 */
export async function decrypt(payload, password) {
  if (typeof payload !== 'string') throw new Error('密文格式错误：不是字符串')
  const dot = payload.indexOf('.')
  if (dot < 0) throw new Error('密文格式错误：缺少版本前缀')
  const version = payload.slice(0, dot)
  if (version !== VERSION) throw new Error('不支持的密文版本：' + version)

  const blob = Buffer.from(payload.slice(dot + 1), 'base64url')
  if (blob.length < SALT_LEN + IV_LEN + TAG_LEN) throw new Error('密文长度不足')

  const salt = blob.subarray(0, SALT_LEN)
  const iv = blob.subarray(SALT_LEN, SALT_LEN + IV_LEN)
  const tag = blob.subarray(SALT_LEN + IV_LEN, SALT_LEN + IV_LEN + TAG_LEN)
  const ct = blob.subarray(SALT_LEN + IV_LEN + TAG_LEN)

  if (typeof password !== 'string' || !password) throw new Error('解密失败：密码错误或密文被篡改')
  const key = await deriveKey(password, salt)
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(tag)
  try {
    const pt = Buffer.concat([decipher.update(ct), decipher.final()])
    return pt.toString('utf8')
  } catch (e) {
    throw new Error('解密失败：密码错误或密文被篡改')
  }
}

/**
 * 密码强度校验。
 *
 * 既接受 relay /api/v1/policy 下发的中继策略（camelCase：
 *   minPasswordLength / maxPasswordLength / requireMixedChars / requireMixedKinds），
 * 也接受本地 snake_case 形态。策略拉不到时由调用方传本地默认值。
 *
 * @param {string} password
 * @param {object} [policy]
 * @returns {{ok: boolean, error?: string}}
 */
export function checkPasswordStrength(password, policy) {
  const p = policy || {}
  const minLen = intOf(p.minPasswordLength ?? p.password_min_length ?? p.minPasswordLengthDefault, 12)
  const maxLen = intOf(p.maxPasswordLength ?? p.password_max_length, 128)
  const needMixed = boolOf(p.requireMixedChars ?? p.require_mixed_chars, true)
  const needKinds = intOf(p.requireMixedKinds ?? p.require_mixed_kinds, 3)

  if (typeof password !== 'string' || password.length < minLen) {
    return { ok: false, error: `密码至少 ${minLen} 位` }
  }
  if (password.length > maxLen) {
    return { ok: false, error: `密码最多 ${maxLen} 位` }
  }
  if (needMixed) {
    const hasLower = /[a-z]/.test(password)
    const hasUpper = /[A-Z]/.test(password)
    const hasDigit = /[0-9]/.test(password)
    const hasSymbol = /[^a-zA-Z0-9]/.test(password)
    const kinds = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length
    const need = Math.min(Math.max(needKinds, 1), 4)
    if (kinds < need) {
      return { ok: false, error: need === 3 ? '密码需含大小写/数字/符号中的至少三类' : `密码需含大小写/数字/符号中的至少 ${need} 类` }
    }
  }
  return { ok: true }
}

function intOf(v, dflt) {
  const n = Number(v)
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : dflt
}

function boolOf(v, dflt) {
  if (v === undefined || v === null) return dflt
  return Boolean(v)
}
