// 连接层：主机列表、发起请求、取密文、解密。
// 服务器只做转发，密码与 token 都在本地。

import { decryptDls1 } from './dls1.js'
import { accountAuthHeaders } from './account.js'
import { linkConfig } from './config.js'

export type HostInfo = {
  username: string
  label: string
  platform: string
  online: boolean
  degraded: boolean
}

/** /api/v1/hosts 返回的单条主机信息（字段可能缺失，故都按可选处理） */
type RawHost = {
  username: string
  label?: string
  platform?: string
  online?: boolean
  degraded?: boolean
}

export type ConnectError = {
  code: string
  message: string
  retryAfterSeconds?: number
}

const RELAY_STORAGE_KEY = 'dsh-link.relayUrl'

/** 允许明文 http 的主机名（仅本机调试用） */
const LOCAL_HOSTNAMES = new Set(['localhost', '127.0.0.1', '[::1]', '::1'])

function relayBase(): string {
  let saved = ''
  try {
    saved = localStorage.getItem(RELAY_STORAGE_KEY) || ''
  } catch {
    saved = ''
  }
  // 读取路径也必须规范化：写入走的是 normalizeRelay()，但 localStorage 是
  // 同源可写的，任何同源脚本（含同源 iframe）都能塞一个 http:// 或别的域名进来。
  // 不校验就等于把后续所有 Bearer 令牌与 DLS1 票据改投到那个地址。
  const cleaned = saved ? normalizeRelay(saved) : ''
  if (saved && !cleaned) {
    // 存量脏值：清掉并回退默认，避免每次加载都带着一个非法地址
    try { localStorage.removeItem(RELAY_STORAGE_KEY) } catch { /* 忽略 */ }
  }
  return cleaned || normalizeRelay(linkConfig.relayUrl) || ''
}

export function setRelayUrl(url: string): void {
  localStorage.setItem(RELAY_STORAGE_KEY, normalizeRelay(url))
}

/** 明文 http 是否被允许：只有本机调试例外，且要部署者没关掉这个例外 */
function allowPlainHttp(hostname: string): boolean {
  return linkConfig.allowInsecureLocalRelay && LOCAL_HOSTNAMES.has(hostname)
}

/**
 * 规范化服务器地址：补协议、去尾斜杠、校验。
 * **只接受 https**（唯一例外是 localhost/127.0.0.1，且可用
 * linkConfig.allowInsecureLocalRelay 关掉）。
 * 明文 http 会把账号令牌、设备列表全部暴露在链路上，还会让 CSP 的
 * connect-src 白名单失去意义，所以除本机调试外一律拒绝。
 */
export function normalizeRelay(input: string): string {
  let s = String(input || '').trim()
  if (!s) {
    return ''
  }
  // 用户可能只填域名，补 https；但**显式写了非 http(s) 协议就拒绝**，
  // 不要把 ftp://x.com 拼成看起来合法的 https://ftp//x.com（旧实现会这样，
  // 结果是把请求发到一台无关的主机 ftp 上）。
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    // 没有 authority 段。可能是域名，也可能是 javascript:/data: 这类协议。
    // 形如 "scheme:非数字" 视为协议并拒绝；"localhost:8090" 这类
    // "主机:端口" 的数字后缀不会被误伤。
    if (/^[a-z][a-z0-9+.-]*:(?!\d)/i.test(s)) {
      return ''
    }
    s = 'https://' + s
  }
  try {
    const u = new URL(s)
    if (!u.hostname) {
      return ''
    }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') {
      return ''
    }
    if (u.protocol === 'http:' && !allowPlainHttp(u.hostname)) {
      return ''
    }
    return (u.origin + u.pathname).replace(/\/+$/, '')
  } catch {
    return ''
  }
}

export function getRelayUrl(): string {
  return relayBase()
}

/** 错误码到用户可读文案 */
const ERROR_TEXT: Record<string, string> = {
  host_offline: '被控端不在线（可能已关机或断网）',
  host_degraded: '被控端在线，但其 DSH 当前不可用',
  host_busy: '该主机正在为另一台设备提供连接，请稍后再试',
  host_not_registered: '该用户名未注册',
  cooldown: '请求过于频繁，已进入冷却期',
  rate_limited: '请求过于频繁',
  token_unavailable: '被控端拿不到 DSH token（DSH 可能未启动）',
  invalid: '口令不正确',
  timeout: '被控端未在有效期内应答',
  login_required: '登录已失效，请重新登录账号',
  not_your_host: '该设备不属于当前账号',
  host_not_bound: '该设备还没有绑定账号，请先在被控端生成接入码',
  request_not_found: '请求不存在或无权查看',
}

function toError(code: string, extra?: { retryAfterSeconds?: number }): ConnectError {
  return {
    code,
    message: ERROR_TEXT[code] || code,
    retryAfterSeconds: extra?.retryAfterSeconds,
  }
}

/** 拉取在线主机列表 */
export async function listHosts(baseOverride?: string): Promise<HostInfo[]> {
  const base = baseOverride ? normalizeRelay(baseOverride) : relayBase()
  const r = await fetch(base + '/api/v1/hosts', {
    credentials: 'include',
    headers: accountAuthHeaders(),
  })
  if (r.status === 401) {
    throw new Error('登录已失效，请重新登录账号')
  }
  if (!r.ok) {
    throw new Error('无法连接服务器（HTTP ' + r.status + '）')
  }
  const j = (await r.json()) as { ok?: boolean; hosts?: RawHost[] }
  if (!j.ok) {
    throw new Error('服务器返回错误')
  }
  return (j.hosts || []).map((h) => ({
    username: h.username,
    label: h.label || h.username,
    platform: h.platform || '',
    online: Boolean(h.online),
    degraded: Boolean(h.degraded),
  }))
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms))
}

/**
 * 完整连接流程：请求 → 等应答 → 取密文 → 本地解密。
 * @param username 目标主机名
 * @param password 本地密码（不会发给任何服务器）
 * @param onProgress 进度回调
 */
export async function connect(
  username: string,
  password: string,
  onProgress?: (stage: string) => void,
): Promise<{ token: string }> {
  const base = relayBase()

  onProgress?.('正在请求主机 ' + username + ' …')
  const reqResp = await fetch(base + '/api/v1/request', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...accountAuthHeaders() },
    body: JSON.stringify({ username, note: 'web-' + deviceTag() }),
  })
  const reqBody = await reqResp.json().catch(() => ({}))

  if (!reqBody.ok) {
    const err = toError(reqBody.error || 'unknown', reqBody)
    throw Object.assign(new Error(err.message), { connectError: err })
  }

  const rid: string = reqBody.requestId
  const ttl: number = reqBody.ttlSeconds || 300
  const deadline = Date.now() + ttl * 1000

  onProgress?.('等待被控端应答 …')
  let encrypted = ''
  while (Date.now() < deadline) {
    await sleep(1200)
    const r = await fetch(base + '/api/v1/result?requestId=' + encodeURIComponent(rid), {
      credentials: 'include',
      headers: accountAuthHeaders(),
    })
    const j = await r.json().catch(() => ({}))

    if (j.status === 'done') { encrypted = j.encrypted || ''; break }
    if (j.status === 'failed') {
      const err = toError(j.error || 'unknown');
      throw Object.assign(new Error(err.message), { connectError: err })
    }
    if (j.status === 'timeout') {
      const err = toError('timeout');
      throw Object.assign(new Error(err.message), { connectError: err })
    }
    if (j.status === 'already_fetched') {
      throw new Error('密文已被取走，请重新连接')
    }
    onProgress?.('等待中…');
  }

  if (!encrypted) {
    const err = toError('timeout');
    throw Object.assign(new Error(err.message), { connectError: err })
  }

  onProgress?.('用本地密码解密 …')
  try {
    const token = await decryptDls1(encrypted, password)
    return { token }
  } catch (e: unknown) {
    throw new Error(e instanceof Error ? e.message : '解密失败（密码不对？）')
  }
}

/** 设备标识：同一浏览器固定 */
function deviceTag(): string {
  let tag = localStorage.getItem('dsh-link.device')
  if (!tag) {
    tag = Math.random().toString(36).slice(2, 8)
    localStorage.setItem('dsh-link.device', tag)
  }
  return tag
}