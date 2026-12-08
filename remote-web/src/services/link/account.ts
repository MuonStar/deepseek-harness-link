// 账号会话：令牌只放内存（模块级变量），跨刷新靠 relay 下发的 HttpOnly Cookie。
//
// 为什么不放 sessionStorage / localStorage：远控页（/remote/）和被控端 UI
// （/ui/<host>/）在同一个站点下，被控端页面里的脚本只要拿到
// window.parent.sessionStorage 就能把令牌读走，再拿去调 /api/v1/device/code
// 给自己签发接入码，把自己的设备永久绑进受害者账号。
//
// 现在 relay 在登录/注册成功时下发一条 HttpOnly Cookie（见 relay/relay/api.py
// 的 _session_cookie），浏览器自己带上，页面脚本（含同源 iframe）读不到。
// 于是：
//   * 本次页面生命周期内登录：内存里留着令牌，请求带 Authorization 头；
//   * 刷新之后：内存令牌没了，restoreAccountSession() 用 Cookie 问
//     /api/v1/account/me 把账号信息取回来，后续请求全靠 Cookie。
// 两种来源 relay 都认（_session_token 先看头再看 Cookie）。

export type AccountSession = {
  /** 本次页面生命周期内登录拿到的令牌；刷新后由 Cookie 恢复时为空 */
  token?: string
  username: string
  maxHosts: number
  at: number
}

/** 令牌只在这里：模块级内存，随页面卸载消失 */
let session: AccountSession | null = null

export function getAccountSession(): AccountSession | null {
  return session
}

export function setAccountSession(s: AccountSession): void {
  session = s
}

export function clearAccountSession(): void {
  session = null
}

export function accountAuthHeaders(): Record<string, string> {
  const s = getAccountSession()
  return s?.token ? { Authorization: 'Bearer ' + s.token } : {}
}

function errorText(code: string, fallback: string): string {
  const map: Record<string, string> = {
    invalid_credentials: '账号或密码不正确',
    registration_closed: '服务器已关闭注册',
    invalid_invite: '邀请码无效或已用完',
    username_taken: '该账号名已被占用',
    weak_password: '密码至少 8 位',
    invalid_username: '账号名需 3-32 位，小写字母开头，可含数字、下划线、连字符',
    reserved_username: '该账号名不可用',
    rate_limited: '尝试过于频繁，请稍后再试',
    login_required: '请先登录账号',
    not_logged_in: '登录已失效，请重新登录账号',
    invalid_code: '接入码无效',
    code_used: '接入码已被使用',
    code_expired: '接入码已过期',
    host_already_bound: '该设备已绑定其他账号',
    host_quota_exceeded: '账号下的设备数量已达上限',
    host_not_bound: '该设备还没有绑定账号',
    not_your_host: '该设备不属于当前账号',
    host_not_found: '该设备不存在或不属于当前账号',
    ticket_unavailable: '服务器暂未启用 UI 票据，请联系部署者',
  }
  return map[code] || fallback || code || '请求失败'
}

/** 登录/注册成功后的响应字段 */
type LoginResponse = {
  token: string
  username: string
  maxHosts?: number
  ok?: boolean
  error?: string
}

/** 设备接入码响应字段 */
type DeviceCodeResponse = {
  code: string
  expiresAt: string
  ttlSeconds: number
  ok?: boolean
  error?: string
}

/** 读取 JSON 响应；非 2xx 或 ok:false 一律抛错。用泛型代替 any，保持调用处有字段类型。 */
async function readJson<T extends Record<string, unknown>>(r: Response): Promise<T> {
  const j = (await r.json().catch(() => ({}))) as T
  if (!r.ok || j.ok === false) {
    throw new Error(errorText(String(j.error || ''), '服务器返回错误（HTTP ' + r.status + '）'))
  }
  return j
}

export type RelayConfig = {
  registration: 'open' | 'invite' | 'closed'
  defaultMaxHosts: number
  requireAccount: boolean
  bootstrapOpen: boolean
  bindCodeTtlMinutes: number
}

export async function fetchRelayConfig(base: string): Promise<RelayConfig> {
  const r = await fetch(base + '/api/v1/config')
  return readJson<RelayConfig & Record<string, unknown>>(r)
}

export async function loginAccount(
  base: string,
  username: string,
  password: string,
): Promise<AccountSession> {
  const r = await fetch(base + '/api/v1/account/login', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  })
  const j = await readJson<LoginResponse>(r)
  return {
    token: j.token,
    username: j.username,
    maxHosts: Number(j.maxHosts || 3),
    at: Date.now(),
  }
}

export async function registerAccount(
  base: string,
  username: string,
  password: string,
  invite: string,
): Promise<AccountSession> {
  const r = await fetch(base + '/api/v1/account/register', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password, invite }),
  })
  const j = await readJson<LoginResponse>(r)
  return {
    token: j.token,
    username: j.username,
    maxHosts: Number(j.maxHosts || 3),
    at: Date.now(),
  }
}

/**
 * 页面加载时用 Cookie 把会话问回来（刷新后内存里没有令牌）。
 * 没登录 / Cookie 失效返回 null；网络错误也按未登录处理，交给登录页重试。
 */
export async function restoreAccountSession(base: string): Promise<AccountSession | null> {
  if (!base) {
    return null
  }
  try {
    const r = await fetch(base + '/api/v1/account/me', {
      credentials: 'include',
      cache: 'no-store',
    })
    if (r.status === 401) {
      return null
    }
    const j = await readJson<Record<string, unknown>>(r)
    const username = typeof j.username === 'string' ? j.username : ''
    if (!username) {
      return null
    }
    return { username, maxHosts: Number(j.maxHosts || 3), at: Date.now() }
  } catch {
    return null
  }
}

export async function logoutAccount(base: string): Promise<void> {
  await fetch(base + '/api/v1/account/logout', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...accountAuthHeaders() },
    body: '{}',
  }).catch(() => undefined)
}

export async function createDeviceCode(
  base: string,
  ttlMinutes?: number,
): Promise<{ code: string; expiresAt: string; ttlSeconds: number }> {
  const r = await fetch(base + '/api/v1/device/code', {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...accountAuthHeaders() },
    body: JSON.stringify(ttlMinutes ? { ttlMinutes } : {}),
  })
  const j = await readJson<DeviceCodeResponse>(r)
  return { code: j.code, expiresAt: j.expiresAt, ttlSeconds: j.ttlSeconds }
}

export type UiTicket = {
  /** relay 签发的短时票据（v1.<payload>.<sig>），只对单个 host 有效 */
  ticket: string
  /** 过期时间（epoch 秒） */
  expiresAt: number
  /** 票据绑定的主机名 */
  host: string
}

/**
 * 用账号会话换一张只对 `host` 有效的短时 UI 票据。
 * iframe 导航带不了 Authorization 头，所以 /ui 门禁靠这张票（走 ?t= 或换 Cookie）。
 */
export async function fetchUiTicket(base: string, host: string): Promise<UiTicket> {
  const r = await fetch(base + '/api/v1/ui/ticket?host=' + encodeURIComponent(host), {
    credentials: 'include',
    headers: accountAuthHeaders(),
  })
  const j = await readJson<Record<string, unknown>>(r)
  const ticket = typeof j.ticket === 'string' ? j.ticket : ''
  if (!ticket) {
    throw new Error(errorText('ticket_unavailable', '服务器没有返回票据'))
  }
  return {
    ticket,
    expiresAt: Number(j.expiresAt || 0),
    host: typeof j.host === 'string' && j.host ? j.host : host,
  }
}
