// 账号会话：登录令牌只放内存（模块级变量），页面刷新即失效、必须重新登录。
//
// 为什么不放 sessionStorage：远控页（/remote/）和被控端 UI（/ui/<host>/）在同一个
// 站点下，被控端页面里的脚本只要拿到 window.parent.sessionStorage 就能把令牌
// 读走，再拿去调 /api/v1/device/code 给自己签发接入码，把自己的设备永久绑进
// 受害者账号。内存变量落在本模块的闭包里，任何同源页面（含父窗口）都拿不到。
//
// 兼容逻辑：旧版本把会话写在 sessionStorage 的 `dsh-link.account` 里，
// getAccountSession() 读到就迁移进内存并把那条记录删掉，升级后不需要重新登录。

export type AccountSession = {
  token: string
  username: string
  maxHosts: number
  at: number
}

/** 旧版本用的存储键，只用于一次性迁移，迁移完立刻删除 */
const LEGACY_KEY = 'dsh-link.account'
/** 会话绝对有效期 12 小时（服务端还有自己的 ttl，这里只是本地兜底） */
const SESSION_MAX_AGE_MS = 12 * 60 * 60 * 1000

/** 令牌只在这里：模块级内存，随页面卸载消失 */
let session: AccountSession | null = null

/** 把旧版本遗留在 sessionStorage 里的会话搬进内存，然后删掉原记录 */
function migrateLegacy(): AccountSession | null {
  try {
    const raw = sessionStorage.getItem(LEGACY_KEY)
    // 无论内容是否可用都删掉：令牌不应该继续躺在会话存储里
    sessionStorage.removeItem(LEGACY_KEY)
    if (!raw) {
      return null
    }
    const obj = JSON.parse(raw)
    if (!obj || typeof obj.token !== 'string' || !obj.token) {
      return null
    }
    if (Date.now() - Number(obj.at || 0) > SESSION_MAX_AGE_MS) {
      return null
    }
    return obj as AccountSession
  } catch {
    return null
  }
}

export function getAccountSession(): AccountSession | null {
  if (!session) {
    session = migrateLegacy()
  }
  if (!session) {
    return null
  }
  if (Date.now() - Number(session.at || 0) > SESSION_MAX_AGE_MS) {
    session = null
    return null
  }
  return session
}

export function setAccountSession(s: AccountSession): void {
  session = s
  // 顺手清掉可能还残留的旧记录
  try {
    sessionStorage.removeItem(LEGACY_KEY)
  } catch {
    // 隐私模式忽略
  }
}

export function clearAccountSession(): void {
  session = null
  try {
    sessionStorage.removeItem(LEGACY_KEY)
  } catch {
    // 忽略
  }
}

export function accountAuthHeaders(): Record<string, string> {
  const s = getAccountSession()
  return s ? { Authorization: 'Bearer ' + s.token } : {}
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

export async function logoutAccount(base: string): Promise<void> {
  const headers = accountAuthHeaders()
  if (!headers.Authorization) {
    return
  }
  await fetch(base + '/api/v1/account/logout', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: '{}',
  }).catch(() => undefined)
}

export async function createDeviceCode(
  base: string,
  ttlMinutes?: number,
): Promise<{ code: string; expiresAt: string; ttlSeconds: number }> {
  const r = await fetch(base + '/api/v1/device/code', {
    method: 'POST',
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