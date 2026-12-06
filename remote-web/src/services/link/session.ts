// 连接会话存储。
// ticket 是用连接口令加密后的 DSH token，只存 sessionStorage（关闭标签即失效），
// 绝不写 localStorage，也不在地址栏出现。

export type LinkSession = {
  ticket: string
  username: string
  account?: string
  at: number
}

const KEY = 'dsh-link.session'

export function getStoredSession(): LinkSession | null {
  try {
    const raw = sessionStorage.getItem(KEY)
    if (!raw) {return null}
    const obj = JSON.parse(raw)
    if (!obj || typeof obj.ticket !== 'string' || !obj.ticket) {
      // 旧版会话里是明文 token，不能继续使用，直接清掉
      sessionStorage.removeItem(KEY)
      return null
    }
    // 超过 12 小时视为过期，强制重连
    if (Date.now() - Number(obj.at || 0) > 12 * 60 * 60 * 1000) {
      sessionStorage.removeItem(KEY)
      return null
    }
    return obj
  } catch {
    return null
  }
}

export function setStoredSession(s: LinkSession): void {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(s))
  } catch {
    // 隐私模式等场景忽略
  }
}

export function clearStoredSession(): void {
  try {
    sessionStorage.removeItem(KEY)
  } catch {
    // 忽略
  }
}
