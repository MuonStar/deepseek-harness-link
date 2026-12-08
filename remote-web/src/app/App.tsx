import { useEffect, useState } from 'react'
import { useSettings } from '../services/settings.js'
import { LinkScreen } from '../components/link/LinkScreen.js'
import { AccountScreen } from '../components/link/AccountScreen.js'
import { DshFrame } from '../components/link/DshFrame.js'
import { getRelayUrl } from '../services/link/connect.js'
import { getStoredSession, setStoredSession, clearStoredSession } from '../services/link/session.js'
import {
  clearAccountSession,
  getAccountSession,
  logoutAccount,
  restoreAccountSession,
  setAccountSession,
  type AccountSession,
} from '../services/link/account.js'
import styles from './App.module.css'

const LOGIN_HASH = '#/login'
const userHash = (name: string) => '#/u/' + encodeURIComponent(name)

/**
 * 远控端外壳：登录页与用户专属页是两个真实地址（hash 路由，静态托管下不用改服务器）。
 *
 *   #/login        登录 / 注册
 *   #/u/<账号名>    该账号的连接页（设备列表）→ 连上后嵌入被控端 DSH
 *
 * 刷新不丢登录：relay 下发的 HttpOnly Cookie 让 restoreAccountSession() 能把
 * 会话问回来；连接票据在 sessionStorage，刷新后直接恢复已连接的 DSH。
 *
 * 连接口令**不跨组件保留**：只在 LinkScreen 里输入一次，用来解出 DSH token，
 * 之后换票（relay /api/v1/ui/ticket）走账号会话，不再需要口令。
 */
export const App = () => {
  // undefined = 还在问 relay 当前是否已登录
  const [account, setAccount] = useState<AccountSession | null | undefined>(
    () => getAccountSession() ?? undefined,
  )
  const [link, setLink] = useState(() => getStoredSession())
  // 手动改地址栏 hash 时触发一次纠正
  const [routeTick, setRouteTick] = useState(0)
  // 语言只用于 <html lang> 与 Toast 文案；界面语言跟随系统/上次选择
  const locale = useSettings((state) => state.locale)

  useEffect(() => {
    document.documentElement.lang = locale
  }, [locale])

  // 首次加载：内存里没有会话就用 Cookie 问一次
  useEffect(() => {
    if (getAccountSession()) {
      return
    }
    let cancelled = false
    void restoreAccountSession(getRelayUrl()).then((s) => {
      if (!cancelled) {
        setAccount(s)
      }
    })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    const onHashChange = () => setRouteTick((n) => n + 1)
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])

  // 地址跟着登录状态走。用 replace 而不是 push：否则后退会回到一个立刻又被
  // 纠正回去的地址，按几次都停在同一页。
  useEffect(() => {
    if (account === undefined) {
      return
    }
    const want = account ? userHash(account.username) : LOGIN_HASH
    if (window.location.hash !== want) {
      window.history.replaceState(null, '', want)
    }
  }, [account, routeTick])

  if (account === undefined) {
    return <div className={styles.boot}>正在确认登录状态…</div>
  }

  // 未登录：登录 / 注册页
  if (!account) {
    return (
      <AccountScreen
        onLoggedIn={(s) => {
          setAccountSession(s)
          setAccount(s)
        }}
      />
    )
  }

  // 连接令牌必须属于当前账号；换账号后留下的旧令牌一律作废
  const activeLink = link && link.account === account.username ? link : null

  // 已登录但还没有属于该账号的连接：用户专属页（设备列表 + 连接）
  if (!activeLink) {
    return (
      <LinkScreen
        accountName={account.username}
        onLogout={() => {
          void logoutAccount(getRelayUrl())
          clearAccountSession()
          // 连接票据属于"上一个登录态"：不清的话同一账号再登录，12 小时内
          // 会在 sessionStorage 里找到旧票据，跳过连接口令直接进。
          clearStoredSession()
          setLink(null)
          setAccount(null)
        }}
        onConnected={(ticket, username) => {
          const next = { ticket, username, account: account.username, at: Date.now() }
          setStoredSession(next)
          setLink(next)
        }}
      />
    )
  }

  // 已连接：直接嵌入被控端的 DSH Web UI
  // 先用本地票据换 cookie，再加载不带 token 的 /ui/<host>/
  return (
    <DshFrame
      ticket={activeLink.ticket}
      username={activeLink.username}
      onDisconnect={() => {
        clearStoredSession()
        setLink(null)
      }}
    />
  )
}
