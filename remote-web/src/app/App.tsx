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
} from '../services/link/account.js'

/**
 * 远控端外壳：只负责三屏流程，聊天原型已整体删除。
 *
 *   AccountScreen（登录账号）→ LinkScreen（选设备 / 输入连接口令）→ DshFrame（嵌入被控端 DSH）
 *
 * 每一屏都是"要么返回这一屏，要么往下走"，所以运行到这里必然停在其中一屏，
 * 不存在第四种返回分支。
 */
export const App = () => {
  // 远控连接状态：未连接时先登录账号，再选设备
  const [link, setLink] = useState(() => getStoredSession())
  const [account, setAccount] = useState(() => getAccountSession())
  // 连接口令**不跨组件保留**：只在 LinkScreen 里输入一次，用来解出 DSH token，
  // 之后换票（relay /api/v1/ui/ticket）走账号会话，不再需要口令。
  // 这样口令不驻留在 App 的 state 里，也没有机会被别的组件读到。
  // 连接令牌必须属于当前账号；升级前留下的旧令牌或换账号后的令牌一律作废
  const activeLink =
    link && account && link.account === account.username ? link : null
  // 语言只用于 <html lang> 与 Toast 文案；界面语言跟随系统/上次选择
  const locale = useSettings((state) => state.locale)

  useEffect(() => {
    document.documentElement.lang = locale
  }, [locale])

  // 未登录：先登录账号
  if (!account) {
    return <AccountScreen onLoggedIn={setAccount} />
  }

  // 已登录但还没有属于该账号的连接
  if (!activeLink) {
    return (
      <LinkScreen
        accountName={account.username}
        onLogout={() => {
          void logoutAccount(getRelayUrl())
          clearAccountSession()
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
        window.location.reload()
      }}
    />
  )
}
