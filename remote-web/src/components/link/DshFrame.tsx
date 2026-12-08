// 连上之后：先用本地票据向被控端换 cookie，再嵌入它的 DSH Web UI。
// token 与 UI 票据都不出现在地址栏之外的地方，中继只转发加密票据。
//
// ── 为什么不再依赖「同源 cookie」而改用 ?t= 票据 ────────────────────────────
// /remote/ 与 /ui/<host>/ 在同一个站点下，旧实现里 iframe 是被控端的**同源**
// 兄弟页面，被控端页面里的脚本可以：
//     window.parent.sessionStorage.getItem('dsh-link.account')
// 把远控端的账号令牌读走，再拿去打 /api/v1/device/code 给自己签接入码，
// 从而把攻击者的设备永久绑进受害者账号。修这一条分两层：
//
//   1) 拿掉「可被偷的东西」：账号令牌不再写进任何页面存储——本次页面生命周期
//      内只在模块内存里（services/link/account.ts），跨刷新靠 relay 下发的
//      HttpOnly Cookie（脚本读不到）。连接口令也不再常驻（App.tsx）。
//      这一层不依赖任何浏览器特性，永远生效。
//   2) 缩窄 iframe 的能力面：优先给它加 sandbox。
//
//   注意 Cookie 的 Path 只能是 /，所以它同样会随 /ui/<host>/ 请求发到中继；
//   隧道层在转发给被控端之前会把它连同门禁票据一起摘掉
//   （relay/relay/tunnel.py 的 _strip_relay_cookies），被控端拿不到令牌本身。
//   同源脚本仍能借浏览器自动带上的 Cookie 直接调中继 API——这与旧方案里
//   劫持 window.parent.fetch 读到 Authorization 头是同一级风险，要彻底消除
//   得把 /ui 挪到另一个来源。
//
// ── 关于 sandbox 的取舍（务必先读完再改）────────────────────────────────────
// 审计要求「sandbox 且不给 allow-same-origin」。这条路在当前架构下走不通，
// 所以 linkConfig.frameSandbox 默认是空（不启用），原因：
//
//   · 缺少 allow-same-origin 的 iframe 是**不透明来源（opaque origin）**，
//     页面内 localStorage / sessionStorage / indexedDB 一律抛 SecurityError。
//     被控端跑的就是这套 DSH Web UI 前端（会话、设置、附件都在客户端存储里），
//     直接白屏。
//   · 不透明来源发出的请求 Origin 为 null、且按第三方处理，同源的 dsh-auth
//     cookie 和 relay 下发的 dsh-link-ui cookie 都不会带上（opaque 来源没有
//     "站点"可言，allow-same-site-none-cookies 也救不回来）。于是依靠 Cookie
//     的登录链路整体失效——这正是审计里担心的退化。
//   · 想真正启用，需要被控端 UI 完全不依赖客户端存储、且所有子资源请求都能
//     改成带票据的 URL，属于重写被控端前端的量级。
//
// 所以 sandbox 做成**可配置**：部署者若已改造被控端 UI，可在页面加载前把
// window.__DSH_LINK_CONFIG__.frameSandbox 设成 STRICT_FRAME_SANDBOX 打开。
// 启用后请自测：iframe 内登录是否成功、localStorage 是否可用。
//
// ── 票据的两条用途 ─────────────────────────────────────────────────────────
// relay 的 /ui 门禁接受 Cookie 或 ?t=，所以：
//   · iframe 首次导航用 <uiBase>?t=<UI 票据>  → relay 校验后下发作用域 Cookie；
//   · POST <uiBase>__dsh-link/session 也要过门禁（它同样在 /ui 路径下），
//     所以这个 fetch 也带 ?t=。
// 票据快过期时用账号会话换一张新的，并用一个 credentials: 'include' 的
// 同源请求让 relay 续上 Cookie；不重新导航 iframe，DSH 前端状态不丢。

import { useEffect, useRef, useState } from 'react'
import { Button } from '../base/Button.js'
import { fetchUiTicket } from '../../services/link/account.js'
import { getRelayUrl } from '../../services/link/connect.js'
import { linkConfig } from '../../services/link/config.js'
import styles from './DshFrame.module.css'

type Props = {
  /** 用连接口令加密过的 DLS1 票据，交给被控端插件解出 DSH token */
  ticket: string
  username: string
  onDisconnect: () => void
}

function loginErrorText(code: string, status: number): string {
  switch (code) {
    case 'bad_ticket':
      return '本地票据无效，请断开后重新连接'
    case 'login_failed':
      return '登录凭据已过期（DSH 可能重启过），请断开后重新连接'
    case 'web_server_not_ready':
      return '被控端的 DSH 还没就绪，请稍后重试'
    case 'forbidden':
      return '登录请求来源不被信任，请刷新页面重试'
    case 'ticket_too_large':
      return '登录票据异常'
    default:
      return '建立会话失败（HTTP ' + status + '）'
  }
}

const COOKIE_BLOCKED =
  '当前浏览器禁止了 Cookie（常见于无痕模式、App 内置浏览器或开启“阻止所有 Cookie”）。' +
  '请用系统浏览器打开本页，或在浏览器设置中允许本站使用 Cookie，然后重试。'

/** 探测本页能否写 Cookie（被控端登录最终要靠 Cookie 落地） */
function cookieWorks(): boolean {
  try {
    const key = 'dsh-link-cookie-probe'
    document.cookie = key + '=1; path=/; max-age=60; SameSite=Lax'
    const ok = document.cookie.includes(key + '=1')
    document.cookie = key + '=; path=/; max-age=0; SameSite=Lax'
    return ok
  } catch {
    return false
  }
}

/** 中继站点根：从当前中继地址推出 origin（/dsh-relay 是同源子路径） */
function relayOrigin(): string {
  try {
    return new URL(getRelayUrl()).origin
  } catch {
    return ''
  }
}

export function DshFrame({ ticket, username, onDisconnect }: Props) {
  const [phase, setPhase] = useState<'login' | 'ready' | 'error'>('login')
  const [error, setError] = useState('')
  const [attempt, setAttempt] = useState(0)
  const [ready, setReady] = useState(false)
  const [navUrl, setNavUrl] = useState('')
  const disposedRef = useRef(false)
  const refreshingRef = useRef(false)

  const origin = relayOrigin()
  const uiBase = origin + linkConfig.uiPathPrefix + encodeURIComponent(username) + '/'

  useEffect(
    () => () => {
      disposedRef.current = true
    },
    [],
  )

  // 建立会话：换 UI 票据 → 用票据过 /ui 门禁换 cookie → 拿一次性 loginPath
  useEffect(() => {
    let cancelled = false
    setPhase('login')
    setError('')
    setReady(false)
    setNavUrl('')

    if (!origin) {
      setPhase('error')
      setError('中继地址无效，请返回连接界面重新填写')
      return
    }
    if (!cookieWorks()) {
      setPhase('error')
      setError(COOKIE_BLOCKED)
      return
    }

    const run = async () => {
      try {
        // 1) 用账号会话换一张只对本主机有效的短时 UI 票据
        const { ticket: uiTicket } = await fetchUiTicket(getRelayUrl(), username)
        if (cancelled) {
          return
        }
        const withTicket = (path: string) =>
          path + (path.includes('?') ? '&' : '?') + 't=' + encodeURIComponent(uiTicket)

        // 2) 让被控端插件用本地票据解出 DSH token，换出一次性 loginPath
        const r = await fetch(withTicket(uiBase + linkConfig.sessionPath), {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ticket }),
        })
        const j = await r.json().catch(() => ({}))
        if (cancelled) {
          return
        }
        if (!r.ok || j.ok === false) {
          throw new Error(loginErrorText(String(j.error || ''), r.status))
        }
        const loginPath = typeof j.loginPath === 'string' ? j.loginPath : ''
        // 3) 导航到一次性跳转地址（被控端回 302 + Set-Cookie）。
        //    导航本身也带 ?t=：万一 POST 响应里的作用域 Cookie 没落盘
        //    （Safari ITP / 第三方 Cookie 拦截），这次导航仍能过 /ui 门禁。
        //    loginPath 形如 "__dsh-link/connect?n=<nonce>"，多一个 query 参数
        //    不影响插件按 n 取 nonce。
        setNavUrl(withTicket(loginPath ? uiBase + loginPath : uiBase))
        setPhase('ready')
      } catch (e: unknown) {
        if (cancelled) {
          return
        }
        setPhase('error')
        setError(e instanceof Error ? e.message : '建立会话失败')
      }
    }

    void run()
    return () => {
      cancelled = true
    }
  }, [uiBase, ticket, username, attempt, origin])

  // 票据快过期时静默续一张，并用同源带 credentials 的请求刷新 Cookie。
  // 换不到票（登录过期 / 主机被解绑）就保持现状，等下一次请求触发错误提示。
  useEffect(() => {
    if (phase !== 'ready') {
      return
    }
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined

    const renew = async () => {
      if (cancelled || refreshingRef.current || disposedRef.current) {
        return
      }
      refreshingRef.current = true
      try {
        const t = await fetchUiTicket(getRelayUrl(), username)
        if (cancelled || disposedRef.current) {
          return
        }
        // 带票据请求一次 /ui 路径：relay 校验通过后会重新下发作用域 Cookie。
        // 不用重新导航 iframe，DSH 前端里的会话状态不受影响。
        await fetch(
          uiBase + linkConfig.cookieRenewPath + '?t=' + encodeURIComponent(t.ticket),
          { credentials: 'include', cache: 'no-store' },
        ).catch(() => undefined)
        if (!cancelled && !disposedRef.current) {
          void schedule()
        }
      } finally {
        refreshingRef.current = false
      }
    }

    const schedule = async () => {
      try {
        const t = await fetchUiTicket(getRelayUrl(), username)
        if (cancelled || disposedRef.current) {
          return
        }
        const lifetimeMs = Math.max(0, t.expiresAt * 1000 - Date.now())
        const waitMs = lifetimeMs * linkConfig.ticketRenewFraction
        timer = setTimeout(() => {
          void renew()
        }, Math.max(5000, waitMs))
      } catch {
        // 静默失败：不打断正在使用的 iframe
      }
    }

    void schedule()
    return () => {
      cancelled = true
      if (timer) {
        clearTimeout(timer)
      }
    }
  }, [phase, username, uiBase])

  // 不再读 iframe 里的内容（那要求同源，且正是要消除的能力），只看加载超时。
  useEffect(() => {
    if (phase !== 'ready') {
      return
    }
    const timer = setTimeout(() => {
      if (!ready) {
        setError('加载缓慢或失败。被控端的 DSH 可能已停止。')
      }
    }, linkConfig.frameLoadTimeoutMs)
    return () => clearTimeout(timer)
  }, [phase, ready])

  const retry = () => {
    setAttempt((n) => n + 1)
  }

  return (
    <div className={styles.wrap}>
      <header className={styles.bar}>
        <span className={styles.title}>
          <span className={styles.dot} /> {username}
        </span>
        <span className={styles.hint}>
          {phase === 'ready' ? '已连接，拥有完整控制权限' : '正在建立会话…'}
        </span>
        <Button variant="outlined" size="s" onClick={onDisconnect}>
          断开
        </Button>
      </header>

      {phase === 'login' && (
        <div className={styles.loading}>正在用本地票据登录被控端…</div>
      )}

      {error && (
        <div className={styles.error} role="alert">
          {error}
          <Button
            variant="outlined"
            size="s"
            onClick={phase === 'error' ? retry : () => window.location.reload()}
          >
            重试
          </Button>
        </div>
      )}

      {phase === 'ready' && (
        <iframe
          className={styles.frame}
          src={navUrl || uiBase}
          title={'DSH - ' + username}
          sandbox={linkConfig.frameSandbox || undefined}
          onLoad={() => {
            setReady(true)
            setError('')
          }}
          allow="clipboard-read; clipboard-write"
        />
      )}
    </div>
  )
}