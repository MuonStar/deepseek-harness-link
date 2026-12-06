// 连接界面：服务器 → 用户名 → 密码 → 连接。
// 用户名既可手动输入，也可以从在线列表点选。

import { useCallback, useEffect, useState } from 'react'
import { Button } from '../base/Button.js'
import {
  connect,
  getRelayUrl,
  listHosts,
  normalizeRelay,
  setRelayUrl,
  type HostInfo,
} from '../../services/link/connect.js'
import { createDeviceCode } from '../../services/link/account.js'
import { encryptDls1 } from '../../services/link/dls1.js'
import { copyText } from '../../utils/clipboard.js'
import { errorMessage } from '../../utils/error.js'
import styles from './LinkScreen.module.css'

type Props = {
  accountName: string
  onLogout: () => void
  /**
   * 只回传加密后的票据和主机名。
   * 连接口令不上抛：它只在 connect() 与 encryptDls1() 之间活一次，
   * 拿到票据后立刻 setPassword('') 清掉，App 不再持有口令。
   */
  onConnected: (ticket: string, username: string) => void
}

export function LinkScreen({ accountName, onLogout, onConnected }: Props) {
  // 服务器
  const [relay, setRelay] = useState(getRelayUrl())
  const [relaySaved, setRelaySaved] = useState(getRelayUrl())
  const [step, setStep] = useState<'relay' | 'account'>(
    getRelayUrl() ? 'account' : 'relay',
  )

  // 主机列表
  const [hosts, setHosts] = useState<HostInfo[]>([])
  const [loading, setLoading] = useState(false)
  const [loadError, setLoadError] = useState('')

  // 账号
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')

  // 状态
  const [busy, setBusy] = useState(false)
  const [progress, setProgress] = useState('')
  const [error, setError] = useState('')

  // 设备接入码
  const [bindCode, setBindCode] = useState('')
  const [bindExpires, setBindExpires] = useState('')
  const [codeBusy, setCodeBusy] = useState(false)
  const [codeError, setCodeError] = useState('')
  const [copied, setCopied] = useState(false)

  const refreshHosts = useCallback(async (base?: string) => {
    setLoading(true)
    setLoadError('')
    try {
      const list = await listHosts(base)
      setHosts(list)
    } catch (e) {
      setLoadError(errorMessage(e, '无法连接服务器'))
      setHosts([])
    } finally {
      setLoading(false)
    }
  }, [])

  const makeBindCode = async () => {
    setCodeBusy(true)
    setCodeError('')
    setCopied(false)
    try {
      const r = await createDeviceCode(relaySaved)
      setBindCode(r.code)
      setBindExpires(r.expiresAt)
    } catch (e) {
      setCodeError(errorMessage(e, '生成失败'))
    } finally {
      setCodeBusy(false)
    }
  }

  // 已保存过服务器就直接进入第二步
  useEffect(() => {
    if (relaySaved) {
      void refreshHosts(relaySaved)
    }
  }, [relaySaved, refreshHosts])

  const saveRelay = () => {
    const clean = normalizeRelay(relay)
    if (!clean) {return setError('请输入有效的服务器地址')}
    const changed = clean !== relaySaved
    setRelayUrl(clean)
    setRelay(clean)
    setRelaySaved(clean)
    setError('')
    if (changed) {
      // 账号会话绑定在服务器上，换服务器必须重新登录
      onLogout()
      return
    }
    setStep('account')
    void refreshHosts(clean)
  }

  const handleConnect = async () => {
    if (!username.trim()) {return setError('请输入用户名')}
    if (!password) {return setError('请输入密码')}

    setBusy(true)
    setError('')
    setProgress('')
    try {
      const { token } = await connect(username.trim(), password, setProgress)
      setProgress('正在生成本地登录票据 …')
      const ticket = await encryptDls1(token, password)
      // 口令用完立刻从 state 里抹掉，不等下一次渲染
      setPassword('')
      onConnected(ticket, username.trim())
    } catch (e) {
      setError(errorMessage(e, '连接失败'))
      setProgress('')
    } finally {
      setBusy(false)
    }
  }

  // ---------- 第一步：服务器 ----------
  if (step === 'relay' || !relaySaved) {
    return (
      <div className={styles.wrap}>
        <div className={styles.card}>
          <header className={styles.head}>
            <div>
              <h1 className={styles.title}>连接服务器</h1>
              <p className={styles.subtitle}>填写中继服务器地址，用于撮合被控端</p>
            </div>
          </header>

          <section className={styles.section}>
            <label className={styles.label}>
              服务器地址
              <input
                className={styles.input}
                value={relay}
                onChange={(e) => setRelay(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') {saveRelay()}
                }}
                placeholder="https://relay.example.com/dsh-relay"
                autoFocus
              />
            </label>
            <p className={styles.hint}>
              连接密码不会上传；登录后的页面数据会经服务器转发。
            </p>
          </section>

          {error && <p className={styles.error}>{error}</p>}

          <Button className={styles.submit} onClick={saveRelay}>
            下一步
          </Button>

          <Button
            variant="outlined"
            onClick={() => {
              setRelay('https://relay.example.com/dsh-relay')
              setError('')
            }}
          >
            使用默认地址
          </Button>
        </div>
      </div>
    )
  }

  // ---------- 第二步：用户名与密码 ----------
  const onlineHosts = hosts.filter((h) => h.online)

  return (
    <div className={styles.wrap}>
      <div className={styles.card}>
        <header className={styles.head}>
          <div>
            <h1 className={styles.title}>连接到主机</h1>
            <p className={styles.subtitle}>
              {accountName} · {relaySaved}
            </p>
          </div>
          <div className={styles.actions}>
            <Button variant="outlined" size="s" onClick={() => setStep('relay')}>
              改服务器
            </Button>
            <Button variant="outlined" size="s" onClick={onLogout}>
              退出账号
            </Button>
          </div>
        </header>

        <section className={styles.section}>
          <div className={styles.sectionHead}>
            <h2 className={styles.h2}>添加设备</h2>
            <Button variant="outlined" size="s" onClick={() => void makeBindCode()} disabled={codeBusy}>
              {codeBusy ? '生成中…' : '生成接入码'}
            </Button>
          </div>
          {codeError && <p className={styles.error}>{codeError}</p>}
          {bindCode ? (
            <div className={styles.codeBox}>
              <div className={styles.codeRow}>
                <code className={styles.code}>{bindCode}</code>
                <Button
                  variant="outlined"
                  size="s"
                  onClick={async () => {
                    const ok = await copyText(bindCode)
                    setCopied(ok)
                  }}
                >
                  {copied ? '已复制' : '复制'}
                </Button>
              </div>
              <p className={styles.hint}>
                把这个码填进被控端插件的 <code>bindCode</code>，有效期到{' '}
                {new Date(bindExpires).toLocaleTimeString()}，只能用一次。
              </p>
            </div>
          ) : (
            <p className={styles.hint}>
              新设备需要接入码才能出现在列表里。已有设备无需重复生成。
            </p>
          )}
        </section>

        <section className={styles.section}>
          <div className={styles.sectionHead}>
            <h2 className={styles.h2}>设备</h2>
            <Button variant="outlined" onClick={() => void refreshHosts(relaySaved)} disabled={loading}>
              {loading ? '刷新中…' : '刷新列表'}
            </Button>
          </div>

          <input
            className={styles.input}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="从下面选择，或填写已绑定的设备名"
            autoFocus
          />

          {loadError && <p className={styles.error}>{loadError}</p>}

          {!loading && !loadError && onlineHosts.length === 0 && (
            <p className={styles.empty}>
              当前账号下没有在线设备。先在“添加设备”生成接入码，填进被控端插件。
            </p>
          )}

          {onlineHosts.length > 0 && (
            <>
              <p className={styles.hint}>我的设备（点击填入）</p>
              <ul className={styles.hostList}>
                {onlineHosts.map((h) => {
                  const disabled = h.degraded
                  return (
                    <li key={h.username}>
                      <button
                        type="button"
                        className={
                          styles.hostItem +
                          (username === h.username ? ' ' + styles.hostItemActive : '') +
                          (disabled ? ' ' + styles.hostItemDisabled : '')
                        }
                        onClick={() => !disabled && setUsername(h.username)}
                        disabled={disabled}
                      >
                        <span className={styles.dot + (disabled ? ' ' + styles.dotWarn : '')} />
                        <span className={styles.hostName}>{h.label}</span>
                        <span className={styles.hostMeta}>
                          {disabled ? '在线但不可用' : h.username}
                        </span>
                      </button>
                    </li>
                  )
                })}
              </ul>
            </>
          )}
        </section>

        <section className={styles.section}>
          <h2 className={styles.h2}>密码</h2>
          <input
            className={styles.input}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {void handleConnect()}
            }}
            placeholder="被控端设置的密码"
            autoComplete="current-password"
          />
          <p className={styles.hint}>密码只用于本地解密，不会发送给任何服务器。</p>
        </section>

        {error && <p className={styles.error}>{error}</p>}
        {progress && <p className={styles.progress}>{progress}</p>}

        <section className={styles.notice}>
          <strong>连接后拥有完整控制权限</strong>
          <ul>
            <li>读写该设备上 DSH 可访问的文件</li>
            <li>执行命令</li>
            <li>修改 DSH 设置与凭据</li>
          </ul>
        </section>

        <Button
          className={styles.submit}
          onClick={handleConnect}
          disabled={busy || !username.trim() || !password}
        >
          {busy ? '连接中…' : '连接'}
        </Button>
      </div>
    </div>
  )
}