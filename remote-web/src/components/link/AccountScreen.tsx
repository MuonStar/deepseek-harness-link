import { useEffect, useState } from 'react'
import { Button } from '../base/Button.js'
import { getRelayUrl, normalizeRelay, setRelayUrl } from '../../services/link/connect.js'
import {
  fetchRelayConfig,
  loginAccount,
  registerAccount,
  setAccountSession,
  type AccountSession,
  type RelayConfig,
} from '../../services/link/account.js'
import { errorMessage } from '../../utils/error.js'
import styles from './AccountScreen.module.css'

type Props = {
  onLoggedIn: (session: AccountSession) => void
}

export function AccountScreen({ onLoggedIn }: Props) {
  const [relay, setRelay] = useState(getRelayUrl())
  const [relaySaved, setRelaySaved] = useState(getRelayUrl())
  const [mode, setMode] = useState<'login' | 'register'>('login')
  const [config, setConfig] = useState<RelayConfig | null>(null)

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [invite, setInvite] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const saveRelay = () => {
    const clean = normalizeRelay(relay)
    if (!clean) {
      setError('请输入有效的服务器地址')
      return
    }
    setRelayUrl(clean)
    setRelay(clean)
    setRelaySaved(clean)
    setError('')
  }

  useEffect(() => {
    if (!relaySaved) {return}
    let cancelled = false
    fetchRelayConfig(relaySaved)
      .then((c) => {
        if (cancelled) {return}
        setConfig(c)
        if (c.registration === 'closed' && !c.bootstrapOpen) {setMode('login')}
      })
      .catch(() => {
        if (!cancelled) {setError('无法读取服务器配置，请检查服务器地址')}
      })
    return () => {
      cancelled = true
    }
  }, [relaySaved])

  const submit = async () => {
    if (!relaySaved) {return saveRelay()}
    const name = username.trim().toLowerCase()
    if (!name) {return setError('请输入账号名')}
    if (password.length < 8) {return setError('密码至少 8 位')}

    setBusy(true)
    setError('')
    try {
      const session =
        mode === 'register'
          ? await registerAccount(relaySaved, name, password, invite.trim())
          : await loginAccount(relaySaved, name, password)
      setAccountSession(session)
      setPassword('')
      onLoggedIn(session)
    } catch (e) {
      setError(errorMessage(e, '操作失败'))
    } finally {
      setBusy(false)
    }
  }

  const canRegister =
    config?.registration === 'open' ||
    config?.registration === 'invite' ||
    Boolean(config?.bootstrapOpen)

  if (!relaySaved) {
    return (
      <div className={styles.wrap}>
        <div className={styles.card}>
          <header>
            <h1 className={styles.title}>连接服务器</h1>
            <p className={styles.subtitle}>先填写中继服务器地址，再登录账号</p>
          </header>
          <label className={styles.label}>
            服务器地址
            <input
              className={styles.input}
              value={relay}
              onChange={(e) => setRelay(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && saveRelay()}
              placeholder="https://relay.example.com/dsh-relay"
              autoFocus
            />
          </label>
          {error && <p className={styles.error}>{error}</p>}
          <Button className={styles.submit} onClick={saveRelay}>
            下一步
          </Button>
        </div>
      </div>
    )
  }

  return (
    <div className={styles.wrap}>
      <div className={styles.card}>
        <header className={styles.head}>
          <div>
            <h1 className={styles.title}>{mode === 'login' ? '登录账号' : '注册账号'}</h1>
            <p className={styles.subtitle}>{relaySaved}</p>
          </div>
          <Button variant="outlined" size="s" onClick={() => setRelaySaved('')}>
            改服务器
          </Button>
        </header>

        {canRegister && (
          <div className={styles.tabs}>
            <button
              type="button"
              className={styles.tab + (mode === 'login' ? ' ' + styles.tabActive : '')}
              onClick={() => {
                setMode('login')
                setError('')
              }}
            >
              登录
            </button>
            <button
              type="button"
              className={styles.tab + (mode === 'register' ? ' ' + styles.tabActive : '')}
              onClick={() => {
                setMode('register')
                setError('')
              }}
            >
              注册
            </button>
          </div>
        )}

        <label className={styles.label}>
          账号名
          <input
            className={styles.input}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="3-32 位，小写字母开头"
            autoComplete="username"
            autoFocus
          />
        </label>

        <label className={styles.label}>
          账号密码
          <input
            className={styles.input}
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void submit()}
            placeholder="至少 8 位，仅用于登录"
            autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
          />
        </label>

        {mode === 'register' && config?.registration === 'invite' && (
          <label className={styles.label}>
            邀请码
            <input
              className={styles.input}
              value={invite}
              onChange={(e) => setInvite(e.target.value)}
              placeholder="inv_..."
            />
          </label>
        )}

        <p className={styles.hint}>
          服务器只保存密码的不可逆哈希；设备连接密码是另一套，不会上传。
        </p>
        {error && <p className={styles.error}>{error}</p>}

        <Button className={styles.submit} onClick={() => void submit()} disabled={busy}>
          {busy ? '请稍候…' : mode === 'login' ? '登录' : '注册并登录'}
        </Button>
      </div>
    </div>
  )
}
