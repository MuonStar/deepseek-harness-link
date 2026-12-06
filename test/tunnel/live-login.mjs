// 远控端完整登录验证：relay 取密文 -> 本地密码解密 -> 公网 /ui 登录 -> WS 升级
//
// 用法：
//   node test/tunnel/live-login.mjs
// 配置来源优先级（详见 loadConfig）：
//   $DSH_LINK_CONFIG > ~/.dsh/dsh-link/settings.json > 旧 cordis.patch.yml
//
// ⚠️ 前提：中继必须允许匿名请求（config.require_account = false）。
//    开启账号体系后 /api/v1/request 需要 ses_ 会话，本脚本不含登录流程，
//    会直接给出可读提示并退出。

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { MiniWebSocket } from '../../plugin/index.js'

/**
 * 读取插件配置。
 *
 * 历史上这个脚本读的是 %TEMP%\dsh-wstunnel\plugin-desktop\cordis.patch.yml
 * （早期实验留下的临时目录），该目录早已不存在，导致脚本一启动就 ENOENT。
 * 现在按优先级找：
 *   1. $DSH_LINK_CONFIG 显式指定（.json 或 .yml）
 *   2. ~/.dsh/dsh-link/settings.json（当前插件的真实配置）
 *   3. 旧的 cordis.patch.yml（兼容，可能不存在）
 */
function loadConfig() {
  const home = os.homedir()
  const cands = [
    process.env.DSH_LINK_CONFIG,
    path.join(home, '.dsh', 'dsh-link', 'settings.json'),
    path.join(home, 'AppData', 'Local', 'Temp', 'dsh-wstunnel', 'plugin-desktop', 'cordis.patch.yml'),
  ].filter(Boolean)

  for (const p of cands) {
    if (!fs.existsSync(p)) continue
    const text = fs.readFileSync(p, 'utf8')
    if (p.endsWith('.json')) {
      let j
      try {
        j = JSON.parse(text)
      } catch (e) {
        throw new Error('配置文件不是合法 JSON: ' + p + ' — ' + e.message)
      }
      return { path: p, username: j.username || '', password: j.password || '', relayUrl: j.relayUrl || '' }
    }
    const field = (name) => {
      const m = text.match(new RegExp('^\\s*' + name + ':\\s*"?([^"\\n]+)"?\\s*$', 'm'))
      return m ? m[1].trim() : ''
    }
    return { path: p, username: field('username'), password: field('password'), relayUrl: field('relayUrl') }
  }
  throw new Error('找不到插件配置。请设置 DSH_LINK_CONFIG 指向 settings.json，或先安装插件并配置。')
}

// scrypt 走异步路径（crypto.scrypt），与 plugin/crypto/dls1.js 的 async 改造一致：
// scryptSync N=16384 一次约 50-100ms，会同步阻塞 Node 事件循环。
// 这里虽然是一次性脚本，但保持与线上实现同一写法，顺便验证异步 API 参数等价。
function deriveKey(pwd, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(String(pwd), salt, 32,
      { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 },
      (err, key) => (err ? reject(err) : resolve(key)))
  })
}

async function decryptDls1(payload, pwd) {
  if (typeof payload !== 'string' || !payload.startsWith('DLS1.')) {
    throw new Error('不是 DLS1 密文')
  }
  const buf = Buffer.from(payload.slice(5).replace(/-/g, '+').replace(/_/g, '/'), 'base64')
  if (buf.length < 44) throw new Error('密文长度不足')
  const salt = buf.subarray(0, 16)
  const iv = buf.subarray(16, 28)
  const tag = buf.subarray(28, 44)
  const ct = buf.subarray(44)
  const key = await deriveKey(pwd, salt)
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv)
  d.setAuthTag(tag)
  return Buffer.concat([d.update(ct), d.final()]).toString('utf8')
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

/** 从 relayUrl 推出站点 origin（relayUrl 形如 https://host/dsh-relay） */
function originOf(relayUrl) {
  const u = new URL(relayUrl)
  return u.protocol + '//' + u.host
}

async function main() {
  const cfg = loadConfig()
  const relay = (process.env.DSH_LINK_RELAY || cfg.relayUrl || '').replace(/\/+$/, '')
  if (!relay) {
    console.error('没有中继地址：请在插件设置里填 relayUrl，或设置 DSH_LINK_RELAY')
    return 2
  }
  const username = cfg.username
  const password = cfg.password
  if (!username || !password) {
    console.error('配置缺少 username/password（来源: ' + cfg.path + '）')
    return 2
  }

  const origin = originOf(relay)
  const uiBase = origin + '/ui/' + username
  const wsUrl = origin.replace(/^http/, 'ws') + '/ui/' + username + '/api/remote.mux'

  console.log('配置来源: ' + cfg.path)
  console.log('中继:     ' + relay)
  console.log('站点:     ' + origin)
  console.log('')

  let failures = 0
  function check(name, ok, detail = '') {
    console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''))
    if (!ok) failures++
  }

  // ---- 1. 发起连接请求 ----
  const req = await fetch(relay + '/api/v1/request', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, note: 'e2e-login' }),
  })
  const reqBody = await req.json()
  check('发起连接请求', req.ok && reqBody.ok === true,
    JSON.stringify({ status: req.status, error: reqBody.error || null }))

  if (!reqBody.ok) {
    if (reqBody.error === 'login_required') {
      console.error('')
      console.error('该中继已开启账号体系（require_account=true），/api/v1/request 需要账号会话。')
      console.error('本脚本只做"请求→解密→换 cookie→WS"链路探测，不含登录，因此无法直接运行。')
      console.error('')
      console.error('可选做法：')
      console.error('  1. 临时把中继的 require_account 设为 false 再跑（测完改回）')
      console.error('  2. 用远控端 Web (/remote/) 手工验证完整链路')
      console.error('  3. 给本脚本补上账号登录（POST /api/v1/account/login 拿 ses_ 会话）')
      return 2
    }
    return 1
  }

  // ---- 2. 轮询取密文 ----
  let encrypted = ''
  const deadline = Date.now() + (reqBody.ttlSeconds || 300) * 1000
  while (Date.now() < deadline) {
    await sleep(1200)
    const r = await fetch(relay + '/api/v1/result?requestId=' + encodeURIComponent(reqBody.requestId))
    const j = await r.json()
    if (j.status === 'done') { encrypted = j.encrypted || ''; break }
    if (j.status === 'failed' || j.status === 'timeout' || j.status === 'already_fetched') {
      console.log('等待应答失败:', JSON.stringify(j))
      return 1
    }
  }
  check('拿到加密应答', !!encrypted, encrypted ? encrypted.slice(0, 12) + '…' : 'empty')
  if (!encrypted) return 1

  // ---- 3. 本地解密 ----
  let token = ''
  try {
    token = await decryptDls1(encrypted, password)
    check('本地解密 token', token.length > 20, '长度 ' + token.length)
  } catch (e) {
    check('本地解密 token', false, e.message)
    return 1
  }

  // ---- 4. 换 cookie ----
  const login = await fetch(uiBase + '/?token=' + encodeURIComponent(token), { redirect: 'manual' })
  const cookies = login.headers.getSetCookie()
  check('带 token 登录', [200, 302, 303].includes(login.status), 'status=' + login.status)
  check('下发 dsh-auth cookie', cookies.some((c) => c.startsWith('dsh-auth')), 'count=' + cookies.length)
  check('Cookie Path 已改写', cookies.some((c) => c.includes('Path=/ui/' + username + '/')))

  const cookie = cookies.map((c) => c.split(';')[0]).join('; ')

  // ---- 5. 首页与静态资源 ----
  const home = await fetch(uiBase + '/', { headers: { Cookie: cookie }, redirect: 'manual' })
  const html = await home.text()
  check('首页 200', home.status === 200, 'status=' + home.status)
  check('拿到 DSH HTML', /<html/i.test(html) && /<script/i.test(html), 'len=' + html.length)

  const asset = html.match(/(?:src|href)="([^"]+\.(?:js|css))"/)
  if (asset) {
    const src = asset[1].startsWith('/ui/') ? origin + asset[1]
      : uiBase + '/' + asset[1].replace(/^\.?\//, '')
    const ar = await fetch(src, { headers: { Cookie: cookie }, redirect: 'manual' })
    check('静态资源', ar.status === 200, src.slice(0, 80) + ' status=' + ar.status)
  } else {
    check('静态资源', false, '首页无 js/css 引用')
  }

  // ---- 6. WebSocket 升级 ----
  const ws = new MiniWebSocket(wsUrl, { headers: { Cookie: cookie, Origin: origin } })
  const wsState = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve('timeout'), 8000)
    ws.on('open', () => { clearTimeout(timer); resolve('open') })
    ws.on('error', (e) => { clearTimeout(timer); resolve('error: ' + (e.message || e)) })
    ws.connect()
  })
  check('远控 WebSocket 升级', wsState === 'open', wsState)
  try { ws.close() } catch {}

  console.log(failures ? ('\n' + failures + ' 项失败') : '\n远控登录链路全部通过')
  return failures ? 1 : 0
}

// 用 exitCode 而不是 process.exit()：Node 24 下 fetch（undici）的 keep-alive
// 连接还挂着时调用 process.exit() 会触发
//   Assertion failed: !(handle->flags & UV_HANDLE_CLOSING), file src/win/async.c
// 退出码变成崩溃值（-1073740791）。让进程自然结束才不会误报。
main()
  .then((code) => { process.exitCode = code })
  .catch((e) => { console.error(e && e.message ? e.message : e); process.exitCode = 1 })
