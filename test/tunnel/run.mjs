// 隧道端到端测试：relay(18091) ↔ TunnelClient ↔ 假 DSH(18123)
//
// 跑法：
//   cd dsh-link && node test/tunnel/run.mjs
//
// 注意（门禁变化）：/ui/<host>/ 现在默认需要 UI 票据，所有请求都要带
//   Cookie: dsh-link-ui=<TICKET>（或 ?t=<TICKET>）。
// 无票时一律 404（不再有 502 离线信号），所以"枚举 oracle 已消失"。
import http from 'node:http'
import crypto from 'node:crypto'
import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { TunnelClient, MiniWebSocket } from '../../plugin/index.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const TUNNEL_PORT = 18091
const UP_PORT = 18123
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
// 票据 Cookie 名与 store 里的主机名（serve.py 注册的就是 testhost / 账号 1）
const UI_COOKIE = 'dsh-link-ui'
const UI_HOST = 'testhost'

let failures = 0
function check(name, ok, detail = '') {
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''))
  if (!ok) failures++
}

// ---------- 假 DSH 上游 ----------
const upstream = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x')
  if (url.pathname === '/connect') {
    res.writeHead(302, {
      Location: '/home',
      'Set-Cookie': 'dsh-auth-abc=yes; Path=/; HttpOnly; SameSite=Strict',
    })
    return res.end()
  }
  if (url.pathname === '/home') {
    res.writeHead(200, { 'Content-Type': 'text/html' })
    return res.end('<html>home</html>')
  }
  if (url.pathname === '/api/ping') {
    res.writeHead(200, { 'Content-Type': 'application/json' })
    return res.end(JSON.stringify({
      ok: true,
      cookie: req.headers.cookie || '',
      host: req.headers.host,
      origin: req.headers.origin || '',
    }))
  }
  if (url.pathname === '/events') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream' })
    res.write('data: one\n\n')
    setTimeout(() => { res.write('data: two\n\n'); res.end() }, 300)
    return
  }
  if (url.pathname === '/api/session/uploadFileBinary') {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ name: url.searchParams.get('name'), size: Buffer.concat(chunks).length }))
    })
    return
  }
  if (url.pathname === '/echo') {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' })
      res.end(Buffer.concat(chunks))
    })
    return
  }
  if (url.pathname === '/no-content') {
    res.writeHead(204)
    return res.end()
  }
  res.writeHead(404)
  res.end('nope')
})

// 上游 WebSocket echo
upstream.on('upgrade', (req, socket) => {
  const key = req.headers['sec-websocket-key']
  const accept = crypto.createHash('sha1').update(key + WS_GUID).digest('base64')
  socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n' +
    'Connection: Upgrade\r\nSec-WebSocket-Accept: ' + accept + '\r\n\r\n')
  let buf = Buffer.alloc(0)
  socket.on('data', (chunk) => {
    buf = Buffer.concat([buf, chunk])
    for (;;) {
      if (buf.length < 2) return
      const op = buf[0] & 0x0f
      const masked = (buf[1] & 0x80) !== 0
      let len = buf[1] & 0x7f
      let off = 2
      if (len === 126) { if (buf.length < 4) return; len = buf.readUInt16BE(2); off = 4 }
      else if (len === 127) { if (buf.length < 10) return; len = Number(buf.readBigUInt64BE(2)); off = 10 }
      const maskOff = off
      if (masked) off += 4
      if (buf.length < off + len) return
      let payload = buf.subarray(off, off + len)
      if (masked) {
        const mask = buf.subarray(maskOff, maskOff + 4)
        payload = Buffer.from(payload.map((b, i) => b ^ mask[i % 4]))
      }
      buf = buf.subarray(off + len)
      if (op === 0x8) { socket.end(); return }
      if (op === 0x1 || op === 0x2) {
        const head = len < 126 ? Buffer.from([0x80 | op, len])
          : Buffer.from([0x80 | op, 126, len >> 8, len & 0xff])
        socket.write(Buffer.concat([head, payload]))
      }
    }
  })
  socket.on('error', () => {})
})

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)) }

async function main() {
  await new Promise((r) => upstream.listen(UP_PORT, '127.0.0.1', r))

  // 系统 TEMP 在受限沙箱里不可写，数据库一律建在 test/tunnel/_run/ 下
  const runDir = path.join(HERE, '_run')
  fs.mkdirSync(runDir, { recursive: true })
  const db = path.join(runDir, 'dsh-tunnel-test-' + Date.now() + '.db')

  // 子进程的 stdout 用文件接（而不是 pipe）：受限沙箱禁止 pipe 形式的
  // spawn，且文件方式在 Linux/macOS 上同样可用。
  const outFile = path.join(runDir, 'serve-' + Date.now() + '.out')
  const outFd = fs.openSync(outFile, 'w')
  const py = spawn(process.platform === 'win32' ? 'python' : 'python3',
    [path.join(HERE, 'serve.py'), db, String(TUNNEL_PORT),
      String(1024 * 1024), String(512 * 1024)],
    {
      env: { ...process.env, PYTHONIOENCODING: 'utf-8' },
      stdio: ['ignore', outFd, 'ignore'],
    })
  let pyDead = false
  py.on('exit', (code) => { pyDead = true; if (code) console.error('relay 退出 code=' + code) })
  py.on('error', (e) => { pyDead = true; console.error('relay 启动失败: ' + e.message) })

  const readOut = () => { try { return fs.readFileSync(outFile, 'utf8') } catch { return '' } }
  const started = await new Promise((resolve, reject) => {
    const deadline = Date.now() + 15000
    const tick = () => {
      const out = readOut()
      const ms = out.match(/SECRET=(\S+)/)
      const mt = out.match(/TICKET=(\S+)/)
      if (ms && mt) return resolve({ secret: ms[1], ticket: mt[1] })
      if (pyDead) return reject(new Error('relay 进程已退出：' + out.slice(0, 400)))
      if (Date.now() > deadline) {
        return reject(new Error('relay 启动超时：' + out.slice(0, 400)))
      }
      setTimeout(tick, 100)
    }
    tick()
  })
  const secret = started.secret
  // 门禁用的 UI 票据（同一签名密钥，归属 testhost / 账号 1）
  const uiCookie = UI_COOKIE + '=' + started.ticket
  const ui = (extra = {}) => ({ Cookie: uiCookie, ...extra })

  const base = 'http://127.0.0.1:' + TUNNEL_PORT
  const client = new TunnelClient({
    url: 'ws://127.0.0.1:' + TUNNEL_PORT + '/dsh-tunnel',
    username: 'testhost',
    secret,
    getPort: () => UP_PORT,
    log: () => {},
  })
  client.start()
  await sleep(600)

  // 0. 门禁：无票一律 404，且已注册/不存在主机响应完全一致（枚举 oracle 已消失）
  const noTicketA = await fetch(base + '/ui/testhost/')
  const noTicketGhost = await fetch(base + '/ui/no-such-host/')
  const bodyA = await noTicketA.text()
  const bodyGhost = await noTicketGhost.text()
  check('无票 404（已注册主机）', noTicketA.status === 404, 'status=' + noTicketA.status)
  check('无票 404（不存在主机）', noTicketGhost.status === 404, 'status=' + noTicketGhost.status)
  check('枚举 oracle 消失：响应体一致', bodyA === bodyGhost,
    JSON.stringify(bodyA) + ' vs ' + JSON.stringify(bodyGhost))
  const badTicket = await fetch(base + '/ui/testhost/', {
    headers: { Cookie: UI_COOKIE + '=v1.garbage.deadbeef' },
  })
  check('坏票 404', badTicket.status === 404, 'status=' + badTicket.status)

  // 1. 登录跳转 + Cookie/Location 重写（带有效票）
  const login = await fetch(base + '/ui/testhost/connect?token=abc', {
    headers: ui(), redirect: 'manual',
  })
  const cookies = login.headers.getSetCookie()
  check('302 透传', login.status === 302, 'status=' + login.status)
  check('Location 改写', login.headers.get('location') === '/ui/testhost/home',
    String(login.headers.get('location')))
  check('Cookie Path 改写',
    cookies.some((c) => c.startsWith('dsh-auth-') && c.includes('Path=/ui/testhost/')),
    JSON.stringify(cookies))

  // 1.1 ?t= 形式的票也会被换成 Path 限定 Cookie
  const viq = await fetch(
    base + '/ui/testhost/api/ping?t=' + encodeURIComponent(started.ticket),
    { headers: { Cookie: 'dsh-auth-abc=yes' } })
  const viqCookies = viq.headers.getSetCookie()
  check('?t= 票换发限定 Cookie',
    viq.status !== 404 && viqCookies.some((c) => c.startsWith(UI_COOKIE + '=')),
    'status=' + viq.status + ' cookies=' + JSON.stringify(viqCookies))

  // 2. 带 Cookie 的 API 请求，Host/Origin 应改写为本地
  const ping = await fetch(base + '/ui/testhost/api/ping', {
    headers: ui({ Cookie: uiCookie + '; dsh-auth-abc=yes', Origin: 'https://relay.example.test' }),
  })
  const body = await ping.json()
  check('API 200', ping.status === 200)
  // 业务 Cookie 必须原样透传给被控端 DSH
  check('Cookie 透传', String(body.cookie).includes('dsh-auth-abc=yes'), body.cookie)
  // 观察项（非失败项）：门禁票据 dsh-link-ui 目前也会被一并转发给上游。
  // 见交付报告里的"观察项"，不在这里判失败。
  if (String(body.cookie).includes(UI_COOKIE + '=')) {
    console.log('NOTE 门禁票据 dsh-link-ui 也被转发到了上游 DSH（见报告观察项）')
  }
  check('Host 改写', body.host === '127.0.0.1:' + UP_PORT, body.host)
  check('Origin 改写', body.origin === 'http://127.0.0.1:' + UP_PORT, body.origin)

  // 3. POST 请求体
  const post = await fetch(base + '/ui/testhost/echo', {
    method: 'POST', headers: ui(), body: Buffer.from('hello-tunnel'),
  })
  const echoed = Buffer.from(await post.arrayBuffer()).toString()
  check('POST 请求体', echoed === 'hello-tunnel', echoed)

  // 3.1 允许的图片上传
  const up = await fetch(base + '/ui/testhost/api/session/uploadFileBinary?name=cat.png', {
    method: 'POST',
    headers: ui({ 'Content-Type': 'application/octet-stream' }),
    body: Buffer.alloc(1024, 7),
  })
  const upJson = await up.json().catch(() => ({}))
  check('图片上传放行', up.status === 200 && upJson.size === 1024,
    'status=' + up.status + ' size=' + upJson.size)

  // 3.2 非图片扩展名被拒
  const badType = await fetch(base + '/ui/testhost/api/session/uploadFileBinary?name=evil.exe', {
    method: 'POST',
    headers: ui({ 'Content-Type': 'application/octet-stream' }),
    body: Buffer.alloc(64),
  })
  check('非图片上传拒绝 415', badType.status === 415, 'status=' + badType.status)

  // 3.3 上传超限被拒
  const bigUpload = await fetch(base + '/ui/testhost/api/session/uploadFileBinary?name=big.png', {
    method: 'POST',
    headers: ui({ 'Content-Type': 'application/octet-stream' }),
    body: Buffer.alloc(600 * 1024),
  }).catch((e) => ({ status: 'error:' + e.message }))
  check('上传超限拒绝 413', bigUpload.status === 413, 'status=' + bigUpload.status)

  // 3.4 普通请求体超限被拒
  const bigBody = await fetch(base + '/ui/testhost/echo', {
    method: 'POST',
    headers: ui(),
    body: Buffer.alloc(1024 * 1024 + 1),
  }).catch((e) => ({ status: 'error:' + e.message }))
  check('普通请求超限拒绝 413', bigBody.status === 413, 'status=' + bigBody.status)

  // 4. SSE 流式
  const t0 = Date.now()
  const sse = await new Promise((resolve, reject) => {
    http.get(base + '/ui/testhost/events', { headers: ui() }, (res) => {
      let data = ''
      res.on('data', (d) => { data += d })
      res.on('end', () => resolve({ data, ms: Date.now() - t0 }))
    }).on('error', reject)
  })
  check('SSE 两条事件', sse.data.includes('data: one') && sse.data.includes('data: two'), sse.data.trim())
  check('SSE 长连接', sse.ms >= 250, sse.ms + 'ms')

  // 5. 204 无响应体
  const nc = await fetch(base + '/ui/testhost/no-content', { headers: ui() })
  check('204 无响应体', nc.status === 204)

  // 6. WebSocket echo
  const ws = new MiniWebSocket('ws://127.0.0.1:' + TUNNEL_PORT + '/ui/testhost/socket', {
    headers: ui({ Cookie: uiCookie + '; dsh-auth-abc=yes' }),
  })
  const echo = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('WS 超时')), 5000)
    ws.on('open', () => ws.sendFrame(0x1, Buffer.from('ws-hello')))
    ws.on('message', (m) => { clearTimeout(timer); resolve(m) })
    ws.on('error', reject)
    ws.connect()
  })
  check('WS echo', echo === 'ws-hello', String(echo))
  ws.close()

  // 6.1 登录端点限流：超限 429 + Retry-After
  //     （serve.py 没改限流默认值，默认 10/min/IP）
  const loginPath = base + '/ui/testhost/__dsh-link/session'
  const loginCodes = []
  for (let i = 0; i < 12; i++) {
    const r = await fetch(loginPath, {
      method: 'POST',
      headers: ui({ 'Content-Type': 'application/json' }),
      body: '{}',
    }).catch((e) => ({ status: 'error:' + e.message, headers: new Headers() }))
    loginCodes.push(r.status)
    if (r.status === 429) {
      check('登录端点 429 带 Retry-After', Number(r.headers.get('retry-after')) > 0,
        'retry-after=' + r.headers.get('retry-after'))
      break
    }
  }
  check('登录端点限流触发 429', loginCodes.includes(429), loginCodes.join(','))

  // 7. 离线：门禁通过但隧道已断 -> 502 host offline
  //    （旧断言是"离线 502"，但那是在无票前提下；现在无票已经是统一 404，
  //    只有持有效票的人才能看到"离线"，所以这里必须带票。）
  client.stop()
  await sleep(600)
  const down = await fetch(base + '/ui/testhost/api/ping', { headers: ui() })
  const downBody = await down.text()
  check('持票离线 502 host offline',
    down.status === 502 && downBody === 'host offline',
    'status=' + down.status + ' body=' + JSON.stringify(downBody))

  // 7.1 无票打已断开的同一个主机：仍然统一 404（不再有 502 信号）
  const downNoTicket = await fetch(base + '/ui/testhost/api/ping')
  const downNoGhost = await fetch(base + '/ui/no-such-host/api/ping')
  const dA = await downNoTicket.text()
  const dG = await downNoGhost.text()
  check('离线后无票仍是 404（无 502 泄露）',
    downNoTicket.status === 404 && downNoTicket.status === downNoGhost.status,
    'ticketless=' + downNoTicket.status + ' ghost=' + downNoGhost.status)
  check('离线后无票响应体与不存在主机一致', dA === dG,
    JSON.stringify(dA) + ' vs ' + JSON.stringify(dG))

  // 8. 错误凭据 401
  const bad = new MiniWebSocket('ws://127.0.0.1:' + TUNNEL_PORT + '/dsh-tunnel', {
    headers: { Authorization: 'Bearer testhost.wrong' },
  })
  const rejected = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve('timeout'), 3000)
    bad.on('open', () => { clearTimeout(timer); resolve('open') })
    bad.on('error', () => { clearTimeout(timer); resolve('rejected') })
    bad.connect()
  })
  check('错误凭据被拒', rejected === 'rejected', rejected)

  upstream.close()
  py.kill()
  await sleep(200)
  try { fs.closeSync(outFd) } catch {}
  // 收尾：库文件和子进程日志都删掉，整个 _run 目录空了也删掉
  for (const f of [db, db + '-wal', db + '-shm', outFile]) {
    try { fs.unlinkSync(f) } catch {}
  }
  try {
    if (fs.readdirSync(runDir).length === 0) fs.rmdirSync(runDir)
  } catch {}
  console.log(failures ? ('\n' + failures + ' 项失败') : '\n全部通过')
  process.exit(failures ? 1 : 0)
}

main().catch((e) => {
  console.error('测试异常:', e)
  process.exit(2)
})
