// 真实 DSH 端到端：relay(18091) ↔ TunnelClient ↔ dsh web(端口由参数给)
import { spawn, execSync } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { TunnelClient } from '../../plugin/index.js'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const [, , dshPortArg, token] = process.argv
const dshPort = Number(dshPortArg)
const TUNNEL_PORT = 18092
if (!dshPort || !token) {
  console.error('用法: node real-dsh.mjs <dshPort> <token>')
  process.exit(2)
}

let failures = 0
function check(name, ok, detail = '') {
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''))
  if (!ok) failures++
}

const db = path.join(os.tmpdir(), 'dsh-tunnel-real-' + Date.now() + '.db')
const py = spawn(process.platform === 'win32' ? 'python' : 'python3',
  [path.join(HERE, 'serve.py'), db, String(TUNNEL_PORT)],
  { env: { ...process.env, PYTHONIOENCODING: 'utf-8' } })
py.stderr.on('data', (d) => process.stderr.write('[relay] ' + d))
const secret = await new Promise((resolve, reject) => {
  let out = ''
  const timer = setTimeout(() => reject(new Error('relay 启动超时')), 10000)
  py.stdout.on('data', (d) => {
    out += d.toString()
    const m = out.match(/SECRET=(\S+)/)
    if (m) { clearTimeout(timer); resolve(m[1]) }
  })
})

const base = 'http://127.0.0.1:' + TUNNEL_PORT
const client = new TunnelClient({
  url: 'ws://127.0.0.1:' + TUNNEL_PORT + '/dsh-tunnel',
  username: 'testhost',
  secret,
  getPort: () => dshPort,
  log: (m) => console.log('[plugin] ' + m),
})
client.start()
await new Promise((r) => setTimeout(r, 800))

const login = await fetch(base + '/ui/testhost/?token=' + encodeURIComponent(token), {
  redirect: 'manual',
})
const cookies = login.headers.getSetCookie()
check('登录状态', [200, 302, 303].includes(login.status), 'status=' + login.status)
check('下发 dsh-auth cookie', cookies.some((c) => c.startsWith('dsh-auth')), 'count=' + cookies.length)
const rewritten = cookies.find((c) => c.includes('Path=/ui/testhost/'))
check('Cookie Path 指向 /ui/testhost/', !!rewritten)

const cookie = cookies.map((c) => c.split(';')[0]).join('; ')
const home = await fetch(base + '/ui/testhost/', {
  headers: { Cookie: cookie },
  redirect: 'manual',
})
const html = await home.text()
check('首页 200', home.status === 200, 'status=' + home.status)
check('返回 HTML', /<html/i.test(html) && /<script/i.test(html), 'len=' + html.length)

// 首页引用的静态资源是否能通过隧道取到
const asset = html.match(/(?:src|href)="([^"]+\.js)"/)
if (asset) {
  const src = asset[1].startsWith('/ui/testhost/')
    ? asset[1]
    : '/ui/testhost/' + asset[1].replace(/^\.?\//, '')
  const r = await fetch(base + src, {
    headers: { Cookie: cookie },
    redirect: 'manual',
  })
  check('静态资源 JS', r.status === 200, src + ' status=' + r.status)
} else {
  check('静态资源 JS', false, '首页未找到 .js 引用')
}

client.stop()
py.kill()
try { fs.unlinkSync(db) } catch {}
console.log(failures ? ('\n' + failures + ' 项失败') : '\n真实 DSH 全部通过')
await new Promise((r) => setTimeout(r, 200))
process.exit(failures ? 1 : 0)
