// 登录票据握手：远控端 POST 密文，插件换成本机 DSH cookie。
// 用本地假 DSH 覆盖成功、跨源、错密码、无 cookie 四种情况。

import assert from 'node:assert/strict'
import http from 'node:http'
import { TunnelClient } from './index.js'
import { encrypt } from './crypto/dls1.js'

const PASSWORD = 'session-test-password-1!'
const TOKEN = 'test-dsh-token'

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://127.0.0.1')
  const token = url.searchParams.get('token')
  if (url.pathname === '/') {
    if (token === 'stale') {
      res.writeHead(401).end()
      return
    }
    if (token === 'no-cookie') {
      res.writeHead(303, { Location: './' }).end()
      return
    }
    if (token) {
      res.writeHead(303, {
        Location: './',
        'Set-Cookie': 'dsh-auth-test=abc; Path=/; HttpOnly; SameSite=Strict',
      }).end()
      return
    }
    const okCookie = /dsh-auth-test=abc/.test(req.headers.cookie || '')
    res.writeHead(okCookie ? 200 : 401).end(okCookie ? 'ok' : '')
    return
  }
  res.writeHead(404).end()
})
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
const port = server.address().port

function fakeWs() {
  const ws = {
    json: [],
    bins: [],
    sendFrame(op, payload) {
      if (op === 1) ws.json.push(JSON.parse(payload.toString('utf8')))
      else ws.bins.push(Buffer.from(payload))
    },
  }
  return ws
}
function makeClient() {
  return new TunnelClient({
    url: 'wss://relay.example/dsh-tunnel',
    username: 'u',
    secret: 's',
    password: PASSWORD,
    getPort: async () => port,
  })
}
function makeRequest(ticket, origin = 'https://relay.example') {
  const body = Buffer.from(JSON.stringify({ ticket }))
  return {
    msg: { method: 'POST', path: '/__dsh-link/session', headers: origin ? { origin } : {} },
    chunks: [body],
    len: body.length,
  }
}

let passed = 0
function ok(name) {
  passed += 1
  console.log('  OK  ' + name)
}

// 1. 正确票据 -> 一次性跳转 -> 导航响应写 dsh-auth cookie，且不可重放
{
  const client = makeClient()
  const ws = fakeWs()
  await client.handleLogin(ws, 1, await makeRequest(await encrypt(TOKEN, PASSWORD)))
  const start = ws.json.find((m) => m.t === 'res-start')
  assert.equal(start.status, 200)
  assert(!start.headers.some(([k]) => k === 'Set-Cookie'))
  const body = JSON.parse(ws.bins[0].subarray(4).toString('utf8'))
  assert(body.loginPath.startsWith('__dsh-link/connect?n='))
  const nonce = body.loginPath.split('n=')[1]

  const nav = fakeWs()
  client.handleConnect(nav, 2, {
    msg: { method: 'GET', path: '/__dsh-link/connect?n=' + nonce },
    chunks: [],
    len: 0,
  })
  const navStart = nav.json.find((m) => m.t === 'res-start')
  assert.equal(navStart.status, 302)
  assert(navStart.headers.some(([k, v]) => k === 'Set-Cookie' && v.startsWith('dsh-auth-test=')))
  assert(navStart.headers.some(([k, v]) => k === 'Location' && v === '/'))

  const replay = fakeWs()
  client.handleConnect(replay, 3, {
    msg: { method: 'GET', path: '/__dsh-link/connect?n=' + nonce },
    chunks: [],
    len: 0,
  })
  assert.equal(replay.json.find((m) => m.t === 'res-start').status, 401)
  ok('票据换一次性跳转，导航写 cookie 且不可重放')
}

// 2. 跨源请求拒绝
{
  const ws = fakeWs()
  await makeClient().handleLogin(ws, 2, await makeRequest(await encrypt(TOKEN, PASSWORD), 'https://evil.example'))
  assert.equal(ws.json.find((m) => m.t === 'res-start').status, 403)
  ok('跨源请求返回 403')
}

// 3. 错密码无法解密票据
{
  const ws = fakeWs()
  await makeClient().handleLogin(ws, 3, await makeRequest(await encrypt(TOKEN, 'wrong-password')))
  assert.equal(ws.json.find((m) => m.t === 'res-start').status, 400)
  ok('错密码票据返回 400')
}

// 4. DSH 没有下发 dsh-auth cookie
{
  const ws = fakeWs()
  await makeClient().handleLogin(ws, 4, await makeRequest(await encrypt('no-cookie', PASSWORD)))
  assert.equal(ws.json.find((m) => m.t === 'res-start').status, 401)
  ok('缺少 dsh-auth cookie 返回 401')
}

// 5. 票据里的 token 已过期（DSH 重启过）：严格拒绝，由远控端重新取 token
{
  const ws = fakeWs()
  await makeClient().handleLogin(ws, 5, await makeRequest(await encrypt('stale', PASSWORD)))
  assert.equal(ws.json.find((m) => m.t === 'res-start').status, 401)
  ok('旧票据 token 失效时返回 401（不代换本机 token）')
}

server.close()
console.log('\n结果: ' + passed + ' 通过, 0 失败')
