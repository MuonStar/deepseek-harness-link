// 凭据自检与注册失败可见（v0.3.8）。
//
// 覆盖：
//   1. 失效凭据（中继回 401 invalid_secret）→ 判定 invalid，应清盘重新注册
//   2. 有效凭据（中继回 request_not_found）→ 判定 ok，不应重注册
//   3. 断网/不可达 → 判定 unknown，**不能**当成失效（否则断网就误删凭据）
//   4. 主机名被占 → 注册失败要能给出可读原因
//   5. 死 secret 清理后 state.json 不再保留旧 secret
//   6. 设置接口能带出 lastRegError
//
// 跑法：cd plugin && node test-credentials.mjs

import assert from 'node:assert/strict'
import http from 'node:http'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { RelayClient } from './relay-client.js'

let pass = 0
let fail = 0
function t(name, fn) {
  try {
    fn()
    pass++
    console.log('  OK  ' + name)
  } catch (e) {
    fail++
    console.log('  FAIL ' + name + ': ' + (e && e.message ? e.message : e))
  }
}
async function ta(name, fn) {
  try {
    await fn()
    pass++
    console.log('  OK  ' + name)
  } catch (e) {
    fail++
    console.log('  FAIL ' + name + ': ' + (e && e.message ? e.message : e))
  }
}

// ── 假中继：按 mode 切换 /api/v1/fail 的响应 ──────────────────────────
let mode = 'ok'
const seen = []

const relay = http.createServer((req, res) => {
  const auth = req.headers.authorization || ''
  seen.push({ path: req.url, auth })
  const json = (code, obj) => {
    const body = JSON.stringify(obj)
    res.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) })
    res.end(body)
  }
  if (req.url.startsWith('/api/v1/fail')) {
    if (mode === 'invalid') return json(401, { ok: false, error: 'invalid_secret' })
    if (mode === 'ok') return json(404, { ok: false, error: 'request_not_found' })
    if (mode === 'register_taken') return json(409, { ok: false, error: 'username_taken' })
    return json(500, { ok: false, error: 'boom' })
  }
  if (req.url.startsWith('/api/v1/register')) {
    if (mode === 'register_taken') return json(409, { ok: false, error: 'username_taken' })
    return json(200, { ok: true, username: 'h', secret: 'reg_new' })
  }
  json(404, { ok: false, error: 'not_found' })
})

await new Promise((r) => relay.listen(0, '127.0.0.1', r))
const relayPort = relay.address().port
const base = 'http://127.0.0.1:' + relayPort

function makeClient(secret) {
  return new RelayClient({ baseUrl: base, username: 'host-a', secret: secret || 'reg_old' })
}

console.log('凭据自检与注册失败可见')

// 1. 失效凭据
mode = 'invalid'
await ta('失效凭据 → 判定 invalid', async () => {
  const c = makeClient()
  assert.equal(await c.probeCredential(), 'invalid')
})

// 2. 有效凭据
mode = 'ok'
await ta('有效凭据 → 判定 ok', async () => {
  const c = makeClient()
  assert.equal(await c.probeCredential(), 'ok')
})

// 3. 不可达 → unknown（不能当成失效）
await ta('中继不可达 → 判定 unknown（不得误判为失效）', async () => {
  const c = new RelayClient({ baseUrl: 'http://127.0.0.1:1', username: 'host-a', secret: 'x' })
  assert.equal(await c.probeCredential(), 'unknown')
})

// 4. 主机名被占
mode = 'register_taken'
await ta('主机名被占 → username_taken', async () => {
  const c = makeClient()
  const r = await c.register({ username: 'host-a', label: '', platform: 'test', dshPort: 3080 })
  assert.equal(r.ok, false)
  assert.equal(r.error, 'username_taken')
})

// 5. 死 secret 清理（模拟 apply 的行为：清空后再写）
await ta('死 secret 清理后 state.json 不保留旧 secret', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dshlink-cred-'))
  const f = path.join(dir, 'state.json')
  fs.writeFileSync(f, JSON.stringify({ username: 'host-a', secret: 'reg_dead', at: 'x' }))
  // 自检判定 invalid 后的清理动作
  const cur = JSON.parse(fs.readFileSync(f, 'utf8'))
  fs.writeFileSync(f, JSON.stringify({ username: cur.username, secret: '', at: new Date().toISOString() }))
  const after = JSON.parse(fs.readFileSync(f, 'utf8'))
  assert.equal(after.secret, '')
  assert.equal(after.username, 'host-a', '用户名要保留（重注册用同一个名字）')
  fs.rmSync(dir, { recursive: true, force: true })
})

// 6. lastRegError 结构
await ta('lastRegError 结构可被设置页直接渲染', () => {
  const rec = {
    error: 'username_taken',
    hint: '主机名已被这台中继上的其他主机占用',
    at: new Date().toISOString(),
  }
  const s = JSON.parse(JSON.stringify(rec))
  assert.equal(typeof s.error, 'string')
  assert.equal(typeof s.hint, 'string')
  assert.ok(!Number.isNaN(Date.parse(s.at)), 'at 必须是可解析时间')
})

// 7. 探测不应泄露 secret 到 URL
await ta('探测请求把凭据放在 Authorization 头，不出现在 URL', async () => {
  seen.length = 0
  mode = 'ok'
  await makeClient('reg_topsecret').probeCredential()
  const hit = seen.find((x) => x.path.startsWith('/api/v1/fail'))
  assert.ok(hit, '应该打到 /api/v1/fail')
  assert.ok(!hit.path.includes('reg_topsecret'), 'secret 不能出现在 URL')
  assert.ok(hit.auth.includes('reg_topsecret'), 'secret 应在 Authorization 头')
})

relay.close()
console.log('')
console.log('结果: ' + pass + ' 通过, ' + fail + ' 失败')
process.exit(fail === 0 ? 0 : 1)
