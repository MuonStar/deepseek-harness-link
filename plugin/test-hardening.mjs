// 边界输入加固回归：畸形 method/path/header 不得让进程崩溃，帧与请求都要有上限。
//
// 跑法：
//   cd dsh-link && node plugin/test-hardening.mjs
//
// 背景（这三条都是实测过的线上风险）：
//   1. http.request() 对非法 method/path/header 名是**同步 throw**，而转发走异步路径。
//      裸调用会让同步 throw 变成未处理的 Promise rejection，Node 默认 exit(1)，
//      插件跑在 DSH 主进程里 => 一个畸形请求就把被控端整机打下线。
//   2. 中继给的帧长度不设上限时，一个声明 2^40 的帧头就能把被控端读到 OOM。
//   3. bodyLen=0 的请求绕过 reqs 计数，"只声明 bodyLen 不发 body"能把槽位永久焊死。

import assert from 'node:assert/strict'
import http from 'node:http'
import { TunnelClient, MiniWebSocket } from './index.js'

let passed = 0
function ok(name) {
  passed += 1
  console.log('  OK  ' + name)
}

// ---------- 假 DSH 上游：记录收到的请求，永不自己崩 ----------
const seen = []
const server = http.createServer((req, res) => {
  seen.push({ method: req.method, url: req.url, headers: req.headers })
  res.writeHead(200, { 'Content-Type': 'text/plain' })
  res.end('ok')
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

function makeClient(extra = {}) {
  return new TunnelClient({
    url: 'wss://relay.example/dsh-tunnel',
    username: 'u',
    secret: 's',
    password: 'p',
    getPort: async () => port,
    ...extra,
  })
}

function req(msg, body = Buffer.alloc(0)) {
  return { msg, chunks: body.length ? [body] : [], len: body.length, bodyLen: body.length, at: Date.now() }
}

const settle = () => new Promise((r) => setTimeout(r, 250))

// 1. 畸形 method / path 必须被拒，不得抛到顶层
{
  const client = makeClient()
  const bad = [
    { method: 'GE\tT', path: '/' },
    { method: 'GE(T', path: '/' },
    { method: 'get', path: '/' },
    { method: '', path: '/' },
    { method: 'GET', path: '/a b' },
    { method: 'GET', path: '/a\tb' },
    { method: 'GET', path: '/a\u0001b' },
    { method: 'GET', path: '/中文' },
    { method: 'GET', path: 'http://evil.example/x' },
    { method: 'GET', path: '@evil.example/x' },
    { method: 'GET', path: '//evil.example/x' },
    { method: 'GET', path: '' },
  ]
  for (const m of bad) {
    const ws = fakeWs()
    client.startHttp(ws, 1, req(m))
    await settle()
    const start = ws.json.find((x) => x.t === 'res-start')
    assert(start, '应回 res-start：' + JSON.stringify(m))
    assert.equal(start.status, 400, '应 400：' + JSON.stringify(m))
    assert(ws.json.some((x) => x.t === 'res-end'), '应回 res-end：' + JSON.stringify(m))
  }
  ok('畸形 method/path 全部 400，进程存活')
}

// 2. 畸形 header 名/值被丢弃，请求仍然成功
{
  const client = makeClient()
  const ws = fakeWs()
  seen.length = 0
  client.startHttp(ws, 2, req({
    method: 'GET',
    path: '/api/ok',
    headers: { 'x(y': 'v', 'x-a': 'bad\u0001', 'x-good': 'kept' },
  }))
  await settle()
  assert.equal(ws.json.find((x) => x.t === 'res-start').status, 200)
  const got = seen[seen.length - 1]
  assert.equal(got.headers['x-good'], 'kept')
  assert.equal(got.headers['x(y'], undefined)
  assert.equal(got.headers['x-a'], undefined)
  ok('非法请求头被丢弃，正常头保留')
}

// 3. 重复大小写的 Cookie 合并成一条
{
  const client = makeClient()
  const ws = fakeWs()
  seen.length = 0
  client.startHttp(ws, 3, req({
    method: 'GET', path: '/api/ok', headers: { cookie: 'a=1', Cookie: 'b=2' },
  }))
  await settle()
  assert.equal(ws.json.find((x) => x.t === 'res-start').status, 200)
  const got = seen[seen.length - 1]
  assert.equal(got.headers.cookie, 'a=1; b=2')
  ok('重复 Cookie 合并为一条')
}

// 4. 帧长度超上限必须断开，而不是一直读下去
{
  const ws = new MiniWebSocket('ws://127.0.0.1:1/', { maxFrameBytes: 4096 })
  let closed = false
  let err = null
  ws.on('close', () => { closed = true })
  ws.on('error', (e) => { err = e })
  ws.socket = { destroy() {}, write() {} }
  // 0x82 = FIN + binary，127 = 64 位长度
  const head = Buffer.alloc(10)
  head[0] = 0x82
  head[1] = 127
  head.writeBigUInt64BE(1n << 40n, 2)
  ws.onData(head)
  assert(closed, '超限帧应触发关闭')
  assert(err && /length/.test(err.message), '应带 length 错误: ' + (err && err.message))
  ok('超长帧被拒并断开')
}

// 5. 分片累计超上限同样要断开（单帧上限最低 1024，这里用 700+700 绕过单帧检查）
{
  const ws = new MiniWebSocket('ws://127.0.0.1:1/', { maxFrameBytes: 1024 })
  let closed = false
  ws.on('close', () => { closed = true })
  ws.on('error', () => {})
  ws.socket = { destroy() {}, write() {} }
  // 126 长度形式：header 4 字节 + payload
  const frame = (fin, opcode, n) => {
    const b = Buffer.alloc(4 + n)
    b[0] = (fin ? 0x80 : 0x00) | opcode
    b[1] = 126
    b.writeUInt16BE(n, 2)
    return b
  }
  ws.onData(frame(false, 0x1, 700))
  assert(!closed, '单帧未超限不应断开')
  ws.onData(frame(false, 0x0, 700))   // 累计 1400 > 1024
  assert(closed, '分片累计超限应断开')
  ok('分片累计超限被拒')
}

// 6. "只声明 bodyLen 不发 body" 的槽位会被回收
{
  const client = makeClient({ requestStaleMs: 5000 })
  const ws = fakeWs()
  for (let i = 0; i < 40; i++) {
    client.onReq(ws, { id: i, method: 'GET', path: '/api/ok', bodyLen: 1024 })
  }
  assert.equal(client.reqs.size, 32, '应停在 maxInflight，实际 ' + client.reqs.size)
  // 人为把时间戳推老，模拟超时
  for (const st of client.reqs.values()) st.at = Date.now() - 10 * 60 * 1000
  client.reapStaleRequests(ws)
  assert.equal(client.reqs.size, 0, '超时槽位应被回收，实际 ' + client.reqs.size)
  assert(ws.json.some((x) => x.t === 'res-end' && x.error === 'body_timeout'))
  ok('超时未完成的请求被回收')
}

// 7. 空 body 请求也计入并发上限
{
  const client = makeClient({ maxInflight: 4 })
  const ws = fakeWs()
  for (let i = 0; i < 20; i++) {
    client.onReq(ws, { id: 100 + i, method: 'GET', path: '/api/slow', bodyLen: 0 })
  }
  await new Promise((r) => setTimeout(r, 120))
  const rejected = ws.json.filter((x) => x.t === 'res-start' && x.status === 429)
  assert(rejected.length > 0, '空 body 请求溢出时应出现 429')
  ok('空 body 请求也受并发上限约束')
}

// 8. ws-open 的 path 同样要校验（@ 开头会被解析成别的 authority）
{
  const client = makeClient()
  const ws = fakeWs()
  await client.openLocalWs(ws, { sid: 7, path: '@evil.example/x', headers: {} })
  const err = ws.json.find((x) => x.t === 'ws-open-err')
  assert(err, '应回 ws-open-err')
  assert.equal(err.status, 400)
  ok('ws-open 非法 path 被拒')
}

server.close()
console.log('\n全部通过（' + passed + ' 组）')
process.exit(0)
