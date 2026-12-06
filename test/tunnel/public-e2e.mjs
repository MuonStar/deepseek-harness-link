// 公网链路验证：wss://<relay>/dsh-tunnel ↔ 本机假上游，经 https://.../ui/<host>/ 访问
import http from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import os from 'node:os'
import { TunnelClient, MiniWebSocket } from '../../plugin/index.js'

const HOST = process.env.TUNNEL_HOST || 'relay.example.com'
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const UP_PORT = 18124
const statePath = process.env.DSH_STATE ||
  path.join(os.homedir(), '.dsh', 'dsh-link', 'state.json')
const state = JSON.parse(fs.readFileSync(statePath, 'utf8'))
if (!state.username || !state.secret) {
  console.error('state.json 缺少 username/secret')
  process.exit(2)
}

let failures = 0
function check(name, ok, detail = '') {
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' — ' + detail : ''))
  if (!ok) failures++
}

const upstream = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/plain' })
  res.end('public-path-ok:' + new URL(req.url, 'http://x').pathname)
})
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
await new Promise((r) => upstream.listen(UP_PORT, '127.0.0.1', r))

const client = new TunnelClient({
  url: 'wss://' + HOST + '/dsh-tunnel',
  username: state.username,
  secret: state.secret,
  getPort: () => UP_PORT,
  log: (m) => console.log('[plugin] ' + m),
})
client.start()
await new Promise((r) => setTimeout(r, 2500))

const base = 'https://' + HOST + '/ui/' + state.username
const r = await fetch(base + '/probe?x=1', { redirect: 'manual' })
const text = await r.text()
check('公网 HTTP 200', r.status === 200, 'status=' + r.status)
check('内容来自隧道上游', text === 'public-path-ok:/probe', text)

const ws = new MiniWebSocket('wss://' + HOST + '/ui/' + state.username + '/socket')
const echo = await new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error('WS 超时')), 8000)
  ws.on('open', () => ws.sendFrame(0x1, Buffer.from('public-ws')))
  ws.on('message', (m) => { clearTimeout(timer); resolve(m) })
  ws.on('error', reject)
  ws.connect()
})
check('公网 WebSocket 回显', echo === 'public-ws', String(echo))
ws.close()
client.stop()
upstream.close()
console.log(failures ? ('\n' + failures + ' 项失败') : '\n公网链路全部通过')
await new Promise((r) => setTimeout(r, 300))
process.exit(failures ? 1 : 0)
