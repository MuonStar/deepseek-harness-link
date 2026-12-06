// dsh-link 插件 —— 被控端：向中继注册，轮询请求，用本地密码加密 token 回传。
// 服务器永远看不到密码与 token 明文。
//
// 【模块边界】本文件不再内联 RelayClient / LinkDaemon / DLS1 / 主机身份：
// 一律从 ./relay-client.js、./link-daemon.js、./crypto/dls1.js、./identity.js import。
// 原因：这三份曾经各有一个"内联副本 + 影子模块"，test-*.mjs 测的是影子模块，
// 于是测试全绿、线上那份却没修。现在只有一份实现，测试测的就是线上代码。

import fsMod from 'node:fs'
const fs = fsMod   // 合并后子模块仍引用 fs
import https from 'node:https'
import http from 'node:http'
import crypto from 'node:crypto'
import path from 'node:path'
import os from 'node:os'

import { RelayClient } from './relay-client.js'
import { LinkDaemon, ensureRegistered } from './link-daemon.js'
import { decrypt, checkPasswordStrength, createLimiter, DEFAULT_SCRYPT_CONCURRENCY } from './crypto/dls1.js'
import { hostDir, loadOrCreateIdentity } from './identity.js'

const { randomBytes } = crypto

// ============ 隧道客户端 ============
// 中继把 /ui/<user>/ 的请求打包进一条 WSS 隧道，这里还原成本机 HTTP/WS。
// 认证复用 host 凭据：Authorization: Bearer <username>.<secret>。

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const WS_BASE = 0x80000000
const HTTP_HOP = new Set([
  'host', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade',
  'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'expect',
])
// 绝不透传给本机 DSH 的请求头（由远控端/中继注入，转发过去等于把身份凭据交给 DSH 的任意中间件）
const STRIP_HEADERS = new Set([
  'authorization',        // 中继 host 凭据 / 账号 Bearer，绝不能进 DSH
  'proxy-authorization',
  'forwarded',
  'x-real-ip',
  'x-dsh-link-origin',    // 我们自己写入的审计头，禁止客户端伪造
])
const LOGIN_PATH = '/__dsh-link/session'

/** 隧道/中继的默认上限。全部可在 config 里改，部署者说了算。 */
const DEFAULT_MAX_INFLIGHT = 32
const DEFAULT_MAX_BODY_BYTES = 16 * 1024 * 1024
const DEFAULT_LOGIN_RATE_PER_MINUTE = 10
const DEFAULT_TUNNEL_RECONNECT_MAX_MS = 10000

/**
 * 隧道心跳：每 25s 发一次 WebSocket ping，75s 收不到 pong 就主动断开重连。
 *
 * 为什么必须有：链路空闲时，中间的 NAT / 云安全组 / 家用路由器会静默回收
 * 连接状态；两端都没有读超时，插件要等到下一次写失败才知道断了。
 * 线上表现就是"过一会断联、过一会重连"，每次 30~100 秒，期间 /ui 全部 404。
 * 中继收到 ping 会回 pong（relay/relay/tunnel.py 的 WSConn.recv，op == 9 分支），
 * 所以只改插件就够，不需要动服务端。
 */
const DEFAULT_TUNNEL_HEARTBEAT_MS = 25000
const DEFAULT_TUNNEL_HEARTBEAT_TIMEOUT_MS = 75000

class MiniWebSocket {
  constructor(url, options = {}) {
    this.url = url
    this.headers = options.headers || {}
    this.socket = null
    this.req = null
    this.buffer = Buffer.alloc(0)
    this.fragments = []
    this.fragmentOp = 0
    this.open = false
    this.closed = false
    this.handshaking = false
    this.handlers = { open: [], message: [], close: [], error: [], pong: [] }
  }

  on(ev, fn) {
    if (this.handlers[ev]) this.handlers[ev].push(fn)
    return this
  }

  emit(ev, arg) {
    for (const fn of this.handlers[ev] || []) {
      try { fn(arg) } catch {}
    }
  }

  connect() {
    // 握手只发一次：重复 connect() 会造成两条 socket 互相打架
    if (this.closed || this.open || this.handshaking) return
    let parsed
    try { parsed = new URL(this.url) } catch {
      this.emit('error', new Error('URL 无效: ' + this.url))
      this.onClose()          // 致命错误也要走关闭路径，否则调用方永远收不到 close
      return
    }
    this.handshaking = true
    // 所有终止路径统一收敛到 fail() → onClose()，否则外层重连钩子（挂在 close 上）不会触发。
    const fail = (err) => {
      if (err) this.emit('error', err)
      this.onClose()
    }
    const secure = parsed.protocol === 'wss:'
    const key = crypto.randomBytes(16).toString('base64')
    const headers = {
      Connection: 'Upgrade',
      Upgrade: 'websocket',
      'Sec-WebSocket-Key': key,
      'Sec-WebSocket-Version': '13',
      'User-Agent': 'dsh-link/tunnel',
      ...this.headers,
    }
    const req = (secure ? https : http).request({
      host: parsed.hostname,
      port: Number(parsed.port || (secure ? 443 : 80)),
      path: (parsed.pathname || '/') + (parsed.search || ''),
      method: 'GET',
      timeout: 20000,
      headers,
    })
    this.req = req
    req.on('upgrade', (res, socket, head) => {
      const expect = crypto.createHash('sha1').update(key + WS_GUID).digest('base64')
      if (res.headers['sec-websocket-accept'] !== expect) {
        try { socket.destroy() } catch {}
        fail(new Error('Sec-WebSocket-Accept 不匹配'))
        return
      }
      this.handshaking = false
      this.socket = socket
      this.open = true
      socket.setNoDelay(true)
      socket.on('data', (chunk) => this.onData(chunk))
      socket.on('close', () => this.onClose())
      socket.on('error', (e) => { this.emit('error', e); this.onClose() })
      if (head && head.length) this.onData(head)
      this.emit('open')
    })
    req.on('response', (res) => {
      // 升级被拒（例如 401/403/502）：原实现只 emit('error')，不触发 close，
      // 于是外层"断开才重连"的逻辑永远不跑 —— 线上就是这个状态：一次被拒 → 永久失联。
      res.resume()
      fail(new Error('升级被拒绝 status=' + res.statusCode))
    })
    req.on('timeout', () => { req.destroy(); fail(new Error('握手超时')) })
    req.on('error', (e) => fail(e))
    req.end()
  }

  onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk])
    for (;;) {
      if (this.buffer.length < 2) return
      const b0 = this.buffer[0]
      const b1 = this.buffer[1]
      const fin = (b0 & 0x80) !== 0
      const opcode = b0 & 0x0f
      const masked = (b1 & 0x80) !== 0
      let len = b1 & 0x7f
      let offset = 2
      if (len === 126) {
        if (this.buffer.length < 4) return
        len = this.buffer.readUInt16BE(2)
        offset = 4
      } else if (len === 127) {
        if (this.buffer.length < 10) return
        len = Number(this.buffer.readBigUInt64BE(2))
        offset = 10
      }
      const maskOffset = offset
      if (masked) offset += 4
      if (this.buffer.length < offset + len) return
      let payload = this.buffer.subarray(offset, offset + len)
      if (masked) {
        const mask = this.buffer.subarray(maskOffset, maskOffset + 4)
        payload = Buffer.from(payload.map((byte, i) => byte ^ mask[i % 4]))
      }
      this.buffer = this.buffer.subarray(offset + len)
      this.onFrame(fin, opcode, payload)
    }
  }

  onFrame(fin, opcode, payload) {
    if (opcode === 0x8) {
      this.sendFrame(0x8, Buffer.alloc(0))
      this.socket?.end()
      this.onClose()
      return
    }
    if (opcode === 0x9) { this.sendFrame(0xa, payload); return }
    if (opcode === 0xa) { this.emit('pong', payload); return }
    if (opcode === 0x0) {
      this.fragments.push(payload)
    } else {
      this.fragments = [payload]
      this.fragmentOp = opcode
    }
    if (!fin) return
    const full = Buffer.concat(this.fragments)
    this.fragments = []
    if (this.fragmentOp === 0x1) this.emit('message', full.toString('utf8'))
    else if (this.fragmentOp === 0x2) this.emit('message', full)
  }

  sendFrame(opcode, payload) {
    if (!this.socket || this.closed) return false
    const mask = crypto.randomBytes(4)
    const len = payload.length
    let header
    if (len < 126) {
      header = Buffer.from([0x80 | opcode, 0x80 | len])
    } else if (len < 65536) {
      header = Buffer.alloc(4)
      header[0] = 0x80 | opcode
      header[1] = 0x80 | 126
      header.writeUInt16BE(len, 2)
    } else {
      header = Buffer.alloc(10)
      header[0] = 0x80 | opcode
      header[1] = 0x80 | 127
      header.writeBigUInt64BE(BigInt(len), 2)
    }
    const masked = Buffer.from(payload.map((byte, i) => byte ^ mask[i % 4]))
    try {
      this.socket.write(Buffer.concat([header, mask, masked]))
      return true
    } catch (e) {
      this.emit('error', e)
      return false
    }
  }

  onClose() {
    if (this.closed) return
    this.closed = true
    this.open = false
    this.handshaking = false
    this.emit('close')
  }

  close() {
    if (this.closed) return
    try { this.sendFrame(0x8, Buffer.alloc(0)) } catch {}
    try { this.socket?.end() } catch {}
    try { this.req?.destroy() } catch {}
    this.onClose()
  }
}

function tunnelUrlOf(relayUrl, override) {
  if (override) return override
  const u = new URL(relayUrl)
  u.protocol = u.protocol === 'https:' ? 'wss:' : 'ws:'
  u.pathname = u.pathname.replace(/\/+$/, '').replace(/\/dsh-relay$/, '') + '/dsh-tunnel'
  u.search = ''
  u.hash = ''
  return u.toString()
}

/** origin 白名单匹配：支持精确匹配与 *.example.com 后缀通配 */
function originAllowedBy(patterns, origin) {
  const o = String(origin || '').trim().toLowerCase().replace(/\/+$/, '')
  if (!o) return false
  for (const raw of patterns || []) {
    const p = String(raw || '').trim().toLowerCase().replace(/\/+$/, '')
    if (!p) continue
    if (p === '*') return true
    if (p === o) return true
    if (p.startsWith('*.')) {
      try {
        const u = new URL(o)
        const suffix = p.slice(1)      // ".example.com"
        if (u.host.endsWith(suffix) && u.host.length > suffix.length) return true
      } catch { /* 非法 origin 直接不匹配 */ }
    }
  }
  return false
}

class TunnelClient {
  /**
   * @param {object} o
   * @param {string} o.url            wss://.../dsh-tunnel
   * @param {string} o.username
   * @param {string} o.secret
   * @param {string} [o.password]     本地连接口令（只在本机参与解密）
   * @param {() => number|null} o.getPort  本机 DSH web 端口
   * @param {(m: string) => void} [o.log]
   * @param {string[]} [o.allowedOrigins]  登录接口允许的 Origin；空 = 只认中继自身 origin
   * @param {number} [o.maxInflight]  同时在飞的转发请求上限
   * @param {number} [o.maxBodyBytes] 单请求体上限
   * @param {number} [o.loginRatePerMinute] 登录接口每分钟尝试上限（0 = 不限）
   * @param {number} [o.scryptConcurrency] 并发 scrypt 上限
   * @param {number} [o.reconnectMaxMs] 重连退避上限
   */
  constructor({
    url, username, secret, password, getPort, log,
    allowedOrigins, maxInflight, maxBodyBytes, loginRatePerMinute,
    scryptConcurrency, reconnectMaxMs, heartbeatMs, heartbeatTimeoutMs,
  }) {
    this.url = url
    this.username = username
    this.secret = secret
    this.password = password
    this.getPort = getPort
    this.log = log || (() => {})
    this.ws = null
    this.reqs = new Map()
    this.wsClients = new Map()
    this.logins = new Map()
    this.stopped = false
    this.retry = 3000
    this.timer = null
    this.loginHits = []
    this.hbTimer = null
    this.sawPong = false
    this.lastPongAt = 0

    this.maxInflight = intInRange(maxInflight, 1, 4096, DEFAULT_MAX_INFLIGHT)
    this.maxBodyBytes = intInRange(maxBodyBytes, 1024, 512 * 1024 * 1024, DEFAULT_MAX_BODY_BYTES)
    this.loginRatePerMinute = intInRange(loginRatePerMinute, 0, 100000, DEFAULT_LOGIN_RATE_PER_MINUTE)
    this.reconnectMaxMs = intInRange(reconnectMaxMs, 1000, 10 * 60 * 1000, DEFAULT_TUNNEL_RECONNECT_MAX_MS)
    this.heartbeatMs = intInRange(heartbeatMs, 1000, 10 * 60 * 1000, DEFAULT_TUNNEL_HEARTBEAT_MS)
    this.heartbeatTimeoutMs = intInRange(heartbeatTimeoutMs, 2000, 60 * 60 * 1000, DEFAULT_TUNNEL_HEARTBEAT_TIMEOUT_MS)
    this.cryptLimiter = createLimiter(intInRange(scryptConcurrency, 1, 64, DEFAULT_SCRYPT_CONCURRENCY))

    const relay = safeOrigin(this.url)
    this.defaultOrigins = relay ? [relay] : []
    // allowedOrigins 允许三种写法：数组、逗号分隔字符串、单个字符串。部署者写 yml 时更省事。
    const extra = Array.isArray(allowedOrigins)
      ? allowedOrigins
      : String(allowedOrigins || '').split(/[\s,]+/)
    const cleaned = extra.map((x) => String(x || '').trim()).filter(Boolean)
    this.allowedOrigins = [...new Set([...cleaned, ...this.defaultOrigins])]
  }

  start() {
    this.stopped = false
    this.connect()
  }

  stop() {
    this.stopped = true
    if (this.timer) { clearTimeout(this.timer); this.timer = null }
    this.stopHeartbeat()
    this.closeAll()
    try { this.ws?.close() } catch {}
  }

  closeAll() {
    for (const c of this.wsClients.values()) c.close()
    this.wsClients.clear()
    this.reqs.clear()
  }

  connect() {
    if (this.stopped) return
    // 守门：已有一条连接在飞（或已打开）就不再叠，否则断线风暴会叠出无数条隧道
    if (this.ws && !this.ws.closed) return
    if (this.timer) { clearTimeout(this.timer); this.timer = null }
    const ws = new MiniWebSocket(this.url, {
      headers: {
        'X-Host': this.username,
        Authorization: 'Bearer ' + this.username + '.' + this.secret,
      },
    })
    this.ws = ws
    ws.on('open', () => {
      this.retry = 3000
      this.log('隧道已连接 ' + this.url)
      this.startHeartbeat(ws)
    })
    // 中继收到 ping 会立刻回 pong（relay/relay/tunnel.py 的 WSConn.recv）。
    ws.on('pong', () => {
      this.sawPong = true
      this.lastPongAt = Date.now()
    })
    ws.on('error', (e) => this.log('隧道错误: ' + (e.message || e)))
    ws.on('close', () => {
      this.stopHeartbeat()
      this.closeAll()
      this.scheduleReconnect()
    })
    ws.on('message', (data) => this.onMessage(ws, data))
    ws.connect()
  }

  /** 指数退避 + 抖动；重连定时器只保留一个，stop() 时清掉 */
  scheduleReconnect() {
    if (this.stopped) return
    if (this.timer) return
    const base = Math.min(this.retry, this.reconnectMaxMs)
    const jitter = Math.floor(base * 0.3 * Math.random())
    const delay = Math.min(base + jitter, this.reconnectMaxMs)
    this.log('隧道断开，' + (delay / 1000).toFixed(1) + 's 后重连')
    this.timer = setTimeout(() => {
      this.timer = null
      this.connect()
    }, delay)
    if (typeof this.timer.unref === 'function') this.timer.unref()
    this.retry = Math.min(Math.max(this.retry * 2, 3000), this.reconnectMaxMs)
  }

  /**
   * 隧道心跳 + 判活。
   *
   * 每 heartbeatMs 发一个 WebSocket ping 保活，同时用 pong 判断对端是否还活着；
   * 超过 heartbeatTimeoutMs 没收到 pong 就主动断开，让外层立刻重连，
   * 而不是干等 TCP 超时（那可能要几分钟）。
   *
   * 只有在**已经收到过 pong** 之后才启用判活：万一对面是旧版中继、不回 pong，
   * 心跳仍会照常发（保住 NAT 映射），但不会误判成断线把连接杀掉。
   */
  startHeartbeat(ws) {
    this.stopHeartbeat()
    this.sawPong = false
    this.lastPongAt = Date.now()
    this.hbTimer = setInterval(() => {
      if (this.stopped || this.ws !== ws || ws.closed) return
      ws.sendFrame(0x9, Buffer.from('dsh-link-hb'))
      if (!this.sawPong) return
      const idle = Date.now() - this.lastPongAt
      if (idle <= this.heartbeatTimeoutMs) return
      this.log('隧道心跳超时（' + Math.round(idle / 1000) + 's 未收到 pong），主动断开重连')
      try { ws.close() } catch {}
    }, this.heartbeatMs)
    if (typeof this.hbTimer.unref === 'function') this.hbTimer.unref()
  }

  stopHeartbeat() {
    if (this.hbTimer) {
      clearInterval(this.hbTimer)
      this.hbTimer = null
    }
  }

  async port() {
    for (let i = 0; i < 15; i++) {
      const p = this.getPort()
      if (p) return p
      await new Promise((r) => setTimeout(r, 1000))
    }
    return null
  }

  sendJson(ws, obj) {
    ws.sendFrame(1, Buffer.from(JSON.stringify(obj), 'utf8'))
  }

  binFrame(ws, tag, opcode, payload) {
    const head = Buffer.alloc(5)
    head.writeUInt32BE(tag, 0)
    head[4] = opcode
    ws.sendFrame(2, Buffer.concat([head, payload]))
  }

  sendBin(ws, tag, data) {
    const head = Buffer.alloc(4)
    head.writeUInt32BE(tag, 0)
    ws.sendFrame(2, Buffer.concat([head, data]))
  }

  onMessage(ws, data) {
    if (typeof data === 'string') {
      let msg
      try { msg = JSON.parse(data) } catch { return }
      if (msg.t === 'req') {
        this.onReq(ws, msg)
      } else if (msg.t === 'ws-open') {
        this.openLocalWs(ws, msg)
      } else if (msg.t === 'ws-close') {
        const c = this.wsClients.get(msg.sid)
        if (c) c.close()
        this.wsClients.delete(msg.sid)
      }
      return
    }
    const buf = Buffer.from(data)
    if (buf.length < 4) return
    const tag = buf.readUInt32BE(0)
    const rest = buf.subarray(4)
    if (tag >= WS_BASE) {
      const c = this.wsClients.get(tag)
      if (c && rest.length) c.sendFrame(rest[0], rest.subarray(1))
      return
    }
    const st = this.reqs.get(tag)
    if (!st) return
    st.chunks.push(rest)
    st.len += rest.length
    if (st.len > this.maxBodyBytes) {
      this.reqs.delete(tag)
      this.sendJson(ws, { t: 'res-start', id: tag, status: 413, headers: [] })
      this.sendJson(ws, { t: 'res-end', id: tag, error: 'body_too_large' })
      return
    }
    if (st.len >= st.bodyLen) this.doHttp(ws, tag, st)
  }

  /**
   * 处理中继下发的 req 帧。
   * bodyLen/id 都来自中继（不可信输入）：必须校验，否则可以用负值/NaN/巨大值
   * 让插件永远等不齐、或一次性吞掉整个内存；reqs 也不能无上限增长。
   */
  onReq(ws, msg) {
    const id = Number(msg.id)
    if (!Number.isInteger(id) || id < 0 || id >= WS_BASE) {
      this.log('丢弃非法请求 id: ' + String(msg.id))
      return
    }
    const rawLen = msg.bodyLen === undefined || msg.bodyLen === null ? 0 : Number(msg.bodyLen)
    if (!Number.isFinite(rawLen) || rawLen < 0 || rawLen > this.maxBodyBytes) {
      this.log('拒绝请求 ' + id + '：bodyLen 非法 (' + String(msg.bodyLen) + ')')
      this.sendJson(ws, { t: 'res-start', id, status: 400, headers: [] })
      this.sendJson(ws, { t: 'res-end', id, error: 'bad_body_len' })
      return
    }
    if (this.reqs.size >= this.maxInflight) {
      this.log('拒绝请求 ' + id + '：在飞请求已达上限 ' + this.maxInflight)
      this.sendJson(ws, { t: 'res-start', id, status: 429, headers: [] })
      this.sendJson(ws, { t: 'res-end', id, error: 'too_many_inflight' })
      return
    }
    const st = { msg, chunks: [], len: 0, bodyLen: rawLen }
    this.reqs.set(id, st)
    if (!rawLen) this.doHttp(ws, id, st)
  }

  async doHttp(ws, rid, st) {
    this.reqs.delete(rid)
    const pathOnly = String(st.msg.path).split('?', 1)[0]
    if (st.msg.method === 'GET' && pathOnly === '/__dsh-link/connect') {
      this.handleConnect(ws, rid, st)
      return
    }
    if (st.msg.method === 'POST' && pathOnly === LOGIN_PATH) {
      await this.handleLogin(ws, rid, st)
      return
    }
    const port = await this.port()
    if (!port) {
      this.sendJson(ws, { t: 'res-end', id: rid, error: 'web server not ready' })
      return
    }
    const origin = 'http://127.0.0.1:' + port
    const headers = {}
    const srcHeaders = st.msg.headers || {}
    for (const [k, v] of Object.entries(srcHeaders)) {
      const lk = String(k).toLowerCase()
      if (HTTP_HOP.has(lk)) continue
      // 身份类/来源类头一律不往下游透传：DSH 的中间件可能信任它们。
      if (STRIP_HEADERS.has(lk)) continue
      if (lk.startsWith('x-forwarded-')) continue
      if (lk === 'origin') {
        // 原始 Origin 留档给审计，本地请求用本机 origin 收口
        headers['x-dsh-link-origin'] = String(v)
        continue
      }
      if (lk === 'referer') continue
      if (lk === 'host') continue
      if (lk === 'content-length') continue
      headers[k] = v
    }
    headers.origin = origin
    headers.host = '127.0.0.1:' + port
    const body = Buffer.concat(st.chunks)
    if (body.length || ['POST', 'PUT', 'PATCH'].includes(st.msg.method)) {
      headers['content-length'] = String(body.length)
    }
    const req = http.request({
      hostname: '127.0.0.1',
      port,
      path: st.msg.path,
      method: st.msg.method,
      headers,
    }, (res) => {
      const pairs = []
      for (let i = 0; i < res.rawHeaders.length; i += 2) {
        pairs.push([res.rawHeaders[i], res.rawHeaders[i + 1]])
      }
      this.sendJson(ws, { t: 'res-start', id: rid, status: res.statusCode, headers: pairs })
      res.on('data', (chunk) => this.sendBin(ws, rid, chunk))
      res.on('end', () => this.sendJson(ws, { t: 'res-end', id: rid }))
      res.on('error', () => this.sendJson(ws, { t: 'res-end', id: rid }))
    })
    req.on('error', (e) => {
      this.sendJson(ws, { t: 'res-start', id: rid, status: 502, headers: [] })
      this.sendJson(ws, { t: 'res-end', id: rid, error: e.message })
    })
    req.end(body)
  }

  relayOrigin() {
    return safeOrigin(this.url)
  }

  /**
   * 登录接口的 Origin 判定。
   * 只用"中继自身 origin"太窄（自定义域名/多域名部署会被误杀），
   * 所以做成 config.allowedOrigins 白名单，默认只含从 relayUrl/隧道 URL 推出来的 origin。
   */
  loginAllowed(headers) {
    const h = headers || {}
    const origin = String(h.origin || h.Origin || '').trim()
    if (origin) return originAllowedBy(this.allowedOrigins, origin)
    // 没有 Origin（老浏览器 / 严格同源导航）：只放行明确标记 same-origin 的请求
    return String(h['sec-fetch-site'] || h['Sec-Fetch-Site'] || '').toLowerCase() === 'same-origin'
  }

  /** 登录接口限速：scrypt 很贵，不能让匿名请求无限触发 */
  allowLoginAttempt() {
    if (this.loginRatePerMinute <= 0) return true
    const now = Date.now()
    this.loginHits = this.loginHits.filter((t) => now - t < 60000)
    if (this.loginHits.length >= this.loginRatePerMinute) return false
    this.loginHits.push(now)
    return true
  }

  sendHttpJson(ws, rid, status, obj, extra = []) {
    const body = Buffer.from(JSON.stringify(obj), 'utf8')
    const headers = [
      ['Content-Type', 'application/json; charset=utf-8'],
      ['Content-Length', String(body.length)],
      ['Cache-Control', 'no-store'],
      ...extra,
    ]
    this.sendJson(ws, { t: 'res-start', id: rid, status, headers })
    if (body.length) this.sendBin(ws, rid, body)
    this.sendJson(ws, { t: 'res-end', id: rid })
  }

  sendHttpStatus(ws, rid, status, headers) {
    this.sendJson(ws, { t: 'res-start', id: rid, status, headers })
    this.sendJson(ws, { t: 'res-end', id: rid })
  }

  newLogin(cookies) {
    for (const [k, v] of this.logins) if (v.exp <= Date.now()) this.logins.delete(k)
    while (this.logins.size >= 16) this.logins.delete(this.logins.keys().next().value)
    const nonce = randomBytes(24).toString('base64url')
    this.logins.set(nonce, { cookies, exp: Date.now() + 120000 })
    return nonce
  }

  // 一次性登录跳转：浏览器用导航方式接收 Set-Cookie，兼容禁用 fetch cookie 的浏览器。
  handleConnect(ws, rid, st) {
    const q = String(st.msg.path).split('?')[1] || ''
    const nonce = new URLSearchParams(q).get('n') || ''
    const entry = nonce ? this.logins.get(nonce) : null
    if (!entry || entry.exp <= Date.now()) {
      this.sendHttpStatus(ws, rid, 401, [
        ['Content-Type', 'text/plain; charset=utf-8'],
        ['Content-Length', '0'],
        ['Cache-Control', 'no-store'],
      ])
      return
    }
    this.logins.delete(nonce)
    const headers = [
      ['Location', '/'],
      ['Cache-Control', 'no-store'],
      ['Content-Length', '0'],
    ]
    for (const c of entry.cookies) headers.push(['Set-Cookie', c])
    this.sendHttpStatus(ws, rid, 302, headers)
  }

  // 远控端先用本地口令把 DSH token 加密，经中继送到这里再解密登录。
  // 中继只看到密文，浏览器地址栏也不再出现 token。
  async handleLogin(ws, rid, st) {
    try {
      if (st.len > 8192) {
        this.sendHttpJson(ws, rid, 413, { ok: false, error: 'ticket_too_large' })
        return
      }
      if (!this.password) {
        this.sendHttpJson(ws, rid, 503, { ok: false, error: 'no_password' })
        return
      }
      if (!this.loginAllowed(st.msg.headers || {})) {
        this.sendHttpJson(ws, rid, 403, { ok: false, error: 'forbidden' })
        return
      }
      // 限速放在 Origin 校验之后：先拒掉不该来的人，再算代价昂贵的 scrypt
      if (!this.allowLoginAttempt()) {
        this.sendHttpJson(ws, rid, 429, { ok: false, error: 'rate_limited' })
        return
      }

      let ticket = ''
      try {
        ticket = JSON.parse(Buffer.concat(st.chunks).toString('utf8')).ticket
      } catch {}
      if (typeof ticket !== 'string' || !ticket) {
        this.sendHttpJson(ws, rid, 400, { ok: false, error: 'bad_ticket' })
        return
      }

      let token = ''
      try {
        // decrypt 是异步的（scrypt 在线程池里跑，且有并发上限），不再卡死 DSH 事件循环
        token = await this.cryptLimiter(() => decrypt(ticket, this.password))
      } catch {
        this.sendHttpJson(ws, rid, 400, { ok: false, error: 'bad_ticket' })
        return
      }
      if (!token || token.length > 4096) {
        this.sendHttpJson(ws, rid, 400, { ok: false, error: 'bad_ticket' })
        return
      }

      const port = await this.port()
      if (!port) {
        this.sendHttpJson(ws, rid, 503, { ok: false, error: 'web_server_not_ready' })
        return
      }

      // 浏览器 cookie 只能用 /?token= 换（version 1）；/connect 换的是 API cookie（version 2），首页不认。
      // 严格只认票据里的当前 token：DSH 重启后旧票据失效，由远控端重新取 token。
      const mint = async (tk) => {
        const r = await fetch('http://127.0.0.1:' + port + '/?token=' + encodeURIComponent(tk), { redirect: 'manual' })
        const raw = typeof r.headers.getSetCookie === 'function' ? r.headers.getSetCookie() : []
        return { status: r.status, cookies: raw.filter((c) => /^dsh-auth-[^=]+=/i.test(c)) }
      }

      this.log('登录: token 长度 ' + token.length + '，本机端口 ' + port)
      const { status: loginStatus, cookies } = await mint(token)
      this.log('登录: /?token -> ' + loginStatus + '，dsh-auth cookie ' + cookies.length + ' 条')
      if (!cookies.length) {
        this.sendHttpJson(ws, rid, 401, { ok: false, error: 'login_failed' })
        return
      }

      const probe = await fetch('http://127.0.0.1:' + port + '/', {
        headers: { cookie: cookies.map((c) => c.split(';', 1)[0]).join('; ') },
        redirect: 'manual',
      }).catch(() => null)
      this.log('登录自检: 用刚签发的 cookie 访问首页 -> ' + (probe ? probe.status : 'error'))
      if (!probe || probe.status !== 200) {
        this.sendHttpJson(ws, rid, 401, { ok: false, error: 'login_failed' })
        return
      }

      const nonce = this.newLogin(cookies)
      this.sendHttpJson(ws, rid, 200, { ok: true, loginPath: '__dsh-link/connect?n=' + nonce })
    } catch {
      this.sendHttpJson(ws, rid, 500, { ok: false, error: 'login_error' })
    }
  }

  async openLocalWs(ws, msg) {
    const sid = msg.sid
    const port = await this.port()
    if (!port) {
      this.sendJson(ws, { t: 'ws-open-err', sid, status: 502 })
      return
    }
    const headers = { Origin: 'http://127.0.0.1:' + port }
    const incoming = msg.headers || {}
    const cookie = incoming.cookie || incoming.Cookie
    if (cookie) headers.Cookie = cookie
    const client = new MiniWebSocket('ws://127.0.0.1:' + port + msg.path, { headers })
    let opened = false
    client.on('open', () => {
      opened = true
      this.wsClients.set(sid, client)
      this.sendJson(ws, { t: 'ws-open-ok', sid })
    })
    client.on('error', () => {
      if (!opened) this.sendJson(ws, { t: 'ws-open-err', sid, status: 502 })
    })
    client.on('close', () => {
      if (this.wsClients.get(sid) === client) {
        this.wsClients.delete(sid)
        this.sendJson(ws, { t: 'ws-close', sid })
      }
    })
    client.on('message', (data) => {
      if (typeof data === 'string') this.binFrame(ws, sid, 0x1, Buffer.from(data, 'utf8'))
      else this.binFrame(ws, sid, 0x2, data)
    })
    client.connect()
  }
}

function safeOrigin(urlString) {
  try {
    const u = new URL(urlString)
    return ((u.protocol === 'wss:' ? 'https:' : 'http:') + '//' + u.host).toLowerCase()
  } catch {
    return ''
  }
}

function intInRange(v, lo, hi, dflt) {
  const n = Number(v)
  if (!Number.isFinite(n)) return dflt
  const i = Math.floor(n)
  if (i < lo || i > hi) return dflt
  return i
}

// ============ 设置 ============
// 设置页是 DSH 原生设置分区（前端在 lib/client.js）。
// 读写 $DSH_HOME/dsh-link/settings.json；保存后重启 DSH 生效。
// 口令只应存在 settings.json（0600）；cordis.patch.yml 里的口令是部署模板，
// 明文躺在配置文件里、容易被提交进 git，见 apply() 里的告警。

const HOSTNAME_RE = /^[a-z][a-z0-9_-]{2,31}$/

function settingsFilePath(dshHome) {
  return path.join(hostDir(dshHome), 'settings.json')
}

function readSettingsFile(dshHome) {
  const obj = readJson(settingsFilePath(dshHome))
  return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : {}
}

function saveSettingsObject(dshHome, obj) {
  const file = settingsFilePath(dshHome)
  mkdirSyncSafe(path.dirname(file))
  fs.writeFileSync(file, JSON.stringify(obj, null, 2), { mode: 0o600 })
  try { fs.chmodSync(file, 0o600) } catch {}
}

function mergeSettingsFile(dshHome, patch) {
  const next = { ...readSettingsFile(dshHome), ...patch }
  for (const k of Object.keys(next)) {
    if (next[k] === undefined) delete next[k]
  }
  saveSettingsObject(dshHome, next)
  return next
}

function normalizeRelayUrlLocal(input) {
  let s = String(input || '').trim()
  if (!s) return ''
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s
  try {
    const u = new URL(s)
    if (!u.hostname) return ''
    u.search = ''
    u.hash = ''
    return (u.origin + u.pathname).replace(/\/+$/, '')
  } catch {
    return ''
  }
}

function clearSettingsBindCode(dshHome) {
  const cur = readSettingsFile(dshHome)
  if (!cur.bindCode) return false
  delete cur.bindCode
  saveSettingsObject(dshHome, cur)
  return true
}

/**
 * 探测中继可达性。
 *
 * 注意：/health 从安全加固版起**不再返回 onlineHosts**（那是个免费的主机数探测面，
 * 任何人都能看到你在用几台机器）。所以这里不能再读它，否则设置页永远显示 0。
 * 现在只报"可达/不可达"与中继版本——这两项对使用者才有意义。
 */
async function probeRelay(relayUrl) {
  try {
    const ctl = new AbortController()
    const timer = setTimeout(() => ctl.abort(), 3000)
    const r = await fetch(relayUrl + '/health', { signal: ctl.signal })
    clearTimeout(timer)
    const j = await r.json().catch(() => ({}))
    return { ok: r.ok, version: String(j.version || '') }
  } catch {
    return { ok: false, version: '' }
  }
}

/** 向中继拉口令策略；拉不到返回 null（调用方回退本地默认值） */
async function fetchPolicyFromRelay(relayUrl) {
  try {
    const ctl = new AbortController()
    const timer = setTimeout(() => ctl.abort(), 3000)
    const r = await fetch(relayUrl + '/api/v1/policy', { signal: ctl.signal })
    clearTimeout(timer)
    if (!r.ok) return null
    const j = await r.json().catch(() => null)
    if (!j || typeof j !== 'object' || j.ok === false) return null
    return j
  } catch {
    return null
  }
}

/**
 * 口令强度校验（设置保存前 + 首次注册前都走这里）。
 * 规则实现只有一份：crypto/dls1.js 的 checkPasswordStrength。
 * 策略优先用中继 /api/v1/policy；拿不到就用本地 config 默认值
 * （minPasswordLength / maxPasswordLength / requireMixedChars，部署者可改）。
 */
async function verifyPasswordStrength({ relayUrl, password, config, log }) {
  const localDefaults = {
    minPasswordLength: config.minPasswordLength,
    maxPasswordLength: config.maxPasswordLength,
    requireMixedChars: config.requireMixedChars,
  }
  let policy = relayUrl ? await fetchPolicyFromRelay(relayUrl) : null
  let fromRelay = Boolean(policy)
  if (!policy && relayUrl) {
    log('口令策略拉取失败（中继不可达），回退本地默认值：至少 ' +
        localDefaults.minPasswordLength + ' 位' +
        (localDefaults.requireMixedChars ? ' + 三类字符' : ''))
  }
  const check = checkPasswordStrength(password, policy || localDefaults)
  return { ...check, policy: policy || localDefaults, fromRelay }
}

function jsonResponse(status, payload) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  })
}

function createSettingsFetch({ dshHome, getConfig, log, getPasswordSource }) {
  return async (request) => {
    try {
      if (request.method === 'GET') {
        const live = getConfig()
        const saved = readSettingsFile(dshHome)
        const state = readJson(path.join(hostDir(dshHome), 'state.json')) || {}
        const relay = await probeRelay(live.relayUrl)
        return jsonResponse(200, {
          ok: true,
          settings: {
            relayUrl: live.relayUrl,
            username: live.username,
            hostLabel: live.hostLabel,
            dshPort: live.dshPort,
            tunnelEnabled: live.tunnelEnabled !== false,
            hasPassword: Boolean(live.password),
            // 'settings.json' = 正常；'cordis.patch.yml' = 口令明文躺在部署配置里，应当迁移
            passwordSource: getPasswordSource ? getPasswordSource() : (saved.password ? 'settings.json' : 'cordis.patch.yml'),
            allowedOrigins: Array.isArray(live.allowedOrigins) ? live.allowedOrigins : [],
            minPasswordLength: live.minPasswordLength,
            requireMixedChars: live.requireMixedChars !== false,
            bindCodeSaved: Boolean(saved.bindCode),
          },
          state: {
            registered: Boolean(state.secret),
            username: state.username || live.username,
            // 注册失败时设置页要能直接看到原因（原来只写日志，用户看不到）
            lastRegError: state.lastRegError || null,
          },
          relay,
        })
      }

      if (request.method === 'POST') {
        if (!/^application\/json\b/i.test(String(request.headers.get('content-type') || ''))) {
          return jsonResponse(415, { ok: false, error: '需要 application/json' })
        }
        const declared = Number(request.headers.get('content-length') || 0)
        if (Number.isFinite(declared) && declared > 64 * 1024) {
          return jsonResponse(413, { ok: false, error: '请求体过大' })
        }
        const raw = await request.text()
        if (raw.length > 64 * 1024) {
          return jsonResponse(413, { ok: false, error: '请求体过大' })
        }
        let body
        try { body = JSON.parse(raw) } catch { body = null }
        if (!body || typeof body !== 'object') {
          return jsonResponse(400, { ok: false, error: 'JSON 无效' })
        }

        const live = getConfig()
        const relayUrl = normalizeRelayUrlLocal(body.relayUrl)
        if (!relayUrl) {
          return jsonResponse(400, { ok: false, error: '中继地址无效' })
        }
        const username = String(body.username || '').trim().toLowerCase()
        if (!HOSTNAME_RE.test(username)) {
          return jsonResponse(400, { ok: false, error: '主机名需 3-32 位，小写字母开头' })
        }
        const dshPort = Number(body.dshPort)
        if (!Number.isInteger(dshPort) || dshPort < 1 || dshPort > 65535) {
          return jsonResponse(400, { ok: false, error: 'DSH 端口需在 1-65535 之间' })
        }
        const password = String(body.password || '')
        // P0：以前这里只查 password.length < 8，而真正的规则（12 位 + 三类）
        // 只在 ensureRegistered 里用，于是"设置页能存进去一个弱口令"。
        // 现在保存前就走同一份 checkPasswordStrength。
        if (password) {
          const verdict = await verifyPasswordStrength({ relayUrl, password, config: live, log })
          if (!verdict.ok) {
            return jsonResponse(400, { ok: false, error: verdict.error, passwordPolicy: 'enforced' })
          }
        }
        if (!password && !live.password) {
          return jsonResponse(400, { ok: false, error: '请填写连接密码' })
        }
        const hostLabel = String(body.hostLabel || '').trim().slice(0, 64)
        const patch = {
          relayUrl,
          username,
          hostLabel,
          dshPort,
          tunnelEnabled: body.tunnelEnabled !== false,
        }
        if (password) patch.password = password
        if (body.clearBindCode === true) patch.bindCode = undefined
        else {
          const bindCode = String(body.bindCode || '').trim()
          if (bindCode) patch.bindCode = bindCode
        }
        mergeSettingsFile(dshHome, patch)
        return jsonResponse(200, { ok: true, restart: true })
      }

      return jsonResponse(404, { ok: false, error: 'not_found' })
    } catch (e) {
      log('设置接口出错: ' + (e && e.message ? e.message : e))
      return jsonResponse(500, { ok: false, error: 'internal_error' })
    }
  }
}

// ============ 插件入口 ============
// 所有"该多严"的旋钮都在这里，部署者可以按环境改（默认值是安全默认）。
const DEFAULT_CONFIG = {
  enabled: true,
  relayUrl: 'https://relay.example.com/dsh-relay',
  username: '',
  password: '',
  hostLabel: '',
  dshPort: 3080,
  holdSeconds: 30,
  logDir: '',
  probeOnly: false,
  selftest: false,
  tunnelEnabled: true,
  tunnelUrl: '',
  bindCode: '',

  // ---- 口令强度（本地兜底；中继 /api/v1/policy 可达时以中继为准）----
  minPasswordLength: 12,
  maxPasswordLength: 128,
  requireMixedChars: true,

  // ---- 登录接口 Origin 白名单 ----
  // 默认空数组 = 只放行从 relayUrl（及 tunnelUrl）推出来的 origin。
  // 自定义域名/多域名部署时显式加，支持 "https://a.example" 与 "*.example.com" 通配。
  allowedOrigins: [],

  // ---- 隧道资源上限 ----
  maxInflight: DEFAULT_MAX_INFLIGHT,          // 同时在飞的转发请求数
  maxBodyBytes: DEFAULT_MAX_BODY_BYTES,       // 单请求体上限（同时也是 bodyLen 的校验上界）
  loginRatePerMinute: DEFAULT_LOGIN_RATE_PER_MINUTE, // 登录接口每分钟尝试上限，0 = 不限
  scryptConcurrency: DEFAULT_SCRYPT_CONCURRENCY,     // 并发 scrypt 上限（别把 libuv 线程池打满）
  tunnelReconnectMaxMs: DEFAULT_TUNNEL_RECONNECT_MAX_MS,
  tunnelHeartbeatMs: DEFAULT_TUNNEL_HEARTBEAT_MS,               // 隧道 ping 间隔
  tunnelHeartbeatTimeoutMs: DEFAULT_TUNNEL_HEARTBEAT_TIMEOUT_MS, // 多久没 pong 判定断线

  // ---- 口令来源 ----
  // ''/'auto'   = 自动判断（settings.json 优先，其次插件配置）
  // 'plugin-config' = 明确知道口令写在 cordis.patch.yml 里，启动时不再告警
  passwordSource: '',
}

const name = 'dsh-link'
const inject = ['connection']

function apply(ctx, userConfig) {
  const dshHome = process.env.DSH_HOME || ''
  const savedSettings = readSettingsFile(dshHome)
  const config = { ...DEFAULT_CONFIG, ...(userConfig || {}), ...savedSettings }
  const log = makePluginLogger(ctx, config)

  // 启动时探测一次运行时能力，写进日志。
  // 目的：DSH 版本差异会让 token 的获取方式失效，而原来的失败信息只有一句
  // "DSH 可能未启动"——完全无法定位。这里把关键服务的存在性与形状一次性记下来，
  // 排查时只看日志即可，不必再改代码重启。
  try {
    const probe = []
    for (const name of ['webServer', 'connection', 'httpServer', 'server']) {
      let v = null
      try { v = ctx.get?.(name) } catch (e) { probe.push(name + '=访问抛错'); continue }
      if (!v) { probe.push(name + '=无'); continue }
      const keys = []
      try { keys = Object.keys(v).slice(0, 8) } catch {}
      probe.push(name + '=有(' + typeof v + (keys.length ? ' keys:' + keys.join('/') : '') + ')')
    }
    const { port, out, tried } = tokenCandidates(ctx, config)
    log('启动探测: ' + probe.join(' ; '))
    log('启动探测: token 候选=' + (out.length ? (out.map((x) => x[0]).join(',')) : '无')
      + ' ; port=' + port + ' ; 失败原因=' + (tried.length ? tried.join(' ; ') : '无'))
  } catch (e) {
    log('启动探测异常: ' + (e.message || e))
  }

  // 口令来源判定（不迁移、不改写用户口令，只提示）
  const passwordInSettings = Object.prototype.hasOwnProperty.call(savedSettings, 'password') && savedSettings.password
  const passwordInPluginConfig = Boolean(userConfig && userConfig.password)
  const passwordSource = passwordInSettings
    ? 'settings.json'
    : (passwordInPluginConfig ? 'cordis.patch.yml' : 'none')
  const passwordSourceDeclared = String(config.passwordSource || 'auto').toLowerCase()

  if (passwordSource === 'cordis.patch.yml' && passwordSourceDeclared !== 'plugin-config') {
    const warn = [
      '!!! 安全提示：连接口令来自 cordis.patch.yml（插件配置），不是 settings.json。',
      '!!! 口令应只存 settings.json（$DSH_HOME/dsh-link/settings.json，权限 0600）。',
      '!!! cordis.patch.yml 是纯文本部署配置，极易被提交进 git / 随压缩包外发。',
      '!!! 处理：打开 DSH 设置 → dsh-link，重新保存一次（口令会写进 settings.json），',
      '!!!       然后从 cordis.patch.yml 删掉 password 行。',
      '!!! 本插件不会自动迁移或删除你的口令。若确实要长期如此，把 config.passwordSource 设为 "plugin-config" 静音本提示。',
    ]
    for (const line of warn) {
      log(line)
      // 同时打到 stderr：DSH 的 logger 可能被静音，这条提示必须肉眼可见
      try { console.warn('[dsh-link] ' + line) } catch {}
    }
  }

  const getPasswordSource = () => {
    const now = readSettingsFile(dshHome)
    if (now.password) return 'settings.json'
    if (userConfig && userConfig.password) return 'cordis.patch.yml'
    return 'none'
  }

  const getConfig = () => ({ ...config, ...readSettingsFile(dshHome) })
  try {
    const connection = ctx.connection ?? ctx.get?.('connection')
    if (!connection || !connection.fetch) throw new Error('connection.fetch 不可用')
    ctx.effect(() => connection.fetch.register({
      path: '/api/dsh-link/settings',
      methods: ['GET', 'POST'],
      requestBody: 'buffered',
      fetch: createSettingsFetch({ dshHome, getConfig, log, getPasswordSource }),
    }), 'dsh-link: settings route')
  } catch (e) {
    log('设置接口注册失败: ' + (e.message || e))
  }

  if (!config.enabled) { log('已禁用'); return }
  if (!config.username || !config.password) {
    log('缺少 username 或 password，不启动；请在 DSH 设置 → dsh-link 中填写')
    return
  }

  // 口令强度：启动时也用同一份规则做一次自检（不阻断，避免把在跑的主机踢下线）
  {
    const verdict = checkPasswordStrength(config.password, {
      minPasswordLength: config.minPasswordLength,
      maxPasswordLength: config.maxPasswordLength,
      requireMixedChars: config.requireMixedChars,
    })
    if (!verdict.ok) {
      log('!!! 当前连接口令不满足本地强度要求（' + verdict.error + '），远控端仍可用，但建议尽快更换。')
    }
  }

  let identity
  try {
    identity = loadOrCreateIdentity(dshHome, config.hostLabel)
  } catch (e) {
    log('生成主机身份失败: ' + e)
    return
  }

  const statePath = identity ? path.join(hostDir(dshHome), 'state.json') : ''
  const saved = readJson(statePath)
  let secret = saved && saved.username === config.username ? saved.secret : ''

  if (!secret) {
    log('尚未注册，正在向中继注册用户名 ' + config.username + ' …')
  }

  const relay = new RelayClient({
    baseUrl: config.relayUrl,
    username: config.username,
    secret: secret || 'pending',
    log,
  })

  const daemon = new LinkDaemon({
    relay,
    password: config.password,
    getToken: async () => getLocalDshToken(ctx, config, log),
    log,
    holdSeconds: config.holdSeconds,
  })

  let tunnel = null
  const startTunnel = () => {
    if (config.tunnelEnabled === false) { log('隧道已禁用'); return }
    if (!relay.secret || relay.secret === 'pending') return
    try {
      tunnel = new TunnelClient({
        url: tunnelUrlOf(config.relayUrl, config.tunnelUrl),
        username: config.username,
        secret: relay.secret,
        password: config.password,
        getPort: () => ctx.get?.('webServer')?.port ?? ctx.webServer?.port ?? null,
        log,
        allowedOrigins: config.allowedOrigins,
        maxInflight: config.maxInflight,
        maxBodyBytes: config.maxBodyBytes,
        loginRatePerMinute: config.loginRatePerMinute,
        scryptConcurrency: config.scryptConcurrency,
        reconnectMaxMs: config.tunnelReconnectMaxMs,
        heartbeatMs: config.tunnelHeartbeatMs,
        heartbeatTimeoutMs: config.tunnelHeartbeatTimeoutMs,
      })
      tunnel.start()
      log('隧道启动：' + tunnel.url)
      log('隧道策略：Origin 白名单 [' + tunnel.allowedOrigins.join(', ') + ']' +
          '，maxInflight=' + tunnel.maxInflight +
          '，maxBodyBytes=' + tunnel.maxBodyBytes +
          '，loginRate=' + tunnel.loginRatePerMinute + '/min')
    } catch (e) {
      log('隧道启动失败: ' + (e.message || e))
    }
  }

  /** 把注册失败写进 state.json，供设置页「状态」卡片显示（不再只写日志） */
  const saveRegError = (error, hint) => {
    if (!statePath) return
    const cur = readJson(statePath) || {}
    writeJson(statePath, {
      ...cur,
      username: config.username,
      lastRegError: { error: String(error || 'unknown'), hint: String(hint || ''), at: new Date().toISOString() },
    })
  }
  const clearRegError = () => {
    if (!statePath) return
    const cur = readJson(statePath)
    if (!cur || !cur.lastRegError) return
    delete cur.lastRegError
    writeJson(statePath, cur)
  }

  ;(async () => {
    // 启动时先自检凭据：换过中继 / 中继库重建后，盘上的 secret 可能已失效。
    // 不先探测的话，守护会一直 401，日志只重复"轮询失败: invalid_secret"，
    // 而设置页显示"已注册"，用户无从下手。
    if (secret) {
      try {
        const verdict = await relay.probeCredential()
        if (verdict === 'invalid') {
          log('凭据已失效（中继不认可现有 secret），清掉本地死凭据并按原主机名重新注册')
          if (statePath) writeJson(statePath, { username: config.username, secret: '', at: new Date().toISOString() })
          secret = ''
          relay.setAuth(config.username, 'pending')
        } else if (verdict === 'unknown') {
          // 网络问题不等于凭据失效：保留旧凭据，交给轮询守护重试
          log('凭据自检未能完成（中继不可达），保留现有凭据继续重试')
        }
      } catch (e) {
        log('凭据自检异常（保留现有凭据）: ' + (e.message || e))
      }
    }

    if (!secret) {
      const reg = await ensureRegistered({
        relay, password: config.password,
        username: config.username,
        label: config.hostLabel || identity.label,
        platform: process.platform,
        dshPort: config.dshPort,
      })
      if (!reg.ok) {
        const hint = reg.error === 'username_taken'
          ? '主机名已被这台中继上的其他主机占用：换一个用户名，或让管理员删掉中继上的旧记录'
          : reg.error === 'unreachable'
            ? '连不上中继：检查 relayUrl 与网络，恢复后重启 DSH 会重新注册'
            : (reg.error || 'unknown')
        log('注册失败: ' + reg.error + ' —— ' + hint)
        saveRegError(reg.error, hint)
        return
      }
      writeJson(statePath, { username: config.username, secret: reg.secret, at: new Date().toISOString() })
      relay.setAuth(config.username, reg.secret)
      secret = reg.secret
      clearRegError()
      log('注册成功，凭据已保存')
      if (!config.bindCode) {
        log('尚未绑定账号：请到远控端生成一次性接入码，填进设置里的 bindCode')
      }
    }
    if (config.bindCode) {
      const b = await relay.bindDevice(config.bindCode)
      if (b.ok) {
        const cleared = clearSettingsBindCode(dshHome)
        log(b.already ? '设备此前已绑定账号' : '设备已绑定到账号')
        if (cleared) log('已从设置文件清除接入码')
        else log('接入码仍在配置文件里，可手动删除 bindCode')
      } else {
        const hint = b.error === 'code_expired' || b.error === 'invalid_code'
          ? '接入码无效或过期，请到远控端重新生成'
          : b.error === 'host_already_bound' ? '该设备已绑定其他账号'
          : b.error === 'code_used' ? '接入码已被使用'
          : b.error === 'host_quota_exceeded' ? '账号设备数量已满'
          : (b.error || 'unreachable')
        log('绑定账号失败: ' + hint)
      }
    }
    if (config.probeOnly) {
      log('probeOnly：跳过轮询守护')
    } else {
      daemon.start()
      log('守护启动：轮询 ' + config.relayUrl)
    }
    startTunnel()
    if (config.selftest) runSelftest(ctx, config, log)
    if (config.selfPrompt) runSelfPrompt(ctx, config, log)
  })()

  ctx.on?.('dispose', () => {
    daemon.stop()
    tunnel?.stop()
  })
}

async function runSelftest(ctx, config, log) {
  for (let i = 0; i < 15; i++) {
    try {
      const token = await getLocalDshToken(ctx, config, log)
      if (token) {
        const ws = ctx.get?.('webServer') ?? ctx.webServer
        const port = ws?.port ?? config.dshPort
        log('自检: 拿到 token（长度 ' + token.length + '），webServer.port=' + (ws?.port ?? 'n/a'))
        try {
          const res = await fetch('http://127.0.0.1:' + port + '/?token=' + encodeURIComponent(token), { redirect: 'manual' })
          log('自检: 本地登录 status=' + res.status + '，端口 ' + port)
        } catch (e) {
          log('自检: 登录请求失败 ' + (e.message || e))
        }
        return
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 1000))
  }
  log('自检: 15 秒内未取到 token')
}

/** 同实例自测：用本机 token 登录，向指定会话发一条消息（验证是否还会 writer-held） */
async function runSelfPrompt(ctx, config, log) {
  const spec = typeof config.selfPrompt === 'string'
    ? { text: config.selfPrompt }
    : (config.selfPrompt || {})
  if (!spec.sessionId || !spec.text) {
    log('selfPrompt: 缺少 sessionId 或 text')
    return
  }

  let token = ''
  for (let i = 0; i < 20 && !token; i++) {
    try { token = await getLocalDshToken(ctx, config, log) } catch {}
    if (!token) await sleep(1000)
  }
  if (!token) { log('selfPrompt: 20 秒内未取到 token'); return }

  const port = ctx.get?.('webServer')?.port ?? ctx.webServer?.port ?? config.dshPort
  const base = 'http://127.0.0.1:' + port
  try {
    const login = await fetch(base + '/connect?token=' + encodeURIComponent(token) + '&interactions=none', { redirect: 'manual' })
    const raw = login.headers.getSetCookie?.() || []
    const cookie = raw.map((c) => c.split(';')[0]).filter((c) => c.startsWith('dsh-auth')).join('; ')
    log('selfPrompt: 登录 status=' + login.status + (cookie ? '（已取 cookie）' : '（无 cookie）'))
    if (!cookie) return

    const rpcId = crypto.randomUUID()
    const requestId = crypto.randomUUID()
    const method = 'session/prompt'
    const body = {
      type: 'client-request',
      rpcId,
      method,
      payload: {
        args: {
          request: {
            sessionId: spec.sessionId,
            requestId,
            mode: 'queue',
            content: [{ type: 'text', text: spec.text }],
          },
        },
      },
    }
    for (let attempt = 1; attempt <= 20; attempt++) {
      const res = await fetch(base + '/api/' + method, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: base, Cookie: cookie },
        body: JSON.stringify(body),
      })
      const reply = await res.json().catch(() => null)
      const result = reply?.result
      const code = result?.error?.code || ''
      log('selfPrompt: 第 ' + attempt + ' 次 POST status=' + res.status + ' result=' + JSON.stringify(result) +
        (result?.ok ? '（同实例写入成功）' : ''))
      if (result?.ok) return
      if (code !== 'gateway/service-unavailable') return
      await sleep(3000)
    }
    log('selfPrompt: 重试 20 次后 sessionController 仍不可用')
  } catch (e) {
    log('selfPrompt: 出错 ' + (e.message || e))
  }
}

function makePluginLogger(ctx, config) {
  return (m) => {
    const line = '[' + new Date().toISOString() + '] [dsh-link] ' + m
    try { ctx.logger?.info?.(line) } catch {}
    if (!config.logDir) return
    try {
      mkdirSyncSafe(config.logDir)
      appendFileSyncSafe(config.logDir + '/dsh-link.log', line + '\n')
    } catch {}
  }
}

/**
 * 枚举所有可能拿到本机 DSH token 的途径，按可信度排序。
 *
 * 为什么要枚举而不是只试一种：不同 DSH 版本里 token 的暴露方式变过好几次
 * （Connection.authenticatedUrl / WebServer.launchToken / browserAuth.launchToken），
 * 单一写法在某个版本上必然失效。tried 记录每种尝试的结果，供诊断日志用。
 */
function tokenCandidates(ctx, config) {
  const tried = []
  const out = []

  const safe = (fn, label) => {
    try { return fn() } catch (e) { tried.push(label + ' 访问抛错: ' + (e.message || e)); return null }
  }

  const ws = safe(() => ctx.get?.('webServer') ?? ctx.webServer ?? null, 'webServer')
  const port = (ws && ws.port) || config.dshPort
  const base = 'http://127.0.0.1:' + port + '/'

  const takeFromUrl = (u) => {
    if (!u) return ''
    try { return new URL(u).searchParams.get('token') || '' } catch { return '' }
  }

  // ① Connection.authenticatedUrl —— 官方用来拼"带 token 的浏览器地址"的方法
  const conns = []
  const c1 = safe(() => ctx.connection, 'ctx.connection')
  if (c1) conns.push(['ctx.connection', c1])
  const c2 = safe(() => ctx.get?.('connection'), 'ctx.get(connection)')
  if (c2 && c2 !== c1) conns.push(['ctx.get(connection)', c2])
  for (const [label, c] of conns) {
    if (typeof c.authenticatedUrl !== 'function') {
      tried.push(label + '.authenticatedUrl=' + typeof c.authenticatedUrl)
      continue
    }
    try {
      const t = takeFromUrl(c.authenticatedUrl(base))
      if (t) out.push(['connection:' + label, t])
      else tried.push(label + '.authenticatedUrl() 未带 token')
    } catch (e) {
      tried.push(label + '.authenticatedUrl() 抛错: ' + (e.message || e))
    }
  }
  if (!conns.length) tried.push('connection=不可用')

  // ② webServer 上的几种可能形状
  if (!ws) {
    tried.push('webServer=不可用')
  } else {
    if (typeof ws.launchToken === 'string') out.push(['webServer.launchToken', ws.launchToken])
    else tried.push('webServer.launchToken=' + typeof ws.launchToken)
    if (typeof ws.authenticatedUrl === 'function') {
      try {
        const t = takeFromUrl(ws.authenticatedUrl(base))
        if (t) out.push(['webServer.authenticatedUrl', t])
      } catch (e) {
        tried.push('webServer.authenticatedUrl() 抛错: ' + (e.message || e))
      }
    }
    const ba = ws.browserAuth
    if (ba && typeof ba.launchToken === 'string') out.push(['webServer.browserAuth.launchToken', ba.launchToken])
  }

  // ③ 环境变量兜底（桌面端一般不会设置）
  const envUrl = process.env.DSH_WEB_URL || ''
  if (envUrl) {
    const t = takeFromUrl(envUrl)
    if (t) out.push(['env.DSH_WEB_URL', t])
  } else {
    tried.push('DSH_WEB_URL=未设置')
  }

  return { port, out, tried }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms))
}

// 取 token 失败的诊断信息（节流，避免每个请求刷一条）。
// 原来失败只抛一句"DSH 可能未启动"，而真实原因有五六种（服务没注入、
// launchToken 被改名、connection 不可用、端口不对……），使用者无从下手。
let lastTokenDiag = 0
function diagnoseTokenFailure(ctx, config, port, log) {
  const now = Date.now()
  if (now - lastTokenDiag < 30000) return
  lastTokenDiag = now

  const { tried } = tokenCandidates(ctx, config)
  const parts = ['port=' + port]
  parts.push('DSH_HOME=' + (process.env.DSH_HOME || '未设置'))
  parts.push.apply(parts, tried)
  log('取 token 失败（DSH 可能未启动），上报中继 | ' + parts.join(' ; '))
}

// 守护轮询用的取 token：不做网络探测，按优先级取第一个。
// DSH 重启后 launch token 会变，所以这里不缓存。
async function getLocalDshToken(ctx, config, log) {
  try {
    const { out, port } = tokenCandidates(ctx, config)
    if (out.length) return out[0][1]
    try { diagnoseTokenFailure(ctx, config, port, log || (() => {})) } catch {}
    return ''
  } catch {
    return ''
  }
}

// ---- 落盘：目录 0700、文件 0600 ----
// Windows 上 POSIX mode 基本无效（NTFS ACL 才对），所以首次创建目录时提示一次 icacls。
let warnedPosixMode = false

function warnWindowsAclOnce(dir) {
  if (warnedPosixMode) return
  warnedPosixMode = true
  if (process.platform !== 'win32') return
  const target = dir || path.join(os.homedir(), '.dsh', 'dsh-link')
  try {
    console.warn(
      '[dsh-link] 注意：Windows 上 mode 0o600/0o700 基本不生效，NTFS ACL 才管用。' +
      '请执行：icacls "' + target + '" /inheritance:r /grant:r "%USERNAME%":(OI)(CI)F',
    )
  } catch {}
}

function mkdirSyncSafe(dir) {
  try {
    fsMod.mkdirSync(dir, { recursive: true, mode: 0o700 })
    try { fsMod.chmodSync(dir, 0o700) } catch {}
    warnWindowsAclOnce(dir)
  } catch {}
}

function appendFileSyncSafe(file, text) {
  try {
    fsMod.appendFileSync(file, text, { mode: 0o600 })
    try { fsMod.chmodSync(file, 0o600) } catch {}
  } catch {}
}

function readJson(p) {
  try { return JSON.parse(fsMod.readFileSync(p, 'utf8')) } catch { return null }
}

function writeJson(p, obj) {
  try {
    mkdirSyncSafe(path.dirname(p))
    fsMod.writeFileSync(p, JSON.stringify(obj, null, 2), { mode: 0o600 })
    try { fsMod.chmodSync(p, 0o600) } catch {}
  } catch {}
}

export {
  name, inject, apply, DEFAULT_CONFIG,
  MiniWebSocket, TunnelClient, tunnelUrlOf, originAllowedBy,
  RelayClient, LinkDaemon, ensureRegistered,
  // 供回归测试直接打到真实代码路径（设置接口 + 口令强度）：
  createSettingsFetch, verifyPasswordStrength, fetchPolicyFromRelay,
}
