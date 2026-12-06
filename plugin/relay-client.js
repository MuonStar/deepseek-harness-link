// 中继客户端 v0.2：注册、轮询、应答。
// 认证头格式：Bearer <username>.<secret>
//
// 【单一实现】本文件是 RelayClient 的唯一实现，plugin/index.js 直接 import 它，
// 不再在 index.js 里内联一份副本 —— 否则 test-*.mjs 测到的只是"影子模块"，
// 测试全绿而线上那份没修（曾经就是这么漂移的）。

import https from 'node:https'
import http from 'node:http'

export class RelayClient {
  /**
   * @param {object} o
   * @param {string} o.baseUrl
   * @param {string} o.username
   * @param {string} o.secret
   * @param {(m: string) => void} [o.log]
   */
  constructor({ baseUrl, username, secret, log }) {
    this.baseUrl = String(baseUrl || '').replace(/\/+$/, '')
    this.username = username
    this.secret = secret
    this.auth = username + '.' + secret
    this.log = log || (() => {})
  }

  /** 注册/轮换后更新凭据 */
  setAuth(username, secret) {
    if (username !== undefined) this.username = username
    if (secret !== undefined) this.secret = secret
    this.auth = this.username + '.' + this.secret
  }

  /** 通用请求；返回 { status, body, raw }（永不 reject，网络错误以 status:0 体现） */
  async request(method, path, body, opts = {}) {
    const url = new URL(this.baseUrl + path)
    const isHttps = url.protocol === 'https:'
    const payload = body ? Buffer.from(JSON.stringify(body), 'utf8') : null
    const headers = {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + this.auth,
    }
    if (payload) headers['Content-Length'] = String(payload.length)

    const timeoutMs = opts.timeoutMs ?? 15000

    return await new Promise((resolve) => {
      const lib = isHttps ? https : http
      const req = lib.request({
        host: url.hostname,
        port: Number(url.port || (isHttps ? 443 : 80)),
        path: url.pathname + url.search,
        method,
        headers,
        timeout: timeoutMs,
      }, (res) => {
        let raw = ''
        res.setEncoding('utf8')
        res.on('data', (d) => { raw += d })
        res.on('end', () => {
          let json = null
          try { json = JSON.parse(raw) } catch {}
          resolve({ status: res.statusCode || 0, body: json, raw })
        })
      })
      req.on('error', (e) => resolve({ status: 0, body: null, raw: String(e) }))
      req.on('timeout', () => { req.destroy(); resolve({ status: 0, body: null, raw: 'timeout' }) })
      if (payload) req.write(payload)
      req.end()
    })
  }

  /** 注册（首次）；username 已被占用返回 error=username_taken */
  async register({ username, label, platform, dshPort }) {
    const r = await this.request('POST', '/api/v1/register', {
      username, label, platform, dshPort,
    })
    return r.body || { ok: false, error: 'unreachable' }
  }

  /** 拉取密码强度策略（失败返回 {}，调用方回退本地默认值） */
  async policy() {
    const r = await this.request('GET', '/api/v1/policy')
    return r.body || {}
  }

  /** 用一次性接入码把本设备绑到账号名下 */
  async bindDevice(code) {
    const r = await this.request('POST', '/api/v1/device/bind', { code })
    return r.body || { ok: false, error: 'unreachable' }
  }

  /** 凭据轮换：旧 secret 换新 secret */
  async rotate() {
    const r = await this.request('POST', '/api/v1/rotate', {})
    return r.body || { ok: false, error: 'unreachable' }
  }

  /**
   * 长轮询等待请求。
   * @param {string} since 只取此时间之后的请求（ISO 字符串，空=全部待处理）
   * @param {number} hold 挂起秒数
   * @param {number} [degraded] 1 = 本机 DSH 当前不可用，让中继据此回 host_degraded
   */
  async poll(since = '', hold = 30, degraded = 0) {
    const qs = new URLSearchParams({ username: this.username, hold: String(hold) })
    if (since) qs.set('since', since)
    if (degraded) qs.set('degraded', '1')
    const r = await this.request('GET', '/api/v1/poll?' + qs.toString(), null, { timeoutMs: (hold + 15) * 1000 })
    return r.body || { ok: false, error: 'unreachable', requests: [] }
  }

  /** 上报失败（如本机 DSH 未运行），避免远控端白白等到超时 */
  async reportFail(requestId, reason) {
    const r = await this.request('POST', '/api/v1/fail', { requestId, reason })
    return r.body || { ok: false, error: 'unreachable' }
  }

  /**
   * 探测本机 secret 是否仍被中继认可。
   *
   * 为什么用 `/api/v1/fail`：该端点只做 Bearer 校验 + 查 requestId，
   * 用一个不存在的 requestId 去打，只会得到三种结果之一，且没有副作用：
   *
   *   'ok'      凭据有效（服务端回 request_not_found，说明认证已过）
   *   'invalid' 凭据失效（401 invalid_secret：换过中继、中继库重建、主机会被删）
   *   'unknown' 网络不可达/超时/其它（**不能据此判定凭据失效**，否则断网就误删）
   *
   * @returns {Promise<'ok'|'invalid'|'unknown'>}
   */
  async probeCredential() {
    const r = await this.request('POST', '/api/v1/fail', {
      requestId: 'probe_' + Math.random().toString(36).slice(2, 10),
      reason: 'credential_probe',
    }, { timeoutMs: 8000 })
    if (r.status === 401) return 'invalid'
    if (r.status === 0) return 'unknown'
    if (r.body && r.body.error === 'invalid_secret') return 'invalid'
    // 任何已通过认证的响应（request_not_found / ok / 其它业务错误）都说明凭据有效
    if (r.status >= 200 && r.status < 500) return 'ok'
    return 'unknown'
  }

  /** 回传密文 */
  async respond(requestId, encrypted) {
    const r = await this.request('POST', '/api/v1/respond', { requestId, encrypted })
    return r.body || { ok: false, error: 'unreachable' }
  }
}
