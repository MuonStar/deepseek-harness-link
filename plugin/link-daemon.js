// 被控端守护逻辑：轮询中继 → 加密 token → 应答。
//
// 【单一实现】plugin/index.js 直接 import 本文件，不再内联副本。
// 之前 index.js 内联了一份"更全"的守护（带 degraded/reportFail/lastTokenOk），
// 而 test-*.mjs 测的是本文件（缺这些），于是测试跑绿、线上那份才是被修过的那份。

import { encrypt, checkPasswordStrength } from './crypto/dls1.js'

export class LinkDaemon {
  /**
   * @param {object} o
   * @param {RelayClient} o.relay
   * @param {string} o.password        本地密码（绝不外传）
   * @param {() => Promise<string>} o.getToken  取本机 DSH token
   * @param {(m: string) => void} o.log
   * @param {number} [o.holdSeconds]
   */
  constructor({ relay, password, getToken, log, holdSeconds = 30 }) {
    this.relay = relay
    this.password = password
    this.getToken = getToken
    this.log = log || (() => {})
    this.holdSeconds = holdSeconds
    this.stopped = false
    this.lastSeen = ''
    this.stats = { answered: 0, failed: 0, polls: 0 }
    /** 上次取 token 是否成功；用于向中继报告 degraded */
    this.lastTokenOk = null
  }

  start() {
    this.stopped = false
    this.loop()
  }

  stop() {
    this.stopped = true
  }

  async loop() {
    while (!this.stopped) {
      try {
        // 轮询前先探一次本机可用性，把 degraded 一并上报，远控端不必干等到超时
        let degraded = 0
        try {
          const probe = await this.getToken()
          degraded = probe ? 0 : 1
          this.lastTokenOk = Boolean(probe)
        } catch {
          degraded = 1
          this.lastTokenOk = false
        }

        const res = await this.relay.poll(this.lastSeen, this.holdSeconds, degraded)
        this.stats.polls += 1

        if (!res.ok) {
          if (res.error !== 'unreachable') this.log('轮询失败: ' + (res.error || 'unknown'))
          await sleep(3000)
          continue
        }

        const items = res.requests || []
        if (items.length === 0) continue

        for (const item of items) {
          await this.handleOne(item)
          if (item.at > this.lastSeen) this.lastSeen = item.at
        }
      } catch (e) {
        this.log('轮询异常: ' + e)
        await sleep(3000)
      }
    }
  }

  /** 处理单个请求：取 token → 加密 → 回传 */
  async handleOne(item) {
    const rid = item.requestId
    this.log('收到请求 ' + rid + '（来自 ' + (item.from || '未知') + '）')
    try {
      const token = await this.getToken()
      if (!token) {
        this.log('取 token 失败（DSH 可能未启动），上报中继')
        this.stats.failed += 1
        this.lastTokenOk = false
        try {
          await this.relay.reportFail(rid, 'token_unavailable')
        } catch (e) {
          this.log('上报失败也失败了: ' + (e.message || e))
        }
        return
      }
      // encrypt 是异步的（scrypt 走线程池），不会阻塞 DSH 事件循环
      const envelope = await encrypt(token, this.password)
      const res = await this.relay.respond(rid, envelope)
      if (res.ok) {
        this.stats.answered += 1
        this.log('已应答 ' + rid + '（密文 ' + envelope.length + ' 字符）')
      } else {
        this.stats.failed += 1
        this.log('应答失败 ' + rid + ': ' + res.error)
      }
    } catch (e) {
      this.stats.failed += 1
      this.log('处理 ' + rid + ' 出错: ' + (e.message || e))
    }
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms))
}

/**
 * 首次启动：拉策略、校验密码强度、注册。
 * 口令强度规则单点在 crypto/dls1.js 的 checkPasswordStrength，这里不复制一份。
 * @returns {Promise<{ok: boolean, secret?: string, error?: string, policy?: any}>}
 */
export async function ensureRegistered({ relay, password, username, label, platform, dshPort }) {
  const policy = await relay.policy()
  const check = checkPasswordStrength(password, policy)
  if (!check.ok) return { ok: false, error: check.error, policy }

  const reg = await relay.register({ username, label, platform, dshPort })
  if (reg.ok) return { ok: true, secret: reg.secret, policy }
  if (reg.error === 'username_taken') return { ok: false, error: 'username_taken', policy }
  return { ok: false, error: reg.error || 'unreachable', policy }
}
