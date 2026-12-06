import { TunnelClient } from "./index.js"

let pass = 0, fail = 0
const queue = []
function t(name, fn) { queue.push([name, fn]) }
function assert(c, m) { if (!c) throw new Error(m || "assert") }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function makeClient(opts = {}) {
  return new TunnelClient({
    url: "wss://relay.example.test/dsh-tunnel",
    username: "u",
    secret: "s",
    getPort: () => 1,
    log: () => {},
    ...opts,
  })
}

function makeFakeWs() {
  return {
    closed: false,
    pings: 0,
    frames: [],
    sendFrame(op) {
      if (this.closed) return false
      this.frames.push(op)
      if (op === 0x9) this.pings++
      return true
    },
    close() { this.closed = true },
  }
}

t("连上后会周期性发 WebSocket ping", async () => {
  const c = makeClient({ heartbeatMs: 1000, heartbeatTimeoutMs: 60000 })
  const ws = makeFakeWs()
  c.ws = ws
  c.startHeartbeat(ws)
  await sleep(1250)
  c.stopHeartbeat()
  assert(ws.pings >= 1, "应至少发出 1 个 ping，实际 " + ws.pings)
})

t("超过超时时间没 pong 会主动关闭连接", async () => {
  const c = makeClient({ heartbeatMs: 1000, heartbeatTimeoutMs: 2000 })
  const ws = makeFakeWs()
  c.ws = ws
  c.startHeartbeat(ws)
  c.sawPong = true
  c.lastPongAt = Date.now() - 5000   // 已超过 2000ms 的超时阈值
  await sleep(1250)
  c.stopHeartbeat()
  assert(ws.closed === true, "应主动关闭连接以触发外层重连")
})

t("从没收到 pong 时不误杀（兼容不回 pong 的旧中继）", async () => {
  const c = makeClient({ heartbeatMs: 1000, heartbeatTimeoutMs: 2000 })
  const ws = makeFakeWs()
  c.ws = ws
  c.startHeartbeat(ws)
  c.lastPongAt = Date.now() - 100000  // 时间很旧，但 sawPong 仍是 false
  await sleep(1250)
  c.stopHeartbeat()
  assert(ws.closed === false, "没见过 pong 时不应关闭连接")
  assert(ws.pings >= 1, "ping 仍应照常发送以保住 NAT 映射")
})

t("stopHeartbeat 之后不再发 ping", async () => {
  const c = makeClient({ heartbeatMs: 1000 })
  const ws = makeFakeWs()
  c.ws = ws
  c.startHeartbeat(ws)
  c.stopHeartbeat()
  const n = ws.pings
  await sleep(1250)
  assert(ws.pings === n, "停止后不应再发 ping，实际多了 " + (ws.pings - n))
})

t("重连退避上限已收紧到 10s", () => {
  const c = makeClient()
  assert(c.reconnectMaxMs === 10000, "默认 reconnectMaxMs 应为 10000，实际 " + c.reconnectMaxMs)
})

t("心跳默认值合理", () => {
  const c = makeClient()
  assert(c.heartbeatMs === 25000, "默认 heartbeatMs 应为 25000，实际 " + c.heartbeatMs)
  assert(c.heartbeatTimeoutMs === 75000, "默认 heartbeatTimeoutMs 应为 75000，实际 " + c.heartbeatTimeoutMs)
})

;(async () => {
  for (const [name, fn] of queue) {
    try { await fn(); pass++; console.log("  OK  " + name) }
    catch (e) { fail++; console.log("  FAIL " + name + ": " + e.message) }
  }
  console.log(`\n结果: ${pass} 通过, ${fail} 失败`)
  process.exit(fail === 0 ? 0 : 1)
})()
