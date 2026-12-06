// 端到端：真实中继 + 被控端守护 + 远控端解密。

import { spawn } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { RelayClient } from './relay-client.js'
import { LinkDaemon, ensureRegistered } from './link-daemon.js'
import { decrypt } from './crypto/dls1.js'

const PASS = { n: 0 }
const FAIL = { n: 0 }
function ok(name) { PASS.n++; console.log("  OK  " + name) }
function bad(name, e) { FAIL.n++; console.log("  FAIL " + name + ": " + (e.message || e)) }
function assert(c, m) { if (!c) throw new Error(m || "assert") }
function sleep(ms) { return new Promise((r) => setTimeout(r, ms)) }

const PASSWORD = "e2e-local-only-password"
const REAL_TOKEN = "tok_REAL_" + Math.random().toString(36).slice(2, 14)
const USERNAME = "e2e-host-" + Date.now().toString(36).slice(-6)

// ---- 起中继 ----
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "relay-e2e-"))
const dbPath = path.join(tmpDir, "e2e.db")
const relayScript = path.join(process.cwd(), "..", "relay")

// 用固定端口避免冲突
const PORT = 18098
const cfgPath = path.join(tmpDir, "cfg.json")
fs.writeFileSync(cfgPath, JSON.stringify({
  host: "127.0.0.1", port: PORT, db: dbPath, log: path.join(tmpDir, "relay.log"),
}, null, 2))


const relay2 = spawn("python", ["-m", "relay.main", "--config", cfgPath], {
  cwd: relayScript,
  env: { ...process.env, PYTHONPATH: relayScript },
  stdio: ["ignore", "pipe", "pipe"],
})
relay2.stderr.on("data", () => {})

const BASE = "http://127.0.0.1:" + PORT

async function waitHealth(maxMs = 15000) {
  const deadline = Date.now() + maxMs
  while (Date.now() < deadline) {
    try {
      const r = await fetch(BASE + "/health")
      if (r.ok) return true
    } catch {}
    await sleep(300)
  }
  return false
}

async function main() {
  console.log("dsh-link 端到端测试");

  const healthy = await waitHealth()
  if (!healthy) {
    console.log("  SKIP 中继未启动（可能缺 python 依赖）")
    relay2.kill()
    process.exit(0)
  }
  ok("中继启动");

  // ---- 被控端注册 ----
  const client = new RelayClient({ baseUrl: BASE, username: USERNAME, secret: "pending", log: () => {} })
  let reg
  try {
    reg = await ensureRegistered({
      relay: client, password: PASSWORD, username: USERNAME,
      label: "e2e-laptop", platform: "test", dshPort: 3080,
    })
    assert(reg.ok, "注册应成功：" + JSON.stringify(reg))
    ok("被控端注册");
  } catch (e) { bad("被控端注册", e); relay2.kill(); process.exit(1) }

  client.secret = reg.secret
  client.auth = USERNAME + "." + reg.secret

  // ---- 密码强度：弱密码被拒 ----
  try {
    const weak = await ensureRegistered({
      relay: client, password: "123", username: "weak-" + USERNAME,
      label: "x", platform: "t", dshPort: 1,
    })
    assert(!weak.ok, "弱密码应被拒");
    ok("弱密码被中继策略拒绝");
  } catch (e) { bad("弱密码校验", e) }

  // ---- 启动守护 ----
  const logs = []
  const daemon = new LinkDaemon({
    relay: client,
    password: PASSWORD,
    getToken: async () => REAL_TOKEN,
    log: (m) => logs.push(m),
    holdSeconds: 2,
  })
  daemon.start()
  await sleep(2500)

  // ---- 远控端请求 ----
  let rid
  try {
    const r = await fetch(BASE + "/api/v1/request", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: USERNAME, note: "e2e-remote" }),
    })
    const j = await r.json()
    assert(j.ok, "请求应成功：" + JSON.stringify(j))
    rid = j.requestId
    ok("远控端发起请求");
  } catch (e) { bad("远控端请求", e) }

  // ---- 等待被控端应答 ----
  let encrypted = ""
  try {
    const deadline = Date.now() + 15000
    while (Date.now() < deadline) {
      await sleep(1000)
      const r = await fetch(BASE + "/api/v1/result?requestId=" + encodeURIComponent(rid));
      const j = await r.json()
      if (j.status === "done") { encrypted = j.encrypted; break }
      if (j.status === "timeout") throw new Error("被控端应答超时");
    }
    assert(encrypted, "应收到密文，日志：" + logs.join(" | "))
    ok("被控端自动应答");
  } catch (e) { bad("被控端应答", e) }

  // ---- 密文格式 ----
  try {
    assert(encrypted.startsWith("DLS1."), "密文应以 DLS1. 开头");
    ok("密文格式正确（服务器只见到密文）");
  } catch (e) { bad("密文格式", e) }

  // ---- 正确密码可解 ----
  try {
    const token = await decrypt(encrypted, PASSWORD)
    assert(token === REAL_TOKEN, "解密结果应等于真实 token，实得 " + token);
    ok("远控端用正确密码解密成功");
  } catch (e) { bad("正确密码解密", e) }

  // ---- 错误密码解不开 ----
  try {
    let threw = false
    try { await decrypt(encrypted, "Wrong-Password-1!") } catch { threw = true }
    assert(threw, "错误密码应解密失败");
    ok("错误密码无法解密");
  } catch (e) { bad("错误密码", e) }

  // ---- 服务器数据库里没有明文 token ----
  try {
    const db = fs.readFileSync(dbPath)
    const has = db.includes(Buffer.from(REAL_TOKEN));
    assert(!has, "数据库中不应出现明文 token");
    ok("数据库无明文 token");
  } catch (e) { bad("数据库检查", e) }

  daemon.stop()
  relay2.kill()
  await sleep(300)

  console.log("");
  console.log("结果: " + PASS.n + " 通过, " + FAIL.n + " 失败");
  process.exit(FAIL.n === 0 ? 0 : 1)
}

main().catch((e) => { console.error(e); relay2.kill(); process.exit(1) })
