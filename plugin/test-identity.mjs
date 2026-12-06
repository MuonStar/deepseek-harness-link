import { loadOrCreateIdentity, saveIdentity, hostDir } from "./identity.js"
import fs from "node:fs"
import crypto from "node:crypto"
import os from "node:os"
import path from "node:path"

let pass = 0, fail = 0
function t(name, fn) { try { fn(); pass++; console.log("  OK  " + name) } catch (e) { fail++; console.log("  FAIL " + name + ": " + e.message) } }
function assert(c, m) { if (!c) throw new Error(m || "assert") }

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "dshid-"))

t("首次生成身份", () => {
  const id = loadOrCreateIdentity(tmp, "testlaptop")
  assert(id.hostId.length === 16, "hostId 长度应为 16，实际 " + id.hostId.length)
  assert(id.hostKey.length >= 40, "hostKey 应足够长")
  assert(id.label === "testlaptop")
  globalThis.__id = id
})

t("二次读取保持一致", () => {
  const again = loadOrCreateIdentity(tmp)
  assert(again.hostId === globalThis.__id.hostId, "hostId 应不变")
  assert(again.hostKey === globalThis.__id.hostKey, "hostKey 应不变")
})

t("文件权限 600", () => {
  const f = path.join(hostDir(tmp), "host.json")
  const st = fs.statSync(f)
  if (process.platform !== "win32") assert((st.mode & 0o777) === 0o600, "权限应为 600")
})

t("改标签后持久化", () => {
  const id = { ...globalThis.__id, label: "newname" }
  saveIdentity(tmp, id)
  const again = loadOrCreateIdentity(tmp)
  assert(again.label === "newname", "标签应更新")
})

t("hostId 是 hostKey 的哈希前缀", () => {
  const expect = crypto.createHash("sha256").update(globalThis.__id.hostKey).digest("base64url").slice(0, 16)
  assert(globalThis.__id.hostId === expect, "hostId 应从 hostKey 推导")
})

console.log(`\n结果: ${pass} 通过, ${fail} 失败`)
process.exit(fail === 0 ? 0 : 1)