// DLS1 加解密测试：往返、错密码、篡改、跨语言一致性。
//
// 注意：deriveKey/encrypt/decrypt 全是 async（scrypt 走线程池，不再阻塞事件循环），
// 所以这里所有用例都 await。DLS1 字节格式（salt|iv|tag|ct，base64url）没有变化。

import crypto from "node:crypto"
import { encrypt, decrypt, checkPasswordStrength, deriveKey, VERSION, SALT_LEN, IV_LEN, TAG_LEN } from "./crypto/dls1.js"

let pass = 0, fail = 0
const tests = []
let pendingGroup = null
function group(title) { pendingGroup = title }
function t(name, fn) { tests.push([name, fn, pendingGroup]); pendingGroup = null }
async function assert(c, m) { if (!c) throw new Error(m || "assert") }
async function reject(fn, m) {
  try { await fn() } catch { return }
  throw new Error("应当抛错但没抛：" + m)
}

const PW = "test-only-password-2026!"
const TOKEN = "tok_abcdefghijklmnop_1234567890"

group("DLS1 加解密")
t("往返一致", async () => {
  const enc = await encrypt(TOKEN, PW)
  await assert(enc.startsWith(VERSION + "."), "应以 DLS1. 开头")
  const dec = await decrypt(enc, PW)
  await assert(dec === TOKEN, "解密应还原明文")
})

t("每次加密结果不同（随机 salt/iv）", async () => {
  const a = await encrypt(TOKEN, PW)
  const b = await encrypt(TOKEN, PW)
  await assert(a !== b, "两次密文应不同")
  await assert(await decrypt(a, PW) === TOKEN && await decrypt(b, PW) === TOKEN, "两者都应能解开")
})

t("字节格式不变：DLS1.<base64url(salt|iv|tag|ct)>", async () => {
  const enc = await encrypt(TOKEN, PW)
  const blob = Buffer.from(enc.slice(VERSION.length + 1), "base64url")
  await assert(blob.length === SALT_LEN + IV_LEN + TAG_LEN + Buffer.byteLength(TOKEN, "utf8"),
    "载荷长度应为 salt+iv+tag+ct，实际 " + blob.length)
  // base64url 必须无填充、无 +/，跨端 decode 才稳
  await assert(!/[+/=]/.test(enc.slice(VERSION.length + 1)), "应为无填充 base64url")
})

t("密码错误则解密失败", async () => {
  const enc = await encrypt(TOKEN, PW)
  await reject(() => decrypt(enc, "Wrong-Password-1!"), "错误密码")
})

t("密文被篡改则解密失败", async () => {
  const enc = await encrypt(TOKEN, PW)
  const parts = enc.split(".")
  const blob = Buffer.from(parts[1], "base64url")
  blob[blob.length - 1] ^= 0xff   // 翻转最后 1 字节
  const tampered = parts[0] + "." + blob.toString("base64url")
  await reject(() => decrypt(tampered, PW), "篡改")
})

t("版本前缀不符则拒绝", async () => {
  const enc = await encrypt(TOKEN, PW)
  const wrong = "DLS9." + enc.split(".")[1]
  await reject(() => decrypt(wrong, PW), "版本")
})

t("空密文/畸形输入被拒", async () => {
  await reject(() => decrypt("", PW), "空")
  await reject(() => decrypt("DLS1", PW), "无点")
  await reject(() => decrypt("DLS1.", PW), "空载荷")
})

t("长文本（10KB）可正常往返", async () => {
  const big = "x".repeat(10240)
  const enc = await encrypt(big, PW)
  await assert(await decrypt(enc, PW) === big, "长文本应还原")
})

t("Unicode 与换行保留", async () => {
  const text = "令牌：中文\n换行\t制表 🔐"
  const enc = await encrypt(text, PW)
  await assert(await decrypt(enc, PW) === text, "Unicode 应完整保留")
})

t("密文是单行字符串（无换行）", async () => {
  const enc = await encrypt(TOKEN, PW)
  await assert(!enc.includes("\n"), "不应含换行，方便复制粘贴")
})

t("并发解密不互相干扰（异步派生）", async () => {
  const list = await Promise.all([1, 2, 3, 4, 5].map((i) => encrypt("t" + i, PW)))
  const out = await Promise.all(list.map((e) => decrypt(e, PW)))
  await assert(out.join(",") === "t1,t2,t3,t4,t5", "并发结果应正确：" + out.join(","))
})

// 防跨端不兼容的锚点：固定 salt/iv 下，输出必须逐字节稳定。
// 黄金值由同一算法的实现生成；口令换成测试常量后重新生成过一次（算法与格式没有变）。
// 谁再动 DLS1 格式（字段顺序、长度、base64url 变体、scrypt 参数），这条会立刻红。
t("黄金向量：固定 salt/iv 下密文逐字节稳定", async () => {
  const GOLDEN = "DLS1.ABEiM0RVZneImaq7zN3u_6Gyw9Tl9gcYKTpLXJowl3r06enbOZiUe7HWzNA4x4Fwz-PJCfTEaecY-MVI81rgSF40algOPRzoM8BN"
  const fixedSalt = Buffer.from("00112233445566778899aabbccddeeff", "hex")
  const fixedIv = Buffer.from("a1b2c3d4e5f60718293a4b5c", "hex")
  await assert(fixedSalt.length === SALT_LEN, "测试向量的 salt 必须是 " + SALT_LEN + " 字节")
  await assert(fixedIv.length === IV_LEN, "测试向量的 iv 必须是 " + IV_LEN + " 字节（hex 要 24 个字符）")
  const realRandom = crypto.randomBytes
  crypto.randomBytes = (n) => {
    if (n === SALT_LEN) return Buffer.from(fixedSalt)
    if (n === IV_LEN) return Buffer.from(fixedIv)
    return realRandom.call(crypto, n)
  }
  let blob
  try { blob = await encrypt(TOKEN, PW) } finally { crypto.randomBytes = realRandom }
  await assert(blob === GOLDEN, "密文与改前不一致！\n  实得: " + blob + "\n  期望: " + GOLDEN)
  await assert(await decrypt(GOLDEN, PW) === TOKEN, "黄金密文应能解回明文")
})

group("密码强度校验")
t("过短被拒", async () => {
  const r = checkPasswordStrength("abc123", {})
  await assert(!r.ok, "6 位应被拒")
})
t("够长但字符单一被拒", async () => {
  const r = checkPasswordStrength("aaaaaaaaaaaaaa", {})
  await assert(!r.ok, "纯小写应被拒")
})
t("强密码通过", async () => {
  const r = checkPasswordStrength(PW, {})
  await assert(r.ok, "应通过：" + r.error)
})
t("可由策略放宽", async () => {
  const r = checkPasswordStrength("aaaaaaaaaaaa", { minPasswordLength: 8, requireMixedChars: false })
  await assert(r.ok, "放宽策略应通过")
})
t("接受中继下发的 camelCase 策略", async () => {
  const strict = checkPasswordStrength("Short-1a", { minPasswordLength: 12, requireMixedChars: true })
  await assert(!strict.ok, "中继策略应生效")
  const relaxed = checkPasswordStrength("Short-1a", { minPasswordLength: 8, requireMixedChars: false })
  await assert(relaxed.ok, "放宽的中继策略应生效")
})

;(async () => {
  let lastGroup = null
  for (const [name, fn, g] of tests) {
    if (g && g !== lastGroup) { console.log("\n" + g); lastGroup = g }
    const started = Date.now()
    try {
      await fn()
      pass++
      console.log("  OK  " + name + " (" + (Date.now() - started) + "ms)")
    } catch (e) {
      fail++
      console.log("  FAIL " + name + ": " + (e && e.message ? e.message : e))
    }
  }

  console.log("\n结果: " + pass + " 通过, " + fail + " 失败")

  // 输出一个供 Python 侧校验的测试向量
  if (process.argv.includes("--emit")) {
    const salt = Buffer.from("0123456789abcdef", "utf8")
    const key = await deriveKey("test-password-123", salt)
    console.log("\n测试向量（给 Python 用）:")
    console.log("  password = test-password-123")
    console.log("  salt(hex) = " + salt.toString("hex"))
    console.log("  key (hex) = " + key.toString("hex"))
  }

  process.exit(fail === 0 ? 0 : 1)
})()
