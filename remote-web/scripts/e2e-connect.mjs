// 远控端连接层端到端验证（Node 环境模拟浏览器）
import { readFileSync } from 'node:fs'
import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js'

const RELAY = process.env.DSH_LINK_RELAY || 'https://relay.example.com/dsh-relay'
const USERNAME = process.argv[2] || 'my-laptop'
const PASSWORD = process.argv[3] || process.env.DSH_TEST_PASSWORD || ''

let pass = 0, fail = 0
function ok(n) { pass++; console.log('  OK  ' + n) }
function bad(n, e) { fail++; console.log('  FAIL ' + n + ': ' + (e.message || e)) }
function assert(c, m) { if (!c) throw new Error(m || 'assert') }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

// 复刻 dls1.ts 的解密逻辑
function b64urlToBytes(text) {
  const norm = text.replace(/-/g, '+').replace(/_/g, '/')
  const pad = '='.repeat((4 - (norm.length % 4)) % 4)
  const bin = atob(norm + pad)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

async function decryptDls1(payload, password) {
  const dot = payload.indexOf('.')
  const blob = b64urlToBytes(payload.slice(dot + 1))
  const salt = blob.subarray(0, 16)
  const iv = blob.subarray(16, 28)
  const tag = blob.subarray(28, 44)
  const ct = blob.subarray(44)
  const rawKey = nobleScrypt(new TextEncoder().encode(password), salt, { N: 16384, r: 8, p: 1, dkLen: 32 })
  const key = await crypto.subtle.importKey('raw', new Uint8Array(rawKey).buffer, 'AES-GCM', false, ['decrypt'])
  const combined = new Uint8Array(ct.length + 16)
  combined.set(ct, 0)
  combined.set(tag, ct.length)
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(iv).buffer }, key, new Uint8Array(combined).buffer)
  return new TextDecoder().decode(plain)
}

async function main() {
  console.log('远控端连接层验证')
  console.log('  中继: ' + RELAY)
  console.log('  目标: ' + USERNAME)
  if (!PASSWORD) {
    console.error('缺少密码：请传参或设置 DSH_TEST_PASSWORD')
    process.exit(2)
  }
  console.log('')

  // 1. 主机列表
  let hosts
  try {
    const r = await fetch(RELAY + '/api/v1/hosts')
    const j = await r.json()
    assert(j.ok, '主机列表应成功')
    hosts = j.hosts
    const target = hosts.find((h) => h.username === USERNAME)
    assert(target, '应能找到目标主机 ' + USERNAME)
    ok('获取主机列表（' + hosts.length + ' 台在线）')
  } catch (e) { bad('主机列表', e); process.exit(1) }

  // 2. 发起请求
  let rid
  try {
    const r = await fetch(RELAY + '/api/v1/request', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: USERNAME, note: 'web-e2e' }),
    })
    const j = await r.json()
    assert(j.ok, '请求应成功：' + JSON.stringify(j))
    rid = j.requestId
    ok('发起请求 ' + rid)
  } catch (e) { bad('发起请求', e); process.exit(1) }

  // 3. 等待密文
  let encrypted = ''
  try {
    const deadline = Date.now() + 60000
    while (Date.now() < deadline) {
      await sleep(1200)
      const r = await fetch(RELAY + '/api/v1/result?requestId=' + encodeURIComponent(rid))
      const j = await r.json()
      if (j.status === 'done') { encrypted = j.encrypted; break }
      if (j.status === 'failed') throw new Error('被控端失败：' + j.error)
      if (j.status === 'timeout') throw new Error('超时')
    }
    assert(encrypted, '应收到密文')
    ok('收到密文（' + encrypted.length + ' 字符）')
  } catch (e) { bad('等待密文', e); process.exit(1) }

  // 4. 本地解密
  try {
    const token = await decryptDls1(encrypted, PASSWORD)
    assert(token && token.length > 10, 'token 应有效')
    ok('本地解密成功（token 长度 ' + token.length + '）')
    console.log('')
    console.log('  token: ' + token.slice(0, 24) + '…')
  } catch (e) { bad('本地解密', e) }

  // 5. 错误密码应失败
  try {
    let threw = false
    try { await decryptDls1(encrypted, 'Wrong-Password-1!') } catch { threw = true }
    assert(threw, '错误密码应解密失败')
    ok('错误密码无法解密')
  } catch (e) { bad('错误密码', e) }

  console.log('')
  console.log('结果: ' + pass + ' 通过, ' + fail + ' 失败')
  process.exit(fail === 0 ? 0 : 1)
}

main().catch((e) => { console.error(e); process.exit(1) })
