// 主机身份：首次启动生成 hostKey，持久化到 $DSH_HOME/dsh-link/host.json（600）。
//
// 【hostKey 到底是什么】它是本机的"设备级秘密"：32 字节 CSPRNG，不出网、不参与
// DLS1 派生，目前**也不参与任何鉴权**（鉴权走中继下发的 username.secret）。
// 之所以保留生成、不删：
//   1. 向后兼容 —— 已部署主机的 host.json 里就有它，删字段会引起无谓的迁移；
//   2. 它是未来"票据绑定设备"的锚点：hostId 是 hostKey 的 sha256 前缀，
//      可以在票据里带上 hostId，让中继校验"这张票据确实发给这台设备"，
//      而不只是靠 relay 侧签的会话。落地时用 getHostId() 取，不要自己再算一遍。
// 结论：hostKey 是"预置的、当前未启用的凭据种子"，按秘密对待（0600），别写进日志。

import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import os from 'node:os'

export function hostDir(dshHome) {
  const base = dshHome || path.join(os.homedir(), '.dsh')
  return path.join(base, 'dsh-link')
}

/** hostId = sha256(hostKey) 的 base64url 前 16 字符；票据绑定设备时用它 */
export function deriveHostId(hostKey) {
  return crypto.createHash('sha256').update(String(hostKey || '')).digest('base64url').slice(0, 16)
}

/**
 * 读取或创建主机身份。
 * @returns {{hostId: string, hostKey: string, createdAt: string, label: string}}
 */
export function loadOrCreateIdentity(dshHome, defaultLabel) {
  const dir = hostDir(dshHome)
  const file = path.join(dir, 'host.json')
  try {
    const raw = fs.readFileSync(file, 'utf8')
    const obj = JSON.parse(raw)
    if (obj && obj.hostId && obj.hostKey) return obj
  } catch {}

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  try { fs.chmodSync(dir, 0o700) } catch {}
  const hostKey = crypto.randomBytes(32).toString('base64url')
  const hostId = deriveHostId(hostKey)
  const record = {
    hostId,
    hostKey,
    label: defaultLabel || os.hostname(),
    createdAt: new Date().toISOString(),
  }
  fs.writeFileSync(file, JSON.stringify(record, null, 2), { mode: 0o600 })
  try { fs.chmodSync(file, 0o600) } catch {}
  return record
}

export function saveIdentity(dshHome, record) {
  const dir = hostDir(dshHome)
  const file = path.join(dir, 'host.json')
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 })
  try { fs.chmodSync(dir, 0o700) } catch {}
  fs.writeFileSync(file, JSON.stringify(record, null, 2), { mode: 0o600 })
  try { fs.chmodSync(file, 0o600) } catch {}
}

/**
 * 取本机 hostId，供票据绑定使用（不暴露 hostKey）。
 * 身份文件读不到时返回 ''，调用方按"无设备绑定"降级。
 * @param {string} [dshHome]
 * @returns {string}
 */
export function getHostId(dshHome) {
  try {
    const rec = loadOrCreateIdentity(dshHome)
    return rec && rec.hostId ? rec.hostId : ''
  } catch {
    return ''
  }
}
