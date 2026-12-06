// 验证浏览器端 scrypt 与 Node 侧派生一致
import { scryptSync, createHash } from 'node:crypto'
import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js'

const salt = Buffer.from('0123456789abcdef', 'utf8')
const password = 'test-password-123'

// Node 原生
const nodeKey = scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 })
console.log('Node  :', nodeKey.toString('hex'))

// noble（浏览器同款）
const nobleKey = nobleScrypt(Buffer.from(password, 'utf8'), new Uint8Array(salt), { N: 16384, r: 8, p: 1, dkLen: 32 })
console.log('noble :', Buffer.from(nobleKey).toString('hex'))

// 期望值（Python 侧已验证）
const expect = '612a09201c4e317c8f09eff3033f3b8c38210a73c025fe24b5a32a45fd36f893'
console.log('期望  :', expect)
console.log('')
console.log('Node  一致:', nodeKey.toString('hex') === expect)
console.log('noble 一致:', Buffer.from(nobleKey).toString('hex') === expect)
process.exit(Buffer.from(nobleKey).toString('hex') === expect ? 0 : 1)
