// 跨平台构建：先清 dist，再调 rspack。
import { rmSync } from 'node:fs'
import { spawnSync } from 'node:child_process'

rmSync('dist', { recursive: true, force: true })

const r = spawnSync('npx', ['rspack', 'build', '-c', 'rspack.config.ts'], {
  stdio: 'inherit',
  shell: process.platform === 'win32',
  env: { ...process.env, NODE_ENV: 'production' },
})
process.exit(r.status ?? 1)
