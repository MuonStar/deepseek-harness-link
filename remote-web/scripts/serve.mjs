// 本地预览服务器
import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { extname, join } from 'node:path'

const ROOT = 'dist'
const PORT = Number(process.env.PORT || 8091)
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
}

createServer(async (req, res) => {
  const url = (req.url || '/').split('?')[0]
  const path = url === '/' ? '/index.html' : url
  try {
    const data = await readFile(join(ROOT, path))
    res.writeHead(200, { 'Content-Type': TYPES[extname(path)] || 'application/octet-stream' })
    res.end(data)
  } catch {
    try {
      const html = await readFile(join(ROOT, 'index.html'))
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' })
      res.end(html)
    } catch {
      res.writeHead(404)
      res.end('not found')
    }
  }
}).listen(PORT, '127.0.0.1', () => {
  console.log('serving http://127.0.0.1:' + PORT)
})
