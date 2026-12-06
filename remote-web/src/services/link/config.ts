// 链接层（中继地址、票据、iframe 嵌入）的全部可调参数集中在这里。
// 请注意不要在别的文件里散落同类的魔法数。
//
// 设计原则与其他模块一致：**默认安全，但每一项都能改**。
//
// 覆盖方式有两条：
//   1) 改这里的 DEFAULTS 再重新构建（最简单，推荐）；
//   2) 部署时不重新构建：在 index.html 里**于主 bundle 之前**加载一个
//      独立的 config 脚本，例如
//        <script src="/remote/link-config.js"></script>
//        <script defer src="static/js/main.[hash].js"></script>
//      该文件内容为
//        window.__DSH_LINK_CONFIG__ = { frameSandbox: '...' }
//      注意：**不能用内联 <script>**——index.html 的 CSP 是 script-src 'self'，
//      内联脚本会被浏览器直接拦掉。必须是同源外链文件。
//
// 覆盖项按类型校验：类型与默认值不一致的键会被忽略（不会把 timeout 写成字符串）。

/** 默认中继地址；用户可在连接界面改，改后存 localStorage */
const DEFAULT_RELAY_URL = 'https://relay.example.com/dsh-relay'

export interface LinkConfig {
  /** 默认中继地址（连接界面可以改成别的，改后以 localStorage 为准） */
  relayUrl: string
  /** /ui 隧道的路径前缀，拼成 <origin><uiPathPrefix><host>/ */
  uiPathPrefix: string
  /** 相对 /ui/<host>/ 的登录接口，向被控端插件提交 DLS1 票据 */
  sessionPath: string
  /**
   * 续期 Cookie 用的请求路径（相对 /ui/<host>/）。
   *
   * 续期时发一个 credentials: 'include' 的同源 GET（带 ?t=<新票>）到这个路径，
   * relay 在门禁处校验票据后重新下发 Path 作用域的 dsh-link-ui Cookie，
   * 不重新导航可见 iframe，所以 DSH 前端里的会话状态不会丢。
   *
   * 默认用一个必然 404 的短路径：relay 在转发前就会下发 Cookie，
   * 而 404 的响应体很小，比重新拉一遍首页（几百 KB HTML）划算得多。
   * 换成一个真实存在的轻量接口也可以。
   */
  cookieRenewPath: string
  /**
   * 提前多久续票（占票据有效期的比例）。默认 0.7，即有效期 300s 的票
   * 在约 210s 时续一次，留出网络抖动余量。
   */
  ticketRenewFraction: number
  /** iframe 加载超时提示（毫秒）。超过这个时间还没 load 就提示可能已停止 */
  frameLoadTimeoutMs: number
  /**
   * iframe 的 sandbox 属性。
   *
   * 默认 ''（不启用），原因见 DshFrame.tsx 顶部的取舍说明：
   * 不给 allow-same-origin 的 sandbox 会把 iframe 变成不透明来源（opaque origin），
   * 被控端的 DSH Web UI 会立刻遇到 localStorage / IndexedDB 的 SecurityError，
   * 而且它发出的请求会变成"第三方"（Origin: null + 第三方 Cookie 规则），
   * 登录与 API 调用都会失败。想启用的话把这里改成 STRICT_FRAME_SANDBOX。
   */
  frameSandbox: string
  /** 站点图标 URL 的最大长度，超过就当没有图标（防止超长 data: / 巨型 URL） */
  maxSiteIconUrlLength: number
  /**
   * 是否允许 http:// 的本地中继（仅 localhost / 127.0.0.1 / [::1]）。
   * 默认允许，方便本机调试；生产部署可以置 false 强制全站 https。
   */
  allowInsecureLocalRelay: boolean
}

/**
 * 完整的 iframe sandbox 权限集：允许脚本、表单、弹窗、下载、模态框，
 * **故意不给 allow-same-origin**——给了就等于没加 sandbox（同源页面本就能互访）。
 * 见 DshFrame.tsx 顶部的取舍说明后再决定是否启用。
 */
export const STRICT_FRAME_SANDBOX =
  'allow-scripts allow-forms allow-popups allow-downloads allow-modals'

const DEFAULTS: LinkConfig = {
  relayUrl: DEFAULT_RELAY_URL,
  uiPathPrefix: '/ui/',
  sessionPath: '__dsh-link/session',
  cookieRenewPath: '__dsh-link/ping',
  ticketRenewFraction: 0.7,
  frameLoadTimeoutMs: 15000,
  frameSandbox: '',
  maxSiteIconUrlLength: 2048,
  allowInsecureLocalRelay: true,
}

/** 读取部署者在 index.html 里注入的覆盖项；类型不符的项直接忽略 */
function readOverrides(): Partial<LinkConfig> {
  let raw: unknown
  try {
    raw = (globalThis as Record<string, unknown>).__DSH_LINK_CONFIG__
  } catch {
    return {}
  }
  if (!raw || typeof raw !== 'object') {
    return {}
  }
  const src = raw as Record<string, unknown>
  const out: Partial<LinkConfig> = {}
  for (const key of Object.keys(DEFAULTS) as (keyof LinkConfig)[]) {
    const value = src[key]
    // 每项的类型都与默认值一致才接受（例如 frameLoadTimeoutMs 必须是数字）
    if (typeof value === 'undefined' || typeof value !== typeof DEFAULTS[key]) {
      continue
    }
    ;(out as Record<string, unknown>)[key] = value
  }
  return out
}

/** 运行时配置：默认值 + window.__DSH_LINK_CONFIG__ 覆盖 */
export const linkConfig: LinkConfig = { ...DEFAULTS, ...readOverrides() }