# 来源与许可（Attribution & License）

本目录（`remote-web`）是 **deepseek-ai/chat-demo** 的 fork，
经改造后作为 dsh-link 的远控端 Web。

| 项 | 内容 |
|---|---|
| 原始项目 | https://github.com/deepseek-ai/chat-demo |
| 原始版本 | v0.1.4（commit `cdf9617`） |
| 原始许可证 | **MIT**，`Copyright (c) 2026 DeepSeek` |
| 许可证文件 | 同目录 [`LICENSE`](./LICENSE)（按 MIT 要求完整保留，勿删） |

---

## 代码归属：哪些是原创，哪些来自上游

本项目在移除聊天功能后，`src/` 下 **24 个源文件**的归属如下。
统计口径：与上游 `cdf9617` 逐文件比对（`git show cdf9617:<path>`）。

### 完全原创（13 个文件，约 1,819 行）

远控功能全部是新增代码，不含上游内容：

| 路径 | 行数 | 作用 |
|---|---|---|
| `src/components/link/AccountScreen.tsx` | 186 | 账号登录 / 邀请码注册 |
| `src/components/link/AccountScreen.module.css` | 92 | |
| `src/components/link/LinkScreen.tsx` | 308 | 设备列表、接入码生成、连接口令输入 |
| `src/components/link/LinkScreen.module.css` | 200 | |
| `src/components/link/DshFrame.tsx` | 282 | 票据换 cookie + iframe 嵌入被控端 DSH |
| `src/components/link/DshFrame.module.css` | 56 | |
| `src/services/link/account.ts` | 222 | 账号会话、设备码、UI 票据换取 |
| `src/services/link/connect.ts` | 199 | 中继地址规范化、请求/取密文流程 |
| `src/services/link/dls1.ts` | 124 | 浏览器端 DLS1（scrypt + AES-GCM） |
| `src/services/link/config.ts` | 106 | 运行时配置与覆盖项 |
| `src/services/link/session.ts` | 44 | 票据会话存储 |
| `src/utils/error.ts` | 10 | `unknown` → 可读错误消息 |

### 改写自上游（4 个文件）

| 路径 | 改动 |
|---|---|
| `src/app/App.tsx` | 从"聊天应用外壳"改为三屏远控流程（登录 → 选设备 → iframe）；删除全部聊天分支与相关 hooks |
| `src/main.tsx` | 移除无条件 `ensureKatex()`（远控不用 KaTeX） |
| `src/index.html` | 重写 CSP（收紧 `img-src`，去掉 `media-src`/`worker-src`）；标题改为「DSH 远程控制」 |
| `src/services/settings.ts` | 移除 API Key 的 `localStorage` 持久化、位置、朗读音色、思考/搜索开关；只保留 `locale` 与 `themePreference` |

### 上游原样保留（7 个文件，约 524 行）

这些是仍在使用的通用基础设施，**未作修改**：

| 路径 | 行数 | 作用 |
|---|---|---|
| `src/app/theme.css` | 229 | 明暗主题变量（`--bg`/`--fg`/自定义属性） |
| `src/components/base/Button.module.css` | 81 | |
| `src/app/App.module.css` | 61 | |
| `src/app/theme.ts` | 60 | 主题跟随系统 / 手动切换 |
| `src/app/global.css` | 47 | |
| `src/utils/clipboard.ts` | 26 | 复制接入码（`navigator.clipboard` + 回退） |
| `src/components/base/Button.tsx` | 20 | 三屏界面共用按钮 |

> 这 7 个文件属于 MIT 意义上的 "substantial portions"，
> 因此 **`LICENSE` 必须保留**。若将来把它们全部重写，
> 才可以把许可换成项目自己的。

### 已删除的上游代码（不影响现有归属）

原 chat-demo 的聊天栈已整体移除（约 78 个文件 / 347 KB 源码）：

`components/{session,messages,chatInput,sider,search,markdown,settings,files}`、
`services/{chat,speech,markdown,api}`、`i18n`、以及未使用的
`components/base/{Modal,Select,Tooltip,IconButton,Menu,icons}`。

删除原因：远控形态下这些代码不可达（`App.tsx` 的三屏 `return` 之后的分支永远走不到），
但会被静态 import 打进主包。删除后主包 **504 KB → 177 KB**。

---

## 与上游的关系

**不再跟随上游。**

远控端只需要三屏外壳，与 chat-demo"聊天演示"的产品方向已经分叉。
继续同步上游会把聊天栈重新带回来，因此本目录按独立 fork 维护，
不合并上游更新，也不向上游回贡。

若将来想要一份"通用聊天外壳"，建议另起仓库、以 `chat-demo` 为起点，
而不是从这个目录反向剥离。

---

## 上游 README 的处理

上游的 `README.md` / `README.zh-CN.md` 已删除——它们描述的是
"基于 DeepSeek API 的静态聊天示例"，与当前产品不符，留着会误导。
来源与许可信息统一收敛到本文件。
