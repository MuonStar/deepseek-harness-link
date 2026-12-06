import { create } from 'zustand'

export type Locale = 'zh-CN' | 'en-US'

/** 主题偏好；默认跟随系统 */
export type ThemePreference = 'light' | 'dark' | 'system'

/**
 * 远控端本机设置，只存"远控外壳真正会用到的"字段。
 *
 * 历史：这里原本是聊天原型的设置面板，还存着 API Key、位置、朗读音色、
 * 深度思考/联网搜索开关等。远控端（AccountScreen → LinkScreen → DshFrame）
 * 只渲染客服端的三屏外壳，上面那些字段没有被任何代码读取，还把整条
 * 模型/语音/位置链路拖进主包，所以一并删掉。
 *
 * **API Key 一旦不再需要就不要再写进 localStorage**：远控端不带任何模型
 * 凭据，被控端的 DSH 用自己的凭据，所以这里只保留语言与主题两个字段。
 */
type Settings = {
  locale: Locale
  themePreference: ThemePreference
}

const KEYS = {
  locale: 'chat-demo:locale',
  themePreference: 'chat-demo:theme-preference',
} as const

const read = (key: string) => {
  try {
    return localStorage.getItem(key)
  } catch {
    return null
  }
}

const write = (key: string, value: string | null) => {
  try {
    if (value === null) {
      localStorage.removeItem(key)
    } else {
      localStorage.setItem(key, value)
    }
  } catch {
    // 存储不可用时只在内存中生效
  }
}

/** 界面语言未保存过时跟随浏览器语言 */
const isChineseBrowser = (): boolean =>
  (typeof navigator === 'undefined' ? 'zh' : navigator.language).toLowerCase().startsWith('zh')

const initialLocale = (): Locale => {
  const saved = read(KEYS.locale)
  if (saved === 'zh-CN' || saved === 'en-US') {
    return saved
  }
  return isChineseBrowser() ? 'zh-CN' : 'en-US'
}

/** 未保存过时跟随系统 */
const initialThemePreference = (): ThemePreference => {
  const saved = read(KEYS.themePreference)
  return saved === 'light' || saved === 'dark' ? saved : 'system'
}

export const useSettings = create<Settings>(() => ({
  locale: initialLocale(),
  themePreference: initialThemePreference(),
}))

export const setLocale = (locale: Locale) => {
  write(KEYS.locale, locale)
  useSettings.setState({ locale })
}

export const setThemePreference = (themePreference: ThemePreference) => {
  write(KEYS.themePreference, themePreference)
  useSettings.setState({ themePreference })
}
