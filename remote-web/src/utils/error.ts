/** TypeScript 严格模式下 catch 变量是 unknown；这里统一取可读消息。 */
export function errorMessage(e: unknown, fallback: string): string {
  if (e instanceof Error && e.message) {
    return e.message
  }
  if (typeof e === 'string' && e) {
    return e
  }
  return fallback
}
