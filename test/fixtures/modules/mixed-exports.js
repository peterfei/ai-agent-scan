// 有 name 和 handler 的合法模块
export const name = 'mixed_exports'
export const description = 'Mixed exports module'
export const schema = { type: 'object', properties: { path: { type: 'string' } } }
export async function handler(args) {
  return { content: [{ type: 'text', text: JSON.stringify({ findings: [{ id: 'test' }] }) }] }
}
