// 缺少 name 导出 — mcp-server 应跳过
export const description = 'Missing name'
export const schema = { type: 'object', properties: {} }
export async function handler(args) {
  return { content: [{ type: 'text', text: '{}' }] }
}
