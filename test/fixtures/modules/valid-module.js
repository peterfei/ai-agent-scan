export const name = 'valid_module'
export const description = 'Test module for auto-discovery'
export const schema = { type: 'object', properties: { path: { type: 'string' } } }
export async function handler(args) {
  return { content: [{ type: 'text', text: JSON.stringify({ findings: [] }) }] }
}
