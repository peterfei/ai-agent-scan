// test/modules.test.js — 自描述模块契约测试
import { readdirSync } from 'fs'
import { join, dirname } from 'path'
import { fileURLToPath, pathToFileURL } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const SCRIPTS_DIR = join(__dirname, '..', 'scripts')
const moduleFiles = readdirSync(SCRIPTS_DIR).filter(f => f.endsWith('.js') && f !== 'setup.js' && f !== 'postinstall.js')

describe('自描述模块契约', () => {
  // 逐个模块加载
  const modules = moduleFiles.map(file => ({
    file,
    importFn: () => import(pathToFileURL(join(SCRIPTS_DIR, file)))
  }))

  test.each(modules)('$file: 必须导出 name, handler, schema', async ({ file, importFn }) => {
    const mod = await importFn()
    expect(mod.name).toBeDefined()
    expect(mod.handler).toBeDefined()
    expect(mod.schema).toBeDefined()
  })

  test.each(modules)('$file: name 必须匹配 /^[a-z][a-z_]+$/', async ({ file, importFn }) => {
    const mod = await importFn()
    expect(mod.name).toMatch(/^[a-z][a-z_]+$/)
  })

  test.each(modules)('$file: schema 必须有 type:"object" 和 properties', async ({ file, importFn }) => {
    const mod = await importFn()
    expect(mod.schema.type).toBe('object')
    expect(mod.schema.properties).toBeDefined()
    expect(typeof mod.schema.properties).toBe('object')
  })

  test.each(modules)('$file: handler 必须返回 MCP 标准响应格式', async ({ file, importFn }) => {
    const mod = await importFn()
    const response = await mod.handler({ path: join(__dirname, 'fixtures', 'edge', 'empty') })
    expect(response).toHaveProperty('content')
    expect(response.content[0]).toHaveProperty('type', 'text')
    expect(response.content[0]).toHaveProperty('text')
  })

  test('模块名不能重复', async () => {
    const names = []
    for (const { importFn } of modules) {
      const mod = await importFn()
      names.push(mod.name)
    }
    expect(new Set(names).size).toBe(names.length)
  })
})
