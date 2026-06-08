// test/mcp-server.test.js — MCP 自动发现注册测试
import { readdirSync } from 'fs'
import { join, dirname } from 'path'
import { fileURLToPath, pathToFileURL } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const SCRIPTS_DIR = join(__dirname, '..', 'scripts')

describe('MCP 自动发现注册', () => {
  test('mcp-server.js 应能导入并注册所有模块', async () => {
    // 模拟 mcp-server.js 的注册逻辑，排除非模块脚本
    const scriptFiles = readdirSync(SCRIPTS_DIR).filter(f => f.endsWith('.js') && f !== 'setup.js' && f !== 'postinstall.js')
    const registered = []

    for (const file of scriptFiles) {
      const mod = await import(pathToFileURL(join(SCRIPTS_DIR, file)))
      if (mod.name && mod.handler) {
        registered.push({ name: mod.name, file })
      }
    }

    expect(registered.length).toBe(scriptFiles.length)
    const names = registered.map(r => r.name)
    expect(names).toContain('scan_sast')
    expect(names).toContain('audit_deps')
    expect(names).toContain('check_secrets')
    expect(names).toContain('scan_all')
  })

  test('mcp-server.js 应跳过缺少 name 或 handler 的模块', async () => {
    // 使用 fixtures/modules/ 下的测试模块验证跳过逻辑
    const modulesDir = join(__dirname, 'fixtures', 'modules')
    const moduleFiles = readdirSync(modulesDir).filter(f => f.endsWith('.js'))
    const registered = []

    for (const file of moduleFiles) {
      const mod = await import(pathToFileURL(join(modulesDir, file)))
      if (mod.name && mod.handler) {
        registered.push({ name: mod.name, file })
      }
    }

    expect(registered.length).toBe(2) // 只有 valid-module 和 mixed-exports
    expect(registered.map(r => r.name)).toContain('valid_module')
    expect(registered.map(r => r.name)).toContain('mixed_exports')
  })

  test('所有注册的工具名应唯一', async () => {
    const scriptFiles = readdirSync(SCRIPTS_DIR).filter(f => f.endsWith('.js') && f !== 'setup.js' && f !== 'postinstall.js')
    const names = []

    for (const file of scriptFiles) {
      const mod = await import(pathToFileURL(join(SCRIPTS_DIR, file)))
      if (mod.name) names.push(mod.name)
    }

    expect(new Set(names).size).toBe(names.length)
  })
})
