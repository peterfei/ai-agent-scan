// test/scan-all.test.js — 元编程编排测试
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))

describe('scan-all 元编程', () => {
  let mod

  beforeAll(async () => {
    mod = await import('../scripts/scan-all.js')
  })

  test('应自动发现除自身外的所有 scripts/*.js', () => {
    const found = mod.listModules()
    expect(found).not.toContain('scan-all')
    expect(found).toContain('sast')
    expect(found).toContain('audit-deps')
    expect(found).toContain('check-secrets')
  })

  test('schema 的 skip 选项应包含所有模块名', () => {
    const skipEnum = mod.schema.properties.skip?.items?.enum
    expect(skipEnum).toContain('sast')
    expect(skipEnum).toContain('audit-deps')
    expect(skipEnum).toContain('check-secrets')
    expect(skipEnum).not.toContain('scan-all')
  })

  test('description 应自动包含所有模块名', () => {
    expect(mod.description).toContain('sast')
    expect(mod.description).toContain('audit-deps')
    expect(mod.description).toContain('check-secrets')
  })

  test('空 skip 应运行所有模块', async () => {
    const response = await mod.handler({ path: join(__dirname, 'fixtures', 'edge', 'empty') })
    const data = JSON.parse(response.content[0].text)
    expect(data.metadata.categories.length).toBeGreaterThanOrEqual(3)
    expect(data.metadata.categories).toContain('sast')
    expect(data.metadata.categories).toContain('audit-deps')
    expect(data.metadata.categories).toContain('check-secrets')
  })

  test('skip 参数应过滤指定模块', async () => {
    const response = await mod.handler({
      path: join(__dirname, 'fixtures', 'edge', 'empty'),
      skip: ['check-secrets']
    })
    const data = JSON.parse(response.content[0].text)
    expect(data.metadata.categories).not.toContain('check-secrets')
    expect(data.metadata.categories).toContain('sast')
  })

  test('不存在的 skip 模块名应被忽略', async () => {
    const response = await mod.handler({
      path: join(__dirname, 'fixtures', 'edge', 'empty'),
      skip: ['non-existent-module']
    })
    const data = JSON.parse(response.content[0].text)
    expect(data.metadata.categories.length).toBeGreaterThanOrEqual(3)
  })

  test('应返回合并后的风险评分', async () => {
    const response = await mod.handler({
      path: join(__dirname, 'fixtures', 'vuln', 'javascript')
    })
    const data = JSON.parse(response.content[0].text)
    expect(data.summary).toHaveProperty('riskScore')
    expect(data.summary).toHaveProperty('riskLevel')
    expect(data.summary).toHaveProperty('byCategory')
  })
})
