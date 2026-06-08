// test/scanner.test.js — SAST 引擎 + 规则验证
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const FIXTURES_DIR = join(__dirname, 'fixtures')

// 测试辅助函数: 扫描单个文件
async function scanFixture(fixturePath, ruleFilter) {
  const { handler } = await import('../scripts/sast.js')
  const response = await handler({ path: join(FIXTURES_DIR, fixturePath), rules: ruleFilter })
  return JSON.parse(response.content[0].text)
}

// 规则参数化测试数据
const RULE_TESTS = [
  { rule: 'AI-SQL-001', name: 'SQL 注入', vuln: 'vuln/javascript/sql-injection.js' },
  { rule: 'AI-XSS-001', name: '反射型 XSS', vuln: 'vuln/javascript/xss.js' },
  { rule: 'AI-SSRF-001', name: 'SSRF', vuln: 'vuln/javascript/ssrf.js' },
  { rule: 'AI-CMD-001', name: '命令注入', vuln: 'vuln/javascript/command-injection.js' },
  { rule: 'AI-IDOR-001', name: '越权访问', vuln: 'vuln/javascript/idor.js' },
]

describe('SAST 规则引擎', () => {
  test.each(RULE_TESTS)('$name ($rule): 应检测出漏洞样本中的问题', async ({ rule, vuln }) => {
    const result = await scanFixture(vuln, [rule])
    expect(result.findings.some(f => f.ruleId === rule)).toBe(true)
  })

  test('SQL 注入: 安全样本不应误报', async () => {
    const result = await scanFixture('secure/sql-injection.js', ['AI-SQL-001'])
    expect(result.findings.filter(f => f.ruleId === 'AI-SQL-001')).toHaveLength(0)
  })

  test('Python 样本: 应检测 SQL 注入', async () => {
    const result = await scanFixture('vuln/python/sql-injection.py', ['AI-SQL-001'])
    expect(result.findings.some(f => f.ruleId === 'AI-SQL-001')).toBe(true)
  })
})

describe('SAST 引擎边界场景', () => {
  test('空目录应返回空 findings', async () => {
    const result = await scanFixture('edge/empty')
    expect(result.findings).toHaveLength(0)
    expect(result.summary.total).toBe(0)
  })

  test('语法错误的文件应被跳过不崩溃', async () => {
    const result = await scanFixture('edge', ['AI-SQL-001'])
    // 不应崩溃，malformed.js 被跳过
    expect(result).toHaveProperty('summary')
  })

  test('不存在的路径应返回空 findings', async () => {
    const result = await scanFixture('/nonexistent/path')
    expect(result.findings).toHaveLength(0)
  })

  test('指定不存在的规则应返回空', async () => {
    const result = await scanFixture('vuln/javascript/sql-injection.js', ['AI-NONEXIST'])
    expect(result.findings).toHaveLength(0)
  })
})
