// test/report.test.js — shared/report.js 通用函数测试
import { formatReport, mergeResults, groupBy, computeRiskScore, getRiskLevel } from '../shared/report.js'
import singleFindings from './fixtures/mock-report-data/single-finding.json'
import mixedFindings from './fixtures/mock-report-data/mixed-findings.json'
import emptyFindings from './fixtures/mock-report-data/empty-findings.json'

describe('groupBy()', () => {
  test('应按指定 key 正确分组', () => {
    const items = [{ k: 'a' }, { k: 'b' }, { k: 'a' }]
    const grouped = groupBy(items, 'k')
    expect(grouped.a).toBe(2)
    expect(grouped.b).toBe(1)
  })

  test('缺失 key 的项应归入 unknown', () => {
    const items = [{ k: 'a' }, { x: 'y' }]
    const grouped = groupBy(items, 'k')
    expect(grouped.a).toBe(1)
    expect(grouped.unknown).toBe(1)
  })

  test('空数组应返回空对象', () => {
    expect(groupBy([], 'k')).toEqual({})
  })
})

describe('computeRiskScore()', () => {
  test('空数组应返回 0', () => {
    expect(computeRiskScore([])).toBe(0)
  })

  test('高风险分数应 > 70', () => {
    const score = computeRiskScore([9.1, 8.6, 7.4])
    expect(score).toBeGreaterThanOrEqual(70)
  })

  test('低风险分数应 < 40', () => {
    const score = computeRiskScore([3.0, 2.5])
    expect(score).toBeLessThan(40)
  })
})

describe('getRiskLevel()', () => {
  test('>= 70 应为 high', () => expect(getRiskLevel(72)).toBe('high'))
  test('40-69 应为 medium', () => expect(getRiskLevel(50)).toBe('medium'))
  test('10-39 应为 low', () => expect(getRiskLevel(20)).toBe('low'))
  test('< 10 应为 none', () => expect(getRiskLevel(5)).toBe('none'))
})

describe('formatReport()', () => {
  test('单条 finding 应返回 total:1', () => {
    const report = formatReport(singleFindings)
    expect(report.summary.total).toBe(1)
    expect(report.findings).toHaveLength(1)
  })

  test('空 findings 应返回 total:0', () => {
    const report = formatReport(emptyFindings)
    expect(report.summary.total).toBe(0)
    expect(report.summary.bySeverity).toEqual({})
  })

  test('多条 findings 应按 severity 正确聚合', () => {
    const report = formatReport(mixedFindings)
    expect(report.summary.bySeverity.critical).toBe(1)
    expect(report.summary.bySeverity.high).toBe(2)
  })

  test('应正确抽取 OWASP 映射', () => {
    const report = formatReport(mixedFindings)
    expect(report.summary.owaspMap['A03:2021']).toBeDefined()
    expect(report.summary.owaspMap['A03:2021'].count).toBe(2)
    expect(report.summary.owaspMap['A10:2021'].count).toBe(1)
  })

  test('应正确抽取 CWE 映射', () => {
    const report = formatReport(mixedFindings)
    expect(report.summary.cweMap['CWE-89']).toBeDefined()
    expect(report.summary.cweMap['CWE-79']).toBeDefined()
    expect(report.summary.cweMap['CWE-918']).toBeDefined()
  })
})

describe('mergeResults()', () => {
  test('合并单模块结果应包含 categories', () => {
    const merged = mergeResults([
      { module: 'sast', data: formatReport(mixedFindings) }
    ])
    expect(merged.metadata.categories).toContain('sast')
    expect(merged.findings).toHaveLength(3)
  })

  test('合并多模块应扁平化所有 findings', () => {
    const merged = mergeResults([
      { module: 'sast', data: formatReport(singleFindings) },
      { module: 'secrets', data: formatReport(singleFindings) }
    ])
    expect(merged.findings).toHaveLength(2)
    expect(merged.metadata.categories).toEqual(['sast', 'secrets'])
  })

  test('空结果数组应优雅处理', () => {
    const merged = mergeResults([])
    expect(merged.summary.total).toBe(0)
    expect(merged.metadata.categories).toEqual([])
  })

  test('应正确计算合并后的风险评分', () => {
    const merged = mergeResults([
      { module: 'sast', data: formatReport(mixedFindings) }
    ])
    expect(merged.summary.riskScore).toBeGreaterThan(0)
    expect(merged.summary.riskLevel).toBeDefined()
  })
})
