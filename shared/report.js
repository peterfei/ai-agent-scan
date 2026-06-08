// shared/report.js — 通用报告聚合函数，与具体模块解耦

/**
 * 按指定 key 对数组进行分组计数
 * 缺失 key 的项归入 "unknown"
 */
export function groupBy(items, key) {
  const result = {}
  for (const item of items) {
    const k = item[key] || 'unknown'
    result[k] = (result[k] || 0) + 1
  }
  return result
}

/**
 * 从 findings 中抽取 OWASP 映射
 */
export function extractOwasp(findings) {
  const map = {}
  for (const f of findings) {
    if (f.owasp) {
      if (!map[f.owasp]) map[f.owasp] = { count: 0 }
      map[f.owasp].count++
    }
  }
  return map
}

/**
 * 从 findings 中抽取 CWE 映射
 */
export function extractCwe(findings) {
  const map = {}
  for (const f of findings) {
    if (f.cwe) {
      if (!map[f.cwe]) map[f.cwe] = { count: 0 }
      map[f.cwe].count++
    }
  }
  return map
}

/**
 * 计算 CVSS 风险评分 (0-100)
 * 基于 CVSS 分数的加权聚合
 */
export function computeRiskScore(cvssScores) {
  if (!cvssScores || cvssScores.length === 0) return 0
  // 取最高分 * 50 + 平均分 * 30 + 数量因子 * 20
  const max = Math.max(...cvssScores)
  const avg = cvssScores.reduce((a, b) => a + b, 0) / cvssScores.length
  const countFactor = Math.min(cvssScores.length / 10, 1)
  return Math.round(Math.min(max * 5 + avg * 3 + countFactor * 20, 100))
}

/**
 * 将 0-100 的风险评分映射为等级
 */
export function getRiskLevel(score) {
  if (score >= 70) return 'high'
  if (score >= 40) return 'medium'
  if (score >= 10) return 'low'
  return 'none'
}

/**
 * 格式化扫描结果为标准报告格式
 * @param {Array} findings - 原始发现列表
 * @returns {Object} { summary, findings }
 */
export function formatReport(findings) {
  return {
    summary: {
      total: findings.length,
      bySeverity: groupBy(findings, 'severity'),
      owaspMap: extractOwasp(findings),
      cweMap: extractCwe(findings),
      riskScore: computeRiskScore(findings.map(f => f.cvss).filter(Boolean)),
      riskLevel: getRiskLevel(computeRiskScore(findings.map(f => f.cvss).filter(Boolean)))
    },
    findings
  }
}

/**
 * 合并多个扫描模块的 report 结果
 * @param {Array} results - [{ module: string, data: report }, ...]
 * @returns {Object} 合并后的完整报告
 */
export function mergeResults(results) {
  const allFindings = results.flatMap(r => r.data.findings || [])
  return {
    metadata: {
      scanTime: new Date().toISOString(),
      categories: results.map(r => r.module)
    },
    summary: {
      total: allFindings.length,
      bySeverity: groupBy(allFindings, 'severity'),
      byCategory: groupBy(allFindings, 'category'),
      cweMap: extractCwe(allFindings),
      owaspMap: extractOwasp(allFindings),
      riskScore: computeRiskScore(allFindings.map(f => f.cvss).filter(Boolean)),
      riskLevel: getRiskLevel(computeRiskScore(allFindings.map(f => f.cvss).filter(Boolean)))
    },
    findings: allFindings
  }
}
