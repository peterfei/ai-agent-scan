// scripts/audit-deps.js — 自描述模块: 依赖审计 + MCP 工具定义
import { readFileSync, readdirSync, statSync, existsSync } from 'fs'
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))

// ===== MCP 工具元数据 =====
export const name = 'audit_deps'
export const group = 'deps'
export const description = '扫描项目依赖中的已知 CVE 漏洞，查询 OSV 数据库'
export const schema = {
  type: 'object',
  properties: {
    path: { type: 'string', description: '项目路径，默认当前目录' }
  }
}

// ===== 引擎逻辑 =====

const OSV_API = 'https://api.osv.dev/v1/query'

/** 检测项目使用的包管理器并解析依赖 */
function detectManifests(projectPath) {
  const manifests = []
  const candidates = [
    { file: 'package.json', type: 'npm', parse: parseNpmDeps },
    { file: 'yarn.lock', type: 'yarn', parse: parseNpmDeps },
    { file: 'requirements.txt', type: 'pip', parse: parsePipDeps },
    { file: 'go.mod', type: 'go', parse: parseGoMod }
  ]
  for (const { file, type, parse } of candidates) {
    const fullPath = join(projectPath, file)
    if (existsSync(fullPath)) {
      try {
        manifests.push({ type, deps: parse(fullPath), file: fullPath })
      } catch {
        // 解析失败跳过
      }
    }
  }
  return manifests
}

function parseNpmDeps(filePath) {
  const content = JSON.parse(readFileSync(filePath, 'utf-8'))
  const deps = []
  const allDeps = { ...content.dependencies, ...content.devDependencies }
  for (const [name, version] of Object.entries(allDeps)) {
    deps.push({ name, version: version.replace(/^[\^~]/, '') })
  }
  return deps
}

function parsePipDeps(filePath) {
  const content = readFileSync(filePath, 'utf-8')
  return content.split('\n')
    .filter(line => line.trim() && !line.startsWith('#') && !line.startsWith('-'))
    .map(line => {
      const match = line.match(/^([a-zA-Z0-9_.-]+)\s*[=~>!<]+\s*([0-9.]+)/)
      return match ? { name: match[1], version: match[2] } : null
    })
    .filter(Boolean)
}

function parseGoMod(filePath) {
  const content = readFileSync(filePath, 'utf-8')
  const deps = []
  for (const line of content.split('\n')) {
    const match = line.match(/^\s+([a-zA-Z0-9./-]+)\s+v?([0-9]+\.[0-9]+\.[0-9]+)/)
    if (match) deps.push({ name: match[1], version: match[2] })
  }
  return deps
}

/** 查询 OSV API 获取 CVE 信息 */
async function queryOSV(name, version) {
  try {
    const response = await fetch(OSV_API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        package: { name, ecosystem: getEcosystem(name) },
        version
      })
    })
    if (!response.ok) return []
    const data = await response.json()
    return (data.vulns || []).map(vuln => ({
      cve: vuln.id,
      summary: vuln.summary || '',
      severity: parseSeverity(vuln),
      score: vuln.score || 0,
      fixedVersion: extractFixed(vuln),
      details: vuln.details || '',
      aliases: vuln.aliases || [],
      references: (vuln.references || []).map(r => r.url)
    }))
  } catch {
    return []
  }
}

function getEcosystem(name) {
  if (name.startsWith('@')) return 'npm'
  return 'npm' // 默认 npm，实际应按包管理器判断
}

function parseSeverity(vuln) {
  const sevMap = { CRITICAL: 'critical', HIGH: 'high', MEDIUM: 'medium', LOW: 'low' }
  const cvss = vuln.severity?.find(s => s.type === 'CVSS_V3')
  if (cvss?.score >= 9) return 'critical'
  if (cvss?.score >= 7) return 'high'
  if (cvss?.score >= 4) return 'medium'
  return 'low'
}

function extractFixed(vuln) {
  for (const affected of vuln.affected || []) {
    for (const range of affected.ranges || []) {
      for (const event of range.events || []) {
        if (event.fixed) return event.fixed
      }
    }
  }
  return ''
}

// ===== MCP Handler =====

export async function handler(args) {
  const projectPath = args.path || '.'
  const manifests = detectManifests(projectPath)
  const allResults = []

  for (const manifest of manifests) {
    for (const dep of manifest.deps) {
      const vulns = await queryOSV(dep.name, dep.version)
      if (vulns.length > 0) {
        allResults.push({
          package: dep.name,
          currentVersion: dep.version,
          vulns: vulns.map(v => ({
            cve: v.cve,
            severity: v.severity,
            summary: v.summary,
            fixedVersion: v.fixedVersion,
            references: v.references
          })),
          reachable: true // Phase 1: 标记为可达，后续可做调用链分析
        })
      }
    }
  }

  return {
    content: [{
      type: 'text',
      text: JSON.stringify({
        summary: {
          total: allResults.length,
          bySeverity: groupSeverity(allResults),
          actionable: allResults.filter(r => r.vulns.some(v => v.severity !== 'low')).length
        },
        dependencies: allResults
      }, null, 2)
    }]
  }
}

function groupSeverity(results) {
  const groups = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const r of results) {
    for (const v of r.vulns) {
      groups[v.severity] = (groups[v.severity] || 0) + 1
    }
  }
  return groups
}
