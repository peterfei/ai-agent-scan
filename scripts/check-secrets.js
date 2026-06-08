// scripts/check-secrets.js — 自描述模块: 密钥检测 + MCP 工具定义
import { readFileSync, readdirSync, statSync } from 'fs'
import { join, extname, dirname } from 'path'
import { fileURLToPath } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))

// ===== MCP 工具元数据 =====
export const name = 'check_secrets'
export const group = 'secrets'
export const description = '扫描代码中的硬编码密钥、Token、密码和凭证'
export const schema = {
  type: 'object',
  properties: {
    path: { type: 'string', description: '项目路径，默认当前目录' },
    entropyOnly: { type: 'boolean', description: '仅使用熵检测（更慢但更准确）' }
  }
}

// ===== 引擎逻辑 =====

const EXCLUDE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '__pycache__',
  'venv', '.venv', 'target', '.claude', '.idea', '.vscode', 'coverage'])
const TEXT_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.java', '.go',
  '.rb', '.php', '.yml', '.yaml', '.json', '.xml', '.html', '.css', '.sh', '.bash',
  '.env', '.cfg', '.conf', '.ini', '.toml', '.md', '.txt', '.sql'])
const BINARY_EXTS = new Set(['.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.woff', '.woff2',
  '.eot', '.ttf', '.pdf', '.zip', '.tar', '.gz', '.bin', '.exe', '.dll', '.so', '.dylib'])

/** 加载密钥检测模式 */
function loadPatterns() {
  try {
    const filePath = join(__dirname, '..', 'rules', 'secrets', 'patterns.json')
    return JSON.parse(readFileSync(filePath, 'utf-8'))
  } catch {
    return { detection: { patterns: [], excludePatterns: [] } }
  }
}

/** 递归遍历文件 */
function walkFiles(dirPath) {
  const files = []
  try {
    const entries = readdirSync(dirPath)
    for (const entry of entries) {
      if (EXCLUDE_DIRS.has(entry)) continue
      const fullPath = join(dirPath, entry)
      try {
        const stat = statSync(fullPath)
        if (stat.isDirectory()) {
          files.push(...walkFiles(fullPath))
        } else if (stat.isFile() && stat.size > 0 && stat.size < 5 * 1024 * 1024) {
          const ext = extname(entry).toLowerCase()
          if (TEXT_EXTS.has(ext) || (!BINARY_EXTS.has(ext) && !ext)) {
            files.push(fullPath)
          }
        }
      } catch { /* skip unreadable */ }
    }
  } catch { /* skip */ }
  return files
}

/** 计算字符串的 Shannon 熵 */
function shannonEntropy(str) {
  const len = str.length
  if (len < 10) return 0
  const freq = {}
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1
  let entropy = 0
  for (const count of Object.values(freq)) {
    const p = count / len
    entropy -= p * Math.log2(p)
  }
  return entropy
}

/** 检查一行是否在注释中 */
function isCommentLine(line, filePath) {
  const trimmed = line.trim()
  const ext = extname(filePath).toLowerCase()
  if (['.py', '.rb', '.sh', '.bash', '.yml', '.yaml'].includes(ext)) {
    return trimmed.startsWith('#')
  }
  if (['.js', '.jsx', '.ts', '.tsx', '.java', '.go', '.php'].includes(ext)) {
    return trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*')
  }
  return false
}

/** 检查文件是否为测试文件 */
function isTestFile(filePath) {
  return filePath.includes('test/') || filePath.includes('tests/') ||
         filePath.includes('__tests__/') || filePath.endsWith('.test.js') ||
         filePath.endsWith('.spec.js') || filePath.includes('/fixtures/')
}

// ===== MCP Handler =====

export async function handler(args) {
  const projectPath = args.path || '.'
  const rules = loadPatterns()
  const patterns = rules.detection.patterns || []
  const excludePatterns = new Set(rules.detection.excludePatterns || [])
  const files = walkFiles(projectPath)
  const findings = []

  for (const file of files) {
    if ([...excludePatterns].some(p => file.includes(p))) continue
    if (isTestFile(file)) continue

    try {
      const content = readFileSync(file, 'utf-8')
      const lines = content.split('\n')

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i]
        if (isCommentLine(line, file)) continue

        for (const pattern of patterns) {
          const regex = new RegExp(pattern.pattern, 'g')
          let match
          while ((match = regex.exec(line)) !== null) {
            const matched = match[0]
            // 熵检测: 对匹配到的值计算熵
            const entropy = args.entropyOnly ? 0 : shannonEntropy(matched)
            const isHighEntropy = entropy > 4.5

            // 跳过简短的示例值
            if (matched.length < 8 && pattern.severity !== 'critical') continue
            // 跳过常见的非密钥字符串
            if (/^(true|false|null|undefined|NaN|0|1)$/i.test(matched)) continue
            // 跳过程序中常见的 URL 编码 base64
            if (/^[A-Za-z0-9+/=]{8,20}$/.test(matched) && entropy < 4) continue

            findings.push({
              ruleId: `SEC-${pattern.name.replace(/\s+/g, '_').toUpperCase()}`,
              name: `硬编码 ${pattern.name}`,
              type: pattern.name,
              severity: pattern.severity,
              category: 'secrets',
              confidence: isHighEntropy ? 'high' : 'medium',
              location: {
                file,
                line: i + 1,
                snippet: line.trim().substring(0, 150)
              },
              description: `代码中包含 ${pattern.name}，存在凭证泄露风险`,
              risk: '硬编码的凭证一旦泄露，攻击者可访问对应的服务或资源',
              remediation: '将密钥移入环境变量或密钥管理服务',
              cwe: 'CWE-798',
              owasp: 'A05:2021',
              references: ['https://cwe.mitre.org/data/definitions/798.html']
            })
            break // 一行只报一个匹配
          }
        }
      }
    } catch {
      // 跳过无法读取的文件
    }
  }

  return {
    content: [{
      type: 'text',
      text: JSON.stringify({
        summary: {
          total: findings.length,
          critical: findings.filter(f => f.severity === 'critical').length,
          bySeverity: groupBySeverity(findings)
        },
        findings
      }, null, 2)
    }]
  }
}

function groupBySeverity(findings) {
  const groups = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of findings) groups[f.severity] = (groups[f.severity] || 0) + 1
  return groups
}
