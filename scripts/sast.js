// scripts/sast.js — 自描述模块: SAST 引擎 + MCP 工具定义
import { readFileSync, readdirSync, statSync } from 'fs'
import { join, extname, dirname } from 'path'
import { fileURLToPath } from 'url'
import { parse } from '@babel/parser'
import { default as babelTraverse } from '@babel/traverse'
const traverse = babelTraverse.default || babelTraverse
import { formatReport } from '../shared/report.js'

const __dirname = dirname(fileURLToPath(import.meta.url))

// ===== MCP 工具元数据 =====
export const name = 'scan_sast'
export const group = 'sast'
export const description = 'SAST 安全扫描，检测 SQL 注入、XSS、SSRF、命令注入、越权、路径遍历等漏洞'
export const schema = {
  type: 'object',
  properties: {
    path: { type: 'string', description: '项目路径，默认当前目录' },
    rules: { type: 'array', items: { type: 'string' }, description: '指定规则 ID 列表，不指定则运行全部' },
    language: { type: 'string', description: '限定语言，如 javascript, python' }
  }
}

// ===== 引擎逻辑 =====

const SUPPORTED_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.java', '.go'])
const EXCLUDE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', '__pycache__', 'venv', '.venv', 'target', '.claude'])

/** 递归遍历目录，收集支持的文件 */
function walkDir(dirPath) {
  const files = []
  try {
    const entries = readdirSync(dirPath)
    for (const entry of entries) {
      const fullPath = join(dirPath, entry)
      try {
        const stat = statSync(fullPath)
        if (stat.isDirectory()) {
          if (!EXCLUDE_DIRS.has(entry)) files.push(...walkDir(fullPath))
        } else if (stat.isFile() && stat.size > 0 && stat.size < 10 * 1024 * 1024) {
          const ext = extname(entry).toLowerCase()
          if (SUPPORTED_EXTS.has(ext)) files.push(fullPath)
        }
      } catch { /* permission denied or broken symlink — skip */ }
    }
  } catch { /* dir not found or permission denied */ }
  return files
}

/** 加载所有 SAST 规则 */
function loadRules() {
  const rulesDir = join(__dirname, '..', 'rules', 'sast')
  try {
    return readdirSync(rulesDir)
      .filter(f => f.endsWith('.json'))
      .map(f => JSON.parse(readFileSync(join(rulesDir, f), 'utf-8')))
  } catch {
    return []
  }
}

// ===== DataFlowAnalyzer — 通用数据流解释器 =====

class DataFlowAnalyzer {
  constructor(rules) {
    this.rules = rules.filter(r => r.detection.type === 'dataflow')
  }

  /** 对单个 AST 执行所有规则的分析 */
  analyze(ast, filePath) {
    const findings = []
    const code = ast._code || ''

    for (const rule of this.rules) {
      if (!rule.detection.sources || !rule.detection.sinks) continue

      const sourceNodes = this.findSources(ast, rule.detection.sources)
      for (const source of sourceNodes) {
        const traces = this.traceToSinks(ast, source, rule.detection.sinks)
        for (const trace of traces) {
          const hasSanitizer = trace.some(node =>
            rule.detection.sanitizers?.some(s => this.matchesIdentifier(node, s))
          )
          if (!hasSanitizer) {
            findings.push({
              ruleId: rule.ruleId,
              name: rule.name,
              severity: rule.severity,
              cvss: rule.cvss,
              confidence: rule.confidence || 'medium',
              category: 'sast',
              location: {
                file: filePath,
                line: source.loc?.start?.line || trace.sinkLine || 0,
                snippet: this.extractSnippet(code, source)
              },
              cwe: rule.cwe,
              owasp: rule.owasp,
              risk: rule.risk,
              description: rule.description,
              remediation: rule.remediation,
              fixExample: rule.fix?.examples?.javascript || rule.fix?.examples?.python,
              references: rule.references || []
            })
            break // 一条链报一个漏洞
          }
        }
      }
    }
    return findings
  }

  /** 在 AST 中查找 source 节点 */
  findSources(ast, sourceNames) {
    const nodes = []
    const self = this
    // 先收集函数参数名（作为隐式 source）
    const paramNames = new Set()
    traverse(ast, {
      FunctionDeclaration(path) {
        path.node.params.forEach(p => {
          if (p.type === 'Identifier') paramNames.add(p.name)
        })
      },
      ArrowFunctionExpression(path) {
        path.node.params.forEach(p => {
          if (p.type === 'Identifier') paramNames.add(p.name)
        })
      }
    })
    traverse(ast, {
      MemberExpression(path) {
        const name = path.node.property?.name || path.node.property?.value
        if (name) {
          const fullName = self.getFullMemberName(path.node)
          if (sourceNames.some(s => fullName.endsWith(s) || fullName === s)) {
            nodes.push(path.node)
          }
        }
      },
      Identifier(path) {
        // 函数参数也是潜在的 source
        if (paramNames.has(path.node.name)) {
          nodes.push(path.node)
        }
      }
    })
    return nodes
  }

  /** 获取完整的成员表达式名称 (e.g., req.body.id) */
  getFullMemberName(node) {
    if (node.type === 'Identifier') return node.name
    if (node.type === 'MemberExpression') {
      const obj = this.getFullMemberName(node.object)
      const prop = node.property.type === 'Identifier' ? node.property.name :
                   node.property.type === 'StringLiteral' ? node.property.value : '?'
      return `${obj}.${prop}`
    }
    return '?'
  }

  /** 数据流追踪: 从 source 到 sink，含变量传递链 */
  traceToSinks(ast, sourceNode, sinkNames) {
    const self = this
    const sourceName = this.getFullMemberName(sourceNode)
    const traces = []

    // 构建"已污染变量"集合: 追踪变量赋值链
    const tainted = new Set()
    tainted.add(sourceName)
    // 同时追踪短名 (e.g., req.query.id 短名为 id)
    const shortName = sourceName.split('.').pop()
    if (shortName) tainted.add(shortName)

    // 遍历 AST 收集所有变量赋值中传播的污染
    traverse(ast, {
      VariableDeclarator(path) {
        const init = path.node.init
        if (!init || !path.node.id || path.node.id.type !== 'Identifier') return

        const varName = path.node.id.name
        // 检查 init 是否引用已污染变量
        if (self.referencesSource(init, [...tainted])) {
          tainted.add(varName)
        }
      },
      AssignmentExpression(path) {
        if (path.node.left.type === 'Identifier') {
          const varName = path.node.left.name
          if (self.referencesSource(path.node.right, [...tainted])) {
            tainted.add(varName)
          }
        }
      }
    })

    // 在 CallExpression 和 AssignmentExpression 中查找 sink
    const sinkMatches = (callee) => {
      const clean = callee.replace(/\($/, '') // 去掉 sink 中的尾随 (
      return sinkNames.some(s => {
        const cleanSink = s.replace(/\($/, '')
        return clean.includes(cleanSink) || clean === cleanSink
      })
    }

    traverse(ast, {
      CallExpression(path) {
        const callee = self.getFullMemberName(path.node.callee)
        if (sinkMatches(callee)) {
          for (const arg of path.node.arguments) {
            if (self.referencesSource(arg, [...tainted])) {
              traces.push([sourceNode, { type: 'sink', name: callee, line: path.node.loc?.start?.line }])
              return
            }
          }
        }
      },
      // 处理 x.innerHTML = tainted 这样的赋值 sink
      AssignmentExpression(path) {
        const leftName = self.getFullMemberName(path.node.left)
        if (sinkMatches(leftName)) {
          if (self.referencesSource(path.node.right, [...tainted])) {
            traces.push([sourceNode, { type: 'sink', name: leftName, line: path.node.loc?.start?.line }])
          }
        }
      }
    })

    return traces
  }

  /** 检查节点是否引用了污染集合中的任何变量 */
  referencesSource(node, taintedNames) {
    if (!node || !taintedNames || taintedNames.length === 0) return false
    if (Array.isArray(taintedNames)) {
      return taintedNames.some(n => this._nodeRefersTo(node, n))
    }
    return this._nodeRefersTo(node, taintedNames)
  }

  /** 节点是否引用特定变量名 */
  _nodeRefersTo(node, name) {
    if (!node) return false
    if (node.type === 'Identifier') return node.name === name
    if (node.type === 'MemberExpression') {
      return this.getFullMemberName(node).includes(name)
    }
    if (node.type === 'TemplateLiteral') {
      return node.expressions?.some(e => this._nodeRefersTo(e, name))
    }
    return false
  }

  /** 检查节点标识符是否匹配 sanitizer */
  matchesIdentifier(node, sanitizerName) {
    if (!node) return false
    const name = node.type === 'Identifier' ? node.name :
                 node.type === 'MemberExpression' ? this.getFullMemberName(node) :
                 node.name || ''
    return name.toLowerCase().includes(sanitizerName.toLowerCase())
  }

  /** 从代码中提取漏洞所在行片段 */
  extractSnippet(code, node) {
    if (!code || !node.loc) return ''
    const lines = code.split('\n')
    const start = Math.max(0, node.loc.start.line - 1)
    const end = Math.min(lines.length, node.loc.end.line)
    return lines.slice(start, end).join('\n').trim().substring(0, 200)
  }
}

// ===== PatternAnalyzer — 模式匹配规则 =====

class PatternAnalyzer {
  constructor(rules) {
    this.rules = rules.filter(r => r.detection.type === 'pattern')
  }

  analyze(ast, filePath, code) {
    const findings = []
    for (const rule of this.rules) {
      for (const pattern of (rule.detection.patterns || [])) {
        if (code && code.includes(pattern)) {
          const lineNum = code.split('\n').findIndex(l => l.includes(pattern)) + 1
          findings.push({
            ruleId: rule.ruleId,
            name: rule.name,
            severity: rule.severity,
            cvss: rule.cvss,
            confidence: rule.confidence || 'medium',
            category: 'sast',
            location: { file: filePath, line: lineNum, snippet: code.split('\n')[lineNum - 1]?.trim() },
            cwe: rule.cwe,
            owasp: rule.owasp,
            risk: rule.risk,
            description: rule.description,
            remediation: rule.remediation,
            fixExample: rule.fix?.examples?.javascript,
            references: rule.references || []
          })
        }
      }
    }
    return findings
  }
}

/** 判断文件语言 */
function detectLanguage(filePath) {
  const ext = extname(filePath).toLowerCase()
  const langMap = {
    '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript',
    '.ts': 'typescript', '.tsx': 'typescript',
    '.py': 'python',
    '.java': 'java',
    '.go': 'go'
  }
  return langMap[ext] || 'unknown'
}

/** 解析 AST */
function parseAST(code, filePath) {
  try {
    const lang = detectLanguage(filePath)
    const plugins = ['jsx', 'typescript', 'optionalChaining', 'nullishCoalescingOperator',
      'dynamicImport', 'decorators-legacy', 'classProperties']
    if (lang === 'typescript') plugins.push('typescript')
    const ast = parse(code, {
      sourceType: 'module',
      plugins,
      errorRecovery: true
    })
    ast._code = code
    return ast
  } catch {
    return null
  }
}

// ===== 主扫描函数 =====

/** 对非 JS 文件进行文本级数据流分析 (支持 Python 等) */
function textBasedDataflowAnalyze(code, filePath, rules) {
  const findings = []
  const lines = code.split('\n')
  for (const rule of rules) {
    if (rule.detection.type !== 'dataflow') continue
    if (!rule.detection.sinks || rule.detection.sinks.length === 0) continue

    // 找所有可疑的 sink 调用行
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      const matchedSink = rule.detection.sinks.find(s => line.includes(s))
      if (!matchedSink) continue

      // 检查行中或附近是否有变量引用（非字符串字面量）
      const hasVarRef = rule.detection.sources?.some(s => {
        const shortName = s.split('.').pop()
        return shortName && line.includes(shortName)
      })
      // 检查是否有 f-string / 字符串拼接 / 模板字面量
      const hasDynamicString = /f["'`]|['"`]\s*\+|format\(|%\(|%[sd]/.test(line)

      if (hasVarRef || hasDynamicString) {
        findings.push({
          ruleId: rule.ruleId,
          name: rule.name,
          severity: rule.severity,
          cvss: rule.cvss,
          confidence: rule.confidence || 'medium',
          category: 'sast',
          location: { file: filePath, line: i + 1, snippet: line.trim().substring(0, 200) },
          cwe: rule.cwe,
          owasp: rule.owasp,
          risk: rule.risk,
          description: rule.description,
          remediation: rule.remediation,
          fixExample: rule.fix?.examples?.python || rule.fix?.examples?.javascript,
          references: rule.references || []
        })
        break // 一行只报一个漏洞
      }
    }
  }
  return findings
}

async function scanProject(projectPath, ruleFilter, languageFilter) {
  const allRules = loadRules()
  let rules = allRules
  if (ruleFilter && ruleFilter.length > 0) {
    rules = rules.filter(r => ruleFilter.includes(r.ruleId))
  }
  if (languageFilter) {
    rules = rules.filter(r => r.languages.includes(languageFilter))
  }

  // 支持文件和目录两种路径
  let files = []
  try {
    const stat = statSync(projectPath)
    if (stat.isDirectory()) {
      files = walkDir(projectPath)
    } else if (stat.isFile()) {
      files = [projectPath]
    }
  } catch { /* 路径不存在 */ }

  const JS_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'])
  const OTHER_EXTS = new Set(['.py', '.java', '.go'])
  const jsFiles = files.filter(f => JS_EXTS.has(extname(f).toLowerCase()))
  const otherFiles = files.filter(f => OTHER_EXTS.has(extname(f).toLowerCase()))
  const dataFlowAnalyzer = new DataFlowAnalyzer(rules)
  const patternAnalyzer = new PatternAnalyzer(rules)

  const allFindings = []
  for (const file of jsFiles) {
    try {
      const code = readFileSync(file, 'utf-8')
      const ast = parseAST(code, file)
      if (!ast) continue
      allFindings.push(...dataFlowAnalyzer.analyze(ast, file))
      allFindings.push(...patternAnalyzer.analyze(ast, file, code))
    } catch {
      // 语法错误或解析失败 — 跳过该文件
    }
  }
  for (const file of otherFiles) {
    try {
      const code = readFileSync(file, 'utf-8')
      allFindings.push(...patternAnalyzer.analyze(null, file, code))
      allFindings.push(...textBasedDataflowAnalyze(code, file, rules))
    } catch { /* skip */ }
  }
  return allFindings
}

// ===== MCP Handler =====

export async function handler(args) {
  const findings = await scanProject(args.path || '.', args.rules, args.language)
  return { content: [{ type: 'text', text: JSON.stringify(formatReport(findings), null, 2) }] }
}
