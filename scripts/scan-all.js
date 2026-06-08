// scripts/scan-all.js — 元编程模块: 运行时自动发现其他模块，组合成全量扫描
import { readdirSync } from 'fs'
import { join, dirname } from 'path'
import { fileURLToPath, pathToFileURL } from 'url'
import { mergeResults } from '../shared/report.js'

const __dirname = dirname(fileURLToPath(import.meta.url))

// 元编程: 运行时发现 scripts/ 下除自身外的所有 .js 模块
const SELF = 'scan-all.js'
const moduleFiles = readdirSync(__dirname)
  .filter(f => f.endsWith('.js') && f !== SELF)

// ===== MCP 工具元数据 =====
// name 和 description 都从文件系统自动推导
export const name = 'scan_all'
export const description = `全量安全扫描（${moduleFiles.map(f => f.replace('.js', '')).join(' + ')}）`
export const group = 'all'

// schema 的 skip 选项由发现的模块动态生成
export const schema = {
  type: 'object',
  properties: {
    path: { type: 'string', description: '项目路径，默认当前目录' },
    skip: {
      type: 'array',
      items: { type: 'string', enum: moduleFiles.map(f => f.replace('.js', '')) },
      description: '要跳过的扫描模块'
    }
  }
}

/** 导出模块列表供测试验证 */
export function listModules() {
  return moduleFiles.map(f => f.replace('.js', ''))
}

// ===== MCP Handler =====

export async function handler(args) {
  const path = args.path || '.'
  const toSkip = new Set(args.skip || [])

  // 元编程: 动态 import 所有子模块并调用 handler
  const results = await Promise.allSettled(
    moduleFiles
      .filter(file => !toSkip.has(file.replace('.js', '')))
      .map(async file => {
        const mod = await import(pathToFileURL(join(__dirname, file)))
        const response = await mod.handler({ path })
        return {
          module: file.replace('.js', ''),
          data: JSON.parse(response.content[0].text)
        }
      })
  )

  const successful = []
  const errors = []

  for (const result of results) {
    if (result.status === 'fulfilled') {
      successful.push(result.value)
    } else {
      errors.push({ error: result.reason?.message || 'unknown error' })
    }
  }

  const report = mergeResults(successful)
  if (errors.length > 0) {
    report.errors = errors
  }
  return { content: [{ type: 'text', text: JSON.stringify(report, null, 2) }] }
}
