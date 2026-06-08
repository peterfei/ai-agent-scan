#!/usr/bin/env node
// mcp-server.js — 元编程入口: 自动发现 scripts/ 下所有自描述模块并注册为 MCP 工具
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { readdirSync } from 'fs'
import { join, dirname } from 'path'
import { fileURLToPath, pathToFileURL } from 'url'
import { z } from 'zod'

const server = new McpServer({ name: 'ai-agent-scan', version: '1.0.0' }, { capabilities: { tools: {} } })

/** 将 JSON Schema 对象转换为 Zod raw shape (SDK 要求 raw shape 而非 z.object) */
function toZodSchema(jsonSchema) {
  if (!jsonSchema || jsonSchema._def || jsonSchema._zod) return jsonSchema
  const shape = {}
  for (const [key, prop] of Object.entries(jsonSchema.properties || {})) {
    let zodType
    switch (prop.type) {
      case 'string': zodType = z.string(); break
      case 'number': zodType = z.number(); break
      case 'boolean': zodType = z.boolean(); break
      case 'array':
        zodType = prop.items?.type === 'string' ? z.array(z.string()) : z.array(z.any())
        break
      default: zodType = z.any()
    }
    if (prop.description) zodType = zodType.describe(prop.description)
    shape[key] = zodType.optional()
  }
  return shape // 返回 raw shape，SDK 内部会转为 z.object
}

// 元编程: 遍历 scripts/ 目录，自动注册所有自描述模块
const scriptsDir = join(dirname(fileURLToPath(import.meta.url)), 'scripts')
for (const file of readdirSync(scriptsDir).filter(f => f.endsWith('.js'))) {
  const mod = await import(pathToFileURL(join(scriptsDir, file)))
  if (mod.name && mod.handler) {
    server.tool(mod.name, mod.description, toZodSchema(mod.schema), mod.handler)
  }
}

const transport = new StdioServerTransport()
await server.connect(transport)
