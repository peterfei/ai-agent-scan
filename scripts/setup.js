#!/usr/bin/env node
// scripts/setup.js — 一键部署 skill + 配置 MCP 服务器到 ~/.claude.json

import { readFileSync, writeFileSync, mkdirSync } from 'fs'
import { homedir } from 'os'
import { join } from 'path'
import { fileURLToPath } from 'url'
import { deploySkill } from '../shared/skill.js'

const CONFIG_PATH = join(homedir(), '.claude.json')
const SERVER_NAME = 'ai-agent-scan'
const SERVER_CONFIG = {
  type: 'stdio',
  command: 'npx',
  args: ['ai-agent-scan']
}

function main() {
  console.log('')
  console.log('  ' + '='.repeat(50))
  console.log('  ai-agent-scan 一键配置')
  console.log('')

  // 1. 部署 skill
  deploySkill()

  // 2. 配置 MCP
  let config = {}
  try {
    config = JSON.parse(readFileSync(CONFIG_PATH, 'utf-8'))
  } catch {
    // 文件不存在或格式错误，使用空对象
  }

  if (!config.mcpServers) {
    config.mcpServers = {}
  }

  if (config.mcpServers[SERVER_NAME]) {
    console.log(`  MCP 服务器 "${SERVER_NAME}" 已配置`)
    console.log('  如需覆盖请使用 --force 参数')
  } else {
    config.mcpServers[SERVER_NAME] = SERVER_CONFIG
    writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2) + '\n', 'utf-8')
    console.log(`  ✓ MCP 服务器 "${SERVER_NAME}" 已添加到 ~/.claude.json`)
  }

  console.log('')
  console.log('  配置完成！请重启 Claude Code 生效')
  console.log('  ' + '='.repeat(50))
  console.log('')
}

// 只有直接运行时执行，被其他模块导入时不执行
const __filename = fileURLToPath(import.meta.url)
if (process.argv[1] && (process.argv[1] === __filename || process.argv[1].endsWith('setup.js'))) {
  main()
}
