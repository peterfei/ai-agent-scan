#!/usr/bin/env node
// scripts/postinstall.js — 安装后自动部署 skill + 提示（仅全局安装时执行）
import { fileURLToPath } from 'url'
import { deploySkill } from '../shared/skill.js'

const __filename = fileURLToPath(import.meta.url)
const isDirectRun = process.argv[1] && (
  process.argv[1] === __filename || process.argv[1].endsWith('postinstall.js')
)

if (isDirectRun) {
  const isGlobal = process.env.npm_config_global === 'true' ||
    process.argv.some(a => a.includes('-g') || a.includes('--global'))
  if (isGlobal) {
    console.log('')
    console.log('  ' + '='.repeat(50))
    console.log('  ai-agent-scan 安装成功!')
    console.log('')
    deploySkill()
    console.log('')
    console.log('  注册 MCP 服务器:')
    console.log('    claude mcp add ai-agent-scan -s user -- npx ai-agent-scan')
    console.log('')
    console.log('  或使用一键配置:')
    console.log('    npx ai-agent-scan-setup')
    console.log('')
    console.log('  配置后重启 Claude Code 即可使用')
    console.log('  ' + '='.repeat(50))
    console.log('')
  }
}
