// shared/skill.js — SKILL.md 部署工具
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'fs'
import { homedir } from 'os'
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))

/** 部署 SKILL.md 到 ~/.claude/skills/ai-agent-scan/ */
export function deploySkill() {
  const skillDir = join(homedir(), '.claude', 'skills', 'ai-agent-scan')
  const skillFile = join(skillDir, 'SKILL.md')
  const sourceFile = join(__dirname, '..', 'SKILL.md')

  if (!existsSync(sourceFile)) {
    console.log('  警告: 未找到 SKILL.md，跳过技能部署')
    return false
  }

  mkdirSync(skillDir, { recursive: true })
  writeFileSync(skillFile, readFileSync(sourceFile, 'utf-8'), 'utf-8')
  console.log(`  ✓ 技能已部署到 ~/.claude/skills/ai-agent-scan/`)
  return true
}
