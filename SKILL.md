---
name: ai-agent-scan
description: AI 驱动的安全漏洞扫描器
trigger: scan security vulnerability cve audit
---

# ai-agent-scan

MCP 工具由 mcp-server.js 自动注册（元编程），当前可用工具来自 `scripts/` 目录下所有自描述模块。

不要通过 bash 执行脚本，全部走 MCP 工具调用。

## 触发时机
用户说出"安全"、"漏洞"、"CVE"、"扫描"、"审计"等关键词时，主动询问是否需要安全检查。

## 使用方式
- 全量扫描 → 调用 scan_all
- 仅 SAST → 调用 scan_sast
- 仅依赖审计 → 调用 audit_deps
- 仅密钥检测 → 调用 check_secrets

## 输出格式
扫描结果以结构化 JSON 返回，AI 用自然语言向用户解释每个漏洞的位置、原因、严重度和修复方案。
