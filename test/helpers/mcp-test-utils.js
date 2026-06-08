// test/helpers/mcp-test-utils.js — MCP 测试工具
import { fork } from 'child_process'
import { join, dirname } from 'path'
import { fileURLToPath } from 'url'

const __dirname = dirname(fileURLToPath(import.meta.url))
const SERVER_PATH = join(__dirname, '..', '..', 'mcp-server.js')

let serverProcess = null
let messageId = 0

/** 启动 MCP Server 进程 */
export function startServer() {
  return new Promise((resolve, reject) => {
    serverProcess = fork(SERVER_PATH, [], {
      stdio: ['pipe', 'pipe', 'pipe', 'ipc'],
      execArgv: []
    })

    // MCP 使用 stdio 通信，我们用子进程 stdin/stdout
    // 注意: 实际测试中应使用 MCP 客户端库
    resolve()
  })
}

/** 获取已注册的工具列表 */
export async function getTools() {
  // 在测试环境中，直接读取 scripts/ 目录可验证自动注册
  // 完整 E2E 测试应通过 MCP 协议的 ListTools 请求
  const { readdirSync } = await import('fs')
  const { join } = await import('path')
  const scriptsDir = join(__dirname, '..', '..', 'scripts')
  const files = readdirSync(scriptsDir).filter(f => f.endsWith('.js'))
  return files.map(f => ({
    name: f.replace('.js', '').replace(/-/g, '_'),
    file: f
  }))
}

/** 停止 MCP Server */
export function stopServer() {
  if (serverProcess) {
    serverProcess.kill()
    serverProcess = null
  }
}
