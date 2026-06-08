// 有命令注入漏洞的样本
const { exec } = require('child_process')

function listFiles(dirPath) {
  // VULN: 用户输入直接拼接到 shell 命令
  exec(`ls -la ${dirPath}`, (err, stdout) => {
    console.log(stdout)
  })
}

function listFilesSafe(dirPath) {
  // SAFE: 使用 spawn 避免 shell
  const { spawn } = require('child_process')
  spawn('ls', ['-la', dirPath])
}
