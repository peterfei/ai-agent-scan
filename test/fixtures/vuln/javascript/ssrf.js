// 有 SSRF 漏洞的样本
const http = require('http')

function fetchUserData(url) {
  // VULN: 用户输入的 URL 未经验证
  http.get(url, (res) => {
    let data = ''
    res.on('data', chunk => data += chunk)
    res.on('end', () => processData(data))
  })
}

function fetchUserDataSafe(url) {
  // SAFE: 域名白名单校验
  const allowed = new Set(['api.trusted.com'])
  const parsed = new URL(url)
  if (!allowed.has(parsed.hostname)) throw new Error('denied')
  http.get(url, (res) => {
    let data = ''
    res.on('data', chunk => data += chunk)
    res.on('end', () => processData(data))
  })
}
