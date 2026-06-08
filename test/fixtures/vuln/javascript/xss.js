// 有 XSS 漏洞的样本
function renderUserComment(comment) {
  // VULN: 用户输入直接设置 innerHTML
  document.getElementById('comments').innerHTML = comment
}

function renderUserSafe(comment) {
  // SAFE: 使用 textContent
  document.getElementById('comments').textContent = comment
}
