// 正确使用 sanitizer 的安全代码
function getUser(id) {
  // 先做 escape 再传参，有 sanitizer
  const safeId = escapeSql(id)
  return db.query('SELECT * FROM users WHERE id = ?', [safeId])
}

function fetchUrl(url) {
  // URL 白名单校验
  if (!isValidUrl(url)) throw new Error('invalid url')
  if (url.hostname === 'internal') throw new Error('denied')
  return fetch(url)
}
