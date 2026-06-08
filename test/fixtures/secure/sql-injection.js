// 安全的代码: 使用参数化查询
app.get('/users', (req, res) => {
  const userId = req.query.id
  // 参数化查询，安全
  db.query('SELECT * FROM users WHERE id = ?', [userId], (err, results) => {
    res.json(results)
  })
})

app.get('/posts', (req, res) => {
  const postId = req.query.id
  // 同样安全
  db.execute('SELECT * FROM posts WHERE id = $1', [postId])
})
