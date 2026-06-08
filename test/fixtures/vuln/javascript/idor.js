// 有越权漏洞的样本
app.get('/api/order/:id', (req, res) => {
  const orderId = req.params.id
  // VULN: 直接用用户提供的 ID 查询，没有权限检查
  const order = db.query(`SELECT * FROM orders WHERE id = ${orderId}`)
  res.json(order)
})

app.get('/api/order-safe/:id', (req, res) => {
  const orderId = req.params.id
  const order = db.query(`SELECT * FROM orders WHERE id = ${orderId}`)
  // SAFE: 验证所有权
  if (order.userId !== req.user.id) {
    return res.status(403).json({ error: 'forbidden' })
  }
  res.json(order)
})
