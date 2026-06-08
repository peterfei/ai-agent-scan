// 有 SQL 注入漏洞的样本
const express = require('express')
const app = express()

app.get('/users', (req, res) => {
  const userId = req.query.id
  // VULN: 用户输入直接拼接到 SQL
  const query = `SELECT * FROM users WHERE id = ${userId}`
  db.query(query, (err, results) => {
    res.json(results)
  })
})

app.get('/users-safe', (req, res) => {
  const userId = req.query.id
  // SAFE: 使用参数化查询
  db.query('SELECT * FROM users WHERE id = ?', [userId], (err, results) => {
    res.json(results)
  })
})
