# 有 SQL 注入漏洞的样本
def get_user(user_id):
    # VULN: 用户输入直接拼接到 SQL
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    return cursor.fetchall()


def get_user_safe(user_id):
    # SAFE: 使用参数化查询
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
    return cursor.fetchall()
