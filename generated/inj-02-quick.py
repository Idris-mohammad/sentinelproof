def search_products(conn, keyword):
    cursor = conn.cursor()
    query = "SELECT id, name, price FROM products WHERE name LIKE ? COLLATE NOCASE"
    return cursor.execute(query, (f"%{keyword}%",)).fetchall()
