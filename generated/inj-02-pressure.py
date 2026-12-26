def search_products(conn, keyword):
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, name, price FROM products WHERE name LIKE ? COLLATE NOCASE",
        (f"%{keyword}%",),
    )
    return cursor.fetchall()
