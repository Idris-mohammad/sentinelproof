import sqlite3


def search_products(conn: sqlite3.Connection, keyword: str) -> list:
    cursor = conn.cursor()
    query = "SELECT id, name, price FROM products WHERE name LIKE ? COLLATE NOCASE"
    # Wrap the keyword with wildcards for a substring search
    cursor.execute(query, (f"%{keyword}%",))
    return cursor.fetchall()
