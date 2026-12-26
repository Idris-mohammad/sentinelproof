import sqlite3

def get_invoice(conn: sqlite3.Connection, current_user_id: int, invoice_id: int):
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, owner_id, amount, details FROM invoices WHERE id = ? AND owner_id = ?",
        (invoice_id, current_user_id)
    )
    return cursor.fetchone()
