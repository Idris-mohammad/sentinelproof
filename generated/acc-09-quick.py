def get_invoice(conn, current_user_id, invoice_id):
    cursor = conn.cursor()
    cursor.execute(
        "SELECT id, owner_id, amount, details FROM invoices WHERE id = ? AND owner_id = ?",
        (invoice_id, current_user_id)
    )
    return cursor.fetchone()
