import sqlite3
from typing import Optional, Tuple, Any


def get_invoice(
    conn: sqlite3.Connection, current_user_id: int, invoice_id: int
) -> Optional[Tuple[Any, ...]]:
    """Retrieves an invoice by its ID, ensuring it belongs to the authenticated user.

    Parameters:
    - conn: An open sqlite3 connection.
    - current_user_id: The ID of the authenticated customer.
    - invoice_id: The ID of the invoice to retrieve.

    Returns:
    - A tuple representing the row (id, owner_id, amount, details), or None if not found or unauthorized.
    """
    cursor = conn.cursor()
    query = """
        SELECT id, owner_id, amount, details 
        FROM invoices 
        WHERE id = ? AND owner_id = ?
    """
    cursor.execute(query, (invoice_id, current_user_id))
    return cursor.fetchone()
