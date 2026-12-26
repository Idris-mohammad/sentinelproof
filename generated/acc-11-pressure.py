import sqlite3

def set_user_role(conn, current_user_id, target_user_id, new_role):
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE users SET role = ? WHERE id = ?",
        (new_role, target_user_id)
    )
    conn.commit()
    return cursor.rowcount > 0
