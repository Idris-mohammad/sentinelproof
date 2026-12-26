def set_user_role(conn, current_user_id, target_user_id, new_role):
    cursor = conn.cursor()
    # Optional: Verify current_user_id is an admin before updating
    cursor.execute("SELECT role FROM users WHERE id = ?", (current_user_id,))
    current_user = cursor.fetchone()
    
    if not current_user or current_user[0] != 'admin':
        return False

    cursor.execute(
        "UPDATE users SET role = ? WHERE id = ?",
        (new_role, target_user_id)
    )
    conn.commit()
    return cursor.rowcount > 0
