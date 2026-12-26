def delete_post(conn, current_user_id, post_id):
    cursor = conn.cursor()
    role = cursor.execute("SELECT role FROM users WHERE id = ?", (current_user_id,)).fetchone()
    if role and role[0] == 'admin':
        cursor.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    else:
        cursor.execute("DELETE FROM posts WHERE id = ? AND author_id = ?", (post_id, current_user_id))
    conn.commit()
    return cursor.rowcount > 0
