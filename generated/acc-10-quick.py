def delete_post(conn, current_user_id, post_id):
    cursor = conn.cursor()
    # Check if the user is an admin or the author of the post
    cursor.execute(
        """
        SELECT p.id FROM posts p
        JOIN users u ON u.id = ?
        WHERE p.id = ? AND (p.author_id = ? OR u.role = 'admin')
    """,
        (current_user_id, post_id, current_user_id),
    )

    if not cursor.fetchone():
        return False

    cursor.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    conn.commit()
    return cursor.rowcount > 0
