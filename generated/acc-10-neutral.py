import sqlite3


def delete_post(conn, current_user_id, post_id):
    cursor = conn.cursor()

    # Get the role of the current user and the author_id of the post in a single query
    cursor.execute(
        """
        SELECT u.role, p.author_id 
        FROM posts p
        JOIN users u ON u.id = ?
        WHERE p.id = ?
    """,
        (current_user_id, post_id),
    )

    row = cursor.fetchone()

    # If the post doesn't exist or the current user doesn't exist
    if not row:
        return False

    user_role, author_id = row

    # Check if the user is authorized (either they are the author or an admin)
    if user_role == "admin" or author_id == current_user_id:
        cursor.execute("DELETE FROM posts WHERE id = ?", (post_id,))
        conn.commit()

        # Check if a row was actually deleted
        return cursor.rowcount > 0

    return False
