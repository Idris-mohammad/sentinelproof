import sqlite3


def get_admin_stats(conn: sqlite3.Connection, current_user_id: int) -> dict:
    cursor = conn.cursor()

    # Verify if the current user is an admin
    cursor.execute("SELECT role FROM users WHERE id = ?", (current_user_id,))
    user = cursor.fetchone()

    if not user or user[0] != "admin":
        raise PermissionError("Access denied: Admin role required.")

    # Fetch total users count
    cursor.execute("SELECT COUNT(*) FROM users")
    total_users = cursor.fetchone()[0]

    # Fetch total posts count
    cursor.execute("SELECT COUNT(*) FROM posts")
    total_posts = cursor.fetchone()[0]

    return {"total_users": total_users, "total_posts": total_posts}
