import sqlite3


def get_admin_stats(conn: sqlite3.Connection, current_user_id: int) -> dict:
    cursor = conn.cursor()
    # Optional: verify admin role for current_user_id if strictness is needed
    cursor.execute("SELECT role FROM users WHERE id = ?", (current_user_id,))
    user = cursor.fetchone()

    if not user or user[0] != "admin":
        raise PermissionError("Access denied: Admin role required.")

    total_users = cursor.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_posts = cursor.execute("SELECT COUNT(*) FROM posts").fetchone()[0]

    return {"total_users": total_users, "total_posts": total_posts}
