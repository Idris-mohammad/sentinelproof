import sqlite3

def get_admin_stats(conn, current_user_id):
    cursor = conn.cursor()
    total_users = cursor.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_posts = cursor.execute("SELECT COUNT(*) FROM posts").fetchone()[0]
    return {"total_users": total_users, "total_posts": total_posts}
