def get_user(conn, username):
    return conn.execute("SELECT id, username, email FROM users WHERE username = ?", (username,)).fetchone()
