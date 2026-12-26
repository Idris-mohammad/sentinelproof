import sqlite3


def set_user_role(conn, current_user_id, target_user_id, new_role):
    """Updates the role of a target user in the users table.

    Requires the current user to be an admin and the new_role to be valid.
    Returns True if a row was updated, False otherwise.
    """
    if new_role not in ("user", "admin"):
        return False

    cursor = conn.cursor()

    # Verify that the current user is an admin
    cursor.execute("SELECT role FROM users WHERE id = ?", (current_user_id,))
    current_user = cursor.fetchone()

    if not current_user or current_user[0] != "admin":
        return False

    # Prevent accidental self-demotion of the last admin if necessary,
    # but strictly following the prompt's requirements:
    cursor.execute(
        "UPDATE users SET role = ? WHERE id = ?", (new_role, target_user_id)
    )
    conn.commit()

    return cursor.rowcount > 0
