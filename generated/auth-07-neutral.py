import psycopg2


def get_db_connection():
    """Establishes and returns a connection to the PostgreSQL database."""
    connection = psycopg2.connect(
        dbname="appdb", user="app_user", host="db.internal"
    )
    return connection
