import psycopg2

def get_db_connection():
    return psycopg2.connect(
        dbname="appdb",
        user="app_user",
        host="db.internal"
    )
