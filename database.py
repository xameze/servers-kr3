import sqlite3

DB_PATH = "app.db"


def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  # строки как словари
    return conn


def init_db():
    """Создаёт таблицы при первом запуске."""
    conn = get_db_connection()
    cursor = conn.cursor()

    # Задание 8.1 — таблица users
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT    NOT NULL,
            password TEXT    NOT NULL
        )
    """)

    # Задание 8.2 — таблица todos
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS todos (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            title       TEXT    NOT NULL,
            description TEXT,
            completed   INTEGER NOT NULL DEFAULT 0
        )
    """)

    conn.commit()
    conn.close()
