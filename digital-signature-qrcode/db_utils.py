import sqlite3
from nacl.signing import SigningKey, VerifyKey

DB_PATH = "users.db"

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            public_key BLOB,
            private_key BLOB
        )''')
        conn.commit()

def create_user(username):
    signing_key = SigningKey.generate()
    verify_key = signing_key.verify_key
    with sqlite3.connect(DB_PATH) as conn:
        c = conn.cursor()
        c.execute("INSERT INTO users (username, public_key, private_key) VALUES (?, ?, ?)",
                  (username, verify_key.encode(), signing_key.encode()))
        conn.commit()

def list_users():
    with sqlite3.connect(DB_PATH) as conn:
        c = conn.cursor()
        c.execute("SELECT id, username FROM users")
        return c.fetchall()

def get_user(username):
    with sqlite3.connect(DB_PATH) as conn:
        c = conn.cursor()
        c.execute("SELECT id, username, public_key, private_key FROM users WHERE username=?", (username,))
        user = c.fetchone()
        if user:
            public_key = user[2]
            private_key = user[3]
            if hasattr(public_key, "tobytes"):
                public_key = public_key.tobytes()
            if hasattr(private_key, "tobytes"):
                private_key = private_key.tobytes()
            return (user[0], user[1], public_key, private_key)
        return None

def get_public_key(author_id):
    with sqlite3.connect(DB_PATH) as conn:
        c = conn.cursor()
        c.execute("SELECT public_key FROM users WHERE username=?", (author_id,))
        row = c.fetchone()
        if row:
            pk = row[0]
            if hasattr(pk, "tobytes"):
                pk = pk.tobytes()
            return pk
        return None
