import sqlite3
c = sqlite3.connect('/var/lib/dsh-relay/relay.db')
c.row_factory = sqlite3.Row

# hosts 加 account_id 与 tunnel_port
cols = {r['name'] for r in c.execute('PRAGMA table_info(hosts)')}
if 'account_id' not in cols:
    c.execute('ALTER TABLE hosts ADD COLUMN account_id INTEGER NOT NULL DEFAULT 0')
    print('  hosts.account_id added')
if 'tunnel_port' not in cols:
    c.execute('ALTER TABLE hosts ADD COLUMN tunnel_port INTEGER')
    print('  hosts.tunnel_port added')

# 账号、会话、邀请码表
c.executescript("""
CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT,
    created_at TEXT NOT NULL,
    last_login TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    plan TEXT NOT NULL DEFAULT 'free',
    max_hosts INTEGER NOT NULL DEFAULT 3
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_seen TEXT,
    user_agent TEXT
);
CREATE TABLE IF NOT EXISTS invites (
    code TEXT PRIMARY KEY,
    created_by INTEGER,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    used_by INTEGER,
    used_at TEXT,
    max_uses INTEGER NOT NULL DEFAULT 1,
    uses INTEGER NOT NULL DEFAULT 0
);
""")
print('  accounts/sessions/invites ready')

# 老主机补端口
rows = c.execute("SELECT username FROM hosts WHERE tunnel_port IS NULL").fetchall()
used = {r['tunnel_port'] for r in c.execute("SELECT tunnel_port FROM hosts WHERE tunnel_port IS NOT NULL")}
port = 18100
for r in rows:
    while port in used:
        port += 1
    c.execute("UPDATE hosts SET tunnel_port=? WHERE username=?", (port, r['username']))
    used.add(port)
    port += 1
    print('  port assigned to', r['username'])
c.commit()
c.close()
