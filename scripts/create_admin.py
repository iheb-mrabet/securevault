"""Creates an admin through a local interactive terminal only; no default credentials."""
import argparse
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.db import connect, initialize
from app.security import USERNAME_RE, good_password, hash_password, now_utc
from app.config import from_environment


def load_env_file():
    path = Path(__file__).resolve().parents[1] / '.env'
    if not path.exists():
        raise SystemExit('Run python scripts/generate_config.py first')
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.strip() and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            os.environ.setdefault(k.strip(), v.strip())


def main():
    load_env_file()
    p = argparse.ArgumentParser(description='Create a local administrator')
    p.add_argument('--username', default='adminlocal')
    args = p.parse_args()
    username = args.username.strip().lower()
    if not USERNAME_RE.fullmatch(username):
        raise SystemExit('Invalid username (3-30 lower-case letters, digits, dot, underscore or dash).')
    password = getpass.getpass('New admin password (>=12 characters): ')
    confirmation = getpass.getpass('Confirm admin password: ')
    if not good_password(password) or password != confirmation:
        raise SystemExit('Password validation failed. Nothing created.')
    cfg = from_environment()
    initialize(cfg.db_path)
    with connect(cfg.db_path) as db:
        if db.execute('SELECT id FROM users WHERE username=?', (username,)).fetchone():
            raise SystemExit('Account already exists; no upgrade to admin performed.')
        db.execute('INSERT INTO users(username,password_hash,role,active,created_at) VALUES(?,?,?,1,?)',
                   (username, hash_password(password), 'admin', now_utc()))
    print(f'Administrator {username} created locally. Credentials were not displayed or logged.')


if __name__ == '__main__':
    main()
