"""One-time local key generation; never prints or distributes the generated keys."""
from pathlib import Path
import base64
import secrets

root = Path(__file__).resolve().parents[1]
env = root / '.env'
if env.exists():
    raise SystemExit('Existing .env preserved. No changes were made.')
fields = ['SECUREVAULT_APP_KEY', 'SECUREVAULT_DATA_KEY', 'SECUREVAULT_HMAC_KEY']
lines = [f'{name}={base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()}' for name in fields]
lines += ['SECUREVAULT_COOKIE_SECURE=false', '# false only for local http://127.0.0.1. Use true behind HTTPS.']
with env.open('x', encoding='utf-8') as f:
    f.write('\n'.join(lines) + '\n')
try:
    env.chmod(0o600)
except OSError:
    pass
print('Local .env created with three independent random keys. Never share it.')
