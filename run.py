"""Local-only development runner. Not intended for public production deployment."""
import os
from pathlib import Path


def load_local_env():
    path = Path(__file__).resolve().parent / '.env'
    if not path.exists():
        raise SystemExit('No .env. First run: python scripts/generate_config.py')
    for line in path.read_text(encoding='utf-8').splitlines():
        if line.strip() and not line.startswith('#') and '=' in line:
            k, v = line.split('=', 1)
            os.environ.setdefault(k.strip(), v.strip())


if __name__ == '__main__':
    load_local_env()
    import uvicorn
    from app.main import create_app
    # Bind loopback only. No public host, and no TLS on this local exercise.
    uvicorn.run(create_app(), host='127.0.0.1', port=8765, log_level='info')
