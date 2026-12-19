import os
from dataclasses import dataclass
from pathlib import Path
from app.security import decode_key


@dataclass(frozen=True)
class Settings:
    db_path: str
    data_key: bytes
    hmac_key: bytes
    app_key: bytes
    secure_cookie: bool = False


def from_environment() -> Settings:
    return Settings(
        db_path=os.getenv("SECUREVAULT_DB", str(Path(__file__).resolve().parents[1] / "instance" / "securevault.db")),
        data_key=decode_key(os.environ["SECUREVAULT_DATA_KEY"], "SECUREVAULT_DATA_KEY"),
        hmac_key=decode_key(os.environ["SECUREVAULT_HMAC_KEY"], "SECUREVAULT_HMAC_KEY"),
        app_key=decode_key(os.environ["SECUREVAULT_APP_KEY"], "SECUREVAULT_APP_KEY"),
        secure_cookie=os.getenv("SECUREVAULT_COOKIE_SECURE", "false").lower() == "true",
    )
