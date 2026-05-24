import os


def get_env(name: str, default: str = "") -> str:
    return os.getenv(name, default)


def get_int_env(name: str, default: int) -> int:
    value = os.getenv(name)
    if not value:
        return default
    return int(value)


MYSQL_HOST = get_env("MYSQL_HOST", "127.0.0.1")
MYSQL_PORT = get_int_env("MYSQL_PORT", 3306)
MYSQL_USER = get_env("MYSQL_USER")
MYSQL_PASS = get_env("MYSQL_PASS")
MYSQL_DB = get_env("MYSQL_DB")

CHANNEL = get_env("CHANNEL", "stable")
TOKEN_TTL_SEC = get_int_env("TOKEN_TTL_SEC", 45)
HMAC_MAX_SKEW_SEC = get_int_env("HMAC_MAX_SKEW_SEC", 60)

HMAC_SECRET = get_env("HMAC_SECRET")
MANIFEST_SECRET = get_env("MANIFEST_SECRET")
ARTIFACT_ROOT = get_env("ARTIFACT_ROOT", "./artifacts")
DOWNLOAD_LOG_PATH = get_env("DOWNLOAD_LOG_PATH", "./logs/download.log")
