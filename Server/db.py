from contextlib import contextmanager

import pymysql
from pymysql.cursors import DictCursor

import config


@contextmanager
def get_conn():
    conn = pymysql.connect(
        host=config.MYSQL_HOST,
        port=config.MYSQL_PORT,
        user=config.MYSQL_USER,
        password=config.MYSQL_PASS,
        database=config.MYSQL_DB,
        charset="utf8mb4",
        autocommit=True,
        cursorclass=DictCursor,
    )
    try:
        yield conn
    finally:
        conn.close()


def get_latest_artifacts(channel: str) -> list[dict]:
    sql = """
    SELECT file_id, component, version, storage_path, sha256, entry_sha256, size, min_client_version
    FROM artifacts
    WHERE channel=%s AND is_latest=1
    ORDER BY component ASC
    """
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (channel,))
            return cur.fetchall() or []


def get_artifact(file_id: str) -> dict | None:
    sql = """
    SELECT file_id, component, version, storage_path, sha256, entry_sha256, size, min_client_version, channel
    FROM artifacts
    WHERE file_id=%s
    LIMIT 1
    """
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (file_id,))
            return cur.fetchone()


def insert_token(token: str, file_id: str, expires_at: str, ip: str | None, user_agent: str | None) -> None:
    sql = """
    INSERT INTO download_tokens (token, file_id, expires_at, used, issued_ip, issued_ua)
    VALUES (%s, %s, %s, 0, %s, %s)
    """
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (token, file_id, expires_at, ip, user_agent))


def get_token(token: str) -> dict | None:
    sql = """
    SELECT token, file_id, expires_at, used, used_at
    FROM download_tokens
    WHERE token=%s AND used=0 AND expires_at > UTC_TIMESTAMP()
    LIMIT 1
    """
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, (token,))
            return cur.fetchone()


def use_token(token: str) -> bool:
    sql = """
    UPDATE download_tokens
    SET used=1, used_at=UTC_TIMESTAMP()
    WHERE token=%s AND used=0 AND expires_at > UTC_TIMESTAMP()
    """
    with get_conn() as conn:
        with conn.cursor() as cur:
            return cur.execute(sql, (token,)) == 1


def cleanup_tokens() -> int:
    sql = "DELETE FROM download_tokens WHERE expires_at <= UTC_TIMESTAMP()"
    with get_conn() as conn:
        with conn.cursor() as cur:
            return cur.execute(sql)
