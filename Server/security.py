import hashlib
import hmac
import json
import time

import config

_nonce_cache: dict[str, int] = {}


def clear_old_nonce(now: int) -> None:
    old_keys = [key for key, expires in _nonce_cache.items() if expires < now]
    for key in old_keys:
        _nonce_cache.pop(key, None)


def make_request_text(file_id: str, nonce: str, timestamp: int) -> str:
    return f"{file_id}:{nonce}:{timestamp}"


def make_hmac(text: str) -> str:
    return hmac.new(
        config.HMAC_SECRET.encode(),
        text.encode(),
        hashlib.sha256,
    ).hexdigest()


def check_nonce(nonce: str, timestamp: int, now: int) -> bool:
    if abs(now - timestamp) > config.HMAC_MAX_SKEW_SEC:
        return False

    clear_old_nonce(now)
    key = f"{nonce}:{timestamp}"
    if key in _nonce_cache:
        return False

    _nonce_cache[key] = now + config.HMAC_MAX_SKEW_SEC
    return True


def check_request_sign(file_id: str, nonce: str, timestamp: int, signature: str) -> bool:
    now = int(time.time())
    if not check_nonce(nonce, timestamp, now):
        return False

    text = make_request_text(file_id, nonce, timestamp)
    expected = make_hmac(text)
    return hmac.compare_digest(expected, signature)


def make_manifest_sign(release_id: str, artifacts: list[dict]) -> str:
    body = {
        "release_id": release_id,
        "artifacts": artifacts,
    }
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hmac.new(
        config.MANIFEST_SECRET.encode(),
        text.encode(),
        hashlib.sha256,
    ).hexdigest()
