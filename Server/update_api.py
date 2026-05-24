import os
import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

import config
from db import cleanup_tokens, get_artifact, get_latest_artifacts, get_token, insert_token, use_token
from security import check_request_sign, make_manifest_sign

router = APIRouter()


class ArtifactItem(BaseModel):
    component: str
    version: str
    file_id: str
    sha256: str
    entry_sha256: str | None = None
    size: int
    min_client_version: str


class MetadataResponse(BaseModel):
    release_id: str
    channel: str
    artifacts: list[ArtifactItem]
    manifest_sig: str


class TokenRequest(BaseModel):
    file_id: str = Field(min_length=3, max_length=128)
    nonce: str = Field(min_length=8, max_length=128)
    timestamp: int
    signature: str = Field(min_length=16, max_length=256)


class TokenResponse(BaseModel):
    token: str
    expires_in_sec: int


def write_log(event: str, request: Request, file_id: str = "-", result: str = "-", reason: str = "-", token: str = "-") -> None:
    try:
        os.makedirs(os.path.dirname(config.DOWNLOAD_LOG_PATH), exist_ok=True)

        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        ip = request.client.host if request.client else "-"
        user_agent = request.headers.get("user-agent", "-")
        token_text = token[:12] if token != "-" else "-"

        with open(config.DOWNLOAD_LOG_PATH, "a", encoding="utf-8") as output:
            output.write(
                f"[{now}] event={event} result={result} ip={ip} file_id={file_id} "
                f"token={token_text} ua=\"{user_agent}\" reason=\"{reason}\"\n"
            )
    except Exception:
        pass

# 최신 정보 조회 
@router.get("/release", response_model=MetadataResponse)
def get_metadata():
    rows = get_latest_artifacts(config.CHANNEL)
    artifacts = []

    for row in rows:
        artifacts.append(
            {
                "component": row["component"],
                "version": row["version"],
                "file_id": row["file_id"],
                "sha256": row["sha256"],
                "entry_sha256": row.get("entry_sha256"),
                "size": int(row["size"]),
                "min_client_version": row["min_client_version"],
            }
        )

    release_id = (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

    return {
        "release_id": release_id,
        "channel": config.CHANNEL,
        "artifacts": artifacts,
        "manifest_sig": make_manifest_sign(release_id, artifacts),
    }

# 다운로드 토큰 발급
@router.post("/download/token", response_model=TokenResponse)
def issue_token(payload: TokenRequest, request: Request):
    if not check_request_sign(payload.file_id, payload.nonce, payload.timestamp, payload.signature):
        write_log("TOKEN", request, payload.file_id, "FAIL", "invalid signature")
        raise HTTPException(status_code=403, detail="error")

    artifact = get_artifact(payload.file_id)
    if not artifact:
        write_log("TOKEN", request, payload.file_id, "FAIL", "artifact not found")
        raise HTTPException(status_code=404, detail="error")

    cleanup_tokens()

    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=config.TOKEN_TTL_SEC)
    expires_text = expires_at.strftime("%Y-%m-%d %H:%M:%S")

    ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    insert_token(token, payload.file_id, expires_text, ip, user_agent)
    write_log("TOKEN", request, payload.file_id, "OK", "issued", token)

    return {"token": token, "expires_in_sec": config.TOKEN_TTL_SEC}

# 파일 다운로드 
@router.get("/download/once/{token}")
def download_once(token: str, request: Request):
    token_row = get_token(token)
    if not token_row:
        write_log("DOWNLOAD", request, "-", "FAIL", "invalid or expired token", token)
        raise HTTPException(status_code=403, detail="error")

    artifact = get_artifact(token_row["file_id"])
    if not artifact:
        write_log("DOWNLOAD", request, token_row["file_id"], "FAIL", "artifact not found", token)
        raise HTTPException(status_code=404, detail="error")

    file_path = artifact["storage_path"]
    real_path = os.path.join(config.ARTIFACT_ROOT, file_path)
    if not os.path.isfile(real_path):
        write_log("DOWNLOAD", request, token_row["file_id"], "FAIL", "file not found", token)
        raise HTTPException(status_code=404, detail="error")

    if not use_token(token):
        write_log("DOWNLOAD", request, token_row["file_id"], "FAIL", "token already used", token)
        raise HTTPException(status_code=403, detail="error")

    write_log("DOWNLOAD", request, token_row["file_id"], "OK", file_path, token)

    return Response(
        headers={
            "X-Accel-Redirect": f"/protected/{file_path}",
            "Content-Type": "application/octet-stream",
            "Content-Disposition": f"attachment; filename={os.path.basename(file_path)}",
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        }
    )


