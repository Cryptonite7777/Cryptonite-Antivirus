import argparse
import hashlib
import os

import config
from db import get_conn

BUF_SIZE = 65536
PLATFORM = "win-x64"


def file_sha256(path: str) -> str:
    sha = hashlib.sha256()
    with open(path, "rb") as file:
        while True:
            data = file.read(BUF_SIZE)
            if not data:
                break
            sha.update(data)
    return sha.hexdigest()




def publish_artifact(component: str, version: str, channel: str, min_client_version: str) -> None:

    file_id = f"{component}-{channel}-{version}-{PLATFORM}"
    file_name = "app.zip" if component == "app" else "rules.zip"
    storage_path = f"{component}/{channel}/{version}/{file_name}"

    local_file_path = os.path.join(config.ARTIFACT_ROOT, storage_path)

    if not os.path.isfile(local_file_path):
        raise FileNotFoundError(local_file_path)

    file_size = os.path.getsize(local_file_path)
    file_hash = file_sha256(local_file_path)
    entry_hash = None

    if component == "app":
        entry_path = os.path.join(config.ARTIFACT_ROOT, component, channel, version, "AntiVirus.exe")
        if not os.path.isfile(entry_path):
            raise FileNotFoundError(entry_path)
        entry_hash = file_sha256(entry_path)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE artifacts SET is_latest=0 WHERE component=%s AND channel=%s AND is_latest=1",
                (component, channel),
            )
            cur.execute(
                """
                INSERT INTO artifacts (
                    file_id, component, version, channel, storage_path,
                    sha256, entry_sha256, size, min_client_version, is_latest
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,1)
                ON DUPLICATE KEY UPDATE
                    version=VALUES(version),
                    channel=VALUES(channel),
                    storage_path=VALUES(storage_path),
                    sha256=VALUES(sha256),
                    entry_sha256=VALUES(entry_sha256),
                    size=VALUES(size),
                    min_client_version=VALUES(min_client_version),
                    is_latest=1,
                    published_at=CURRENT_TIMESTAMP
                """,
                (
                    file_id,
                    component,
                    version,
                    channel,
                    storage_path,
                    file_hash,
                    entry_hash,
                    file_size,
                    min_client_version,
                ),
            )

    print("publish success")
    print(f"component: {component}")
    print(f"version: {version}")
    print(f"channel: {channel}")
    print(f"file_id: {file_id}")
    print(f"storage_path: {storage_path}")
    print(f"sha256: {file_hash}")
    if entry_hash:
        print(f"entry_sha256: {entry_hash}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--component", required=True, choices=["app", "rules"])
    parser.add_argument("--version", required=True)
    parser.add_argument("--channel", default=config.CHANNEL)
    parser.add_argument("--min-client-version", default="1.0.0")
    args = parser.parse_args()

    publish_artifact(
        args.component,
        args.version,
        args.channel,
        args.min_client_version,
    )


if __name__ == "__main__":
    main()
