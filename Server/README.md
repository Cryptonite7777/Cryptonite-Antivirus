# Server

FastAPI 기반 업데이트 서버입니다.  
앱/룰 최신 정보를 제공하고, HMAC 요청 검증 후 1회용 다운로드 토큰을 발급합니다.

## Overview

서버는 클라이언트가 직접 파일 경로에 접근하지 않도록 업데이트 흐름을 제어합니다.

- 최신 app/rules metadata 제공
- manifest signature 생성
- HMAC 기반 다운로드 토큰 요청 검증
- 1회용 다운로드 토큰 발급 및 사용 처리
- Nginx X-Accel-Redirect 기반 파일 전송

FastAPI는 요청 검증과 토큰 처리를 담당하고, 실제 파일 전송은 Nginx가 처리합니다.

## API Flow

| Method | Path | Role |
|---|---|---|
| `GET` | `/v1/release` | 최신 app/rules metadata와 manifest signature 반환 |
| `POST` | `/v1/download/token` | HMAC 요청 검증 후 1회용 다운로드 토큰 발급 |
| `GET` | `/v1/download/once/{token}` | 토큰 검증 후 Nginx에 파일 전송 전달 |

## Description

### Manifest 

`/v1/release` 요청 시 서버는 최신 app/rules 정보를 조회하고, metadata에 대한 서명을 함께 반환합니다.

```text
Server
  -> artifacts 조회
  -> release_id 생성
  -> release_id + artifacts 기준 manifest 생성
  -> MANIFEST_SECRET으로 HMAC-SHA256 서명 생성
  -> metadata + manifest_sig 반환

Client
  -> metadata 수신
  -> 동일한 기준으로 manifest_sig 재계산
  -> 서버 manifest_sig와 비교
  -> 일치하면 update metadata로 사용
```

### Download Token 

클라이언트는 파일 다운로드 전에 `file_id`, `nonce`, `timestamp`를 기준으로 요청 서명을 생성합니다.

```text
Client
  -> file_id 선택
  -> nonce 생성
  -> timestamp 생성
  -> "file_id:nonce:timestamp" 문자열 생성
  -> HMAC_SECRET으로 HMAC-SHA256 signature 생성
  -> file_id, nonce, timestamp, signature 전송

Server
  -> timestamp 허용 범위 확인
  -> nonce 재사용 여부 확인
  -> 동일한 문자열로 signature 재계산
  -> 클라이언트 signature와 비교
  -> artifact 존재 확인
  -> 1회용 download token 발급
```

### Once Download

```text
Client
  -> download token으로 파일 요청

Server
  -> token 존재 여부 확인
  -> token 만료 여부 확인
  -> used 상태 확인
  -> artifact 파일 존재 확인
  -> token used 처리
  -> X-Accel-Redirect 반환

Nginx
  -> 내부 protected 경로에서 실제 파일 전송
```

## Database

![Database](../img/db.png)

`download_tokens.file_id`는 `artifacts.file_id`를 참조합니다.  
하나의 artifact에 여러 download token이 발급될 수 있는 1:N 구조입니다.

스키마는 `schema.sql`에 정리되어 있습니다.

```bash
mysql -u USER -p DBNAME < schema.sql
```

## Important Files

| File | Role |
|---|---|
| `app.py` | FastAPI 앱 생성 및 router 등록 |
| `update_api.py` | release, token, once download API 처리 |
| `security.py` | HMAC 검증, nonce 확인, manifest signature 생성 |
| `db.py` | MySQL 연결 및 query 처리 |
| `config.py` | `.env` 기반 서버 설정 로드 |
| `publish.py` | app/rules artifact 등록 |
| `schema.sql` | 공개용 DB 테이블 생성 스키마 |
| `.env.example` | 서버 환경 변수 예시 |

## Nginx

파일 다운로드는 FastAPI가 직접 처리하지 않고 Nginx로 전달합니다.

FastAPI는 검증이 끝난 뒤 아래 헤더를 반환합니다.

```text
X-Accel-Redirect: /protected/{storage_path}
```

Nginx에는 아래와 같은 internal location이 필요합니다.

```nginx
location ^~ /protected/ {
    internal;
    alias /path/to/artifacts/;
}
```

`internal` 설정이 있기 때문에 외부 사용자는 `/protected/` 경로로 직접 접근할 수 없습니다.  
정상적인 token 검증을 통과한 요청만 FastAPI를 통해 파일 다운로드로 이어집니다.

## Publish

앱/룰 파일은 `publish.py`로 DB에 등록합니다.

```bash
python publish.py --component app --version 1.0.0 --min-client-version 1.0.0
python publish.py --component rules --version 1.0.0 --min-client-version 1.0.0
```

파일은 아래 구조에 있어야 합니다.

```text
artifacts/
├─ app/stable/1.0.0/app.zip          # AntiVirus.exe를 압축한 업데이트 파일
├─ app/stable/1.0.0/AntiVirus.exe    # app.zip 내부 실행 파일 해시 검증용
└─ rules/stable/1.0.0/rules.zip      # YARA 룰셋 압축 파일
```

## Run

```bash
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 8000 --proxy-headers
```

## Note

- HMAC secret, manifest secret, DB 접속 정보는 `.env.example`에 예시 값으로만 정리했습니다.
- 실제 artifact 파일과 다운로드 로그는 저장소에 포함하지 않았습니다.