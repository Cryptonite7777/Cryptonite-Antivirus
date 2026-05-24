# Antivirus

## Overview

클라이언트는 YARA 룰을 기준으로 파일을 검사하고, 탐지 결과를 JSON 리포트로 저장합니다.  
탐지 항목은 룰의 성격에 따라 `detected`, `suspicious` 기준으로 분류되며, 점수 기반으로 검사 결과를 판단하도록 구성했습니다.

서버는 앱/룰 최신 버전 정보를 제공하고, HMAC 기반 요청 검증 후 1회용 다운로드 토큰을 발급합니다.  
클라이언트는 서버에서 받은 metadata를 기준으로 필요한 파일만 요청하고, 다운로드된 파일은 SHA-256 검증 후 적용합니다.

전체 구조는 클라이언트 검사 기능, 업데이트 검증 흐름, 서버 배포 구조를 하나의 흐름으로 연결하는 것을 목표로 설계했습니다.

## Architecture

![Architecture](img/architecture.png)

## Demo

- Demo Video: https://youtu.be/80ivAsHsTY8
- Download Page: https://k3rn3l.net/

## Document

해당 프로젝트의 상세 구조는 아래 문서를 참고해주세요.

- [Client Document](Client/README.md)
- [Server Document](Server/README.md)

## Note

실제 서버 주소와 키 데이터는 제외했습니다.  
사용하려면 아래 위치의 예시 값을 본인 환경에 맞게 채워야 합니다.

- `Client/header/ConfigData.h`: `Enc...` 계열 서버 주소, User-Agent, API path, 등
- `Client/cpp/SecurityUtils.cpp`: `Key Data` 영역의 문자열 복호화 키 데이터

Server 실행 설정은 다음 파일을 기준으로 작성하면 됩니다.

- `Server/.env.example`: MySQL 접속 정보, HMAC secret, manifest secret, artifact 경로, 로그 경로


