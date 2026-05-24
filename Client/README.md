# Client

Windows 환경에서 동작하는 YARA 기반 파일 검사 클라이언트입니다.  
파일 검사, 탐지 결과 리포트 생성, 룰/앱 업데이트, 다운로드 파일 무결성 검증을 담당합니다.

## Overview

클라이언트는 실행 시 서버에서 최신 정보를 확인하고, 필요한 경우 룰 또는 앱을 업데이트한 뒤 파일 검사를 수행합니다.

검사는 YARA 룰을 기준으로 진행되며, 룰은 `Detection`과 `Suspected`로 구분됩니다.  
확실한 탐지 룰에 매칭된 파일은 `detected`로 분류하고, 의심 룰은 태그별 점수를 합산해 기준 점수 이상일 때 `suspicious`로 분류합니다.

## Flow

### 실행 흐름

```text
프로그램 실행
  -> 로컬 설정 확인
  -> 서버에서 최신 metadata 수신
  -> metadata 서명 검증
  -> 룰 업데이트 필요 여부 확인
  -> 앱 업데이트 필요 여부 확인
  -> 검사 메뉴 출력
  -> YARA 룰 로드
  -> 파일 검사 수행
  -> JSON 리포트 저장
```

### 앱 업데이트 흐름

```text
새 앱 버전 확인
  -> 업데이트 파일 다운로드
  -> zip 파일 해시 검증
  -> 실행 파일 해시 검증
  -> Updater.exe 실행
  -> 기존 AntiVirus.exe 종료 대기
  -> 새 파일로 교체
  -> setting.json 버전 갱신
  -> 새 AntiVirus.exe 실행
```

## YARA Scan

룰은 목적에 따라 아래처럼 구분합니다.

```text
Detection : 정확한 탐지 룰
Suspected : 의심 행위 및 포맷 기반 룰
```

검사 기준은 다음과 같습니다.

- 확장자와 파일 시그니처를 함께 확인해 `PE`, `DOC`, `WEB`, `SCRIPT` 타입으로 분류
- 분류된 파일 타입에 맞는 `Detection` 룰셋으로 우선 검사
- `Detection` 룰 매칭 시 `detected`로 처리
- `Detection` 룰에 매칭되지 않거나 확장자와 실제 파일 형식이 다르면 `Suspected` 룰셋으로 추가 검사
- `Suspected` 룰은 태그별 점수를 합산하고, mismatch 점수를 함께 반영
- 최종 점수가 기준 점수 이상이면 `suspicious`로 처리
- 접근 실패 또는 YARA 오류 파일은 `error.log`에 기록하고 다음 파일 검사 진행

점수 기준은 `ConfigData::Yara`에 정의되어 있습니다.

```text
Detect Score   : 100
Critical Tag   : 35
Suspicious Tag : 15
Generic Tag    : 5
Mismatch Bonus : 15
```

## Update

룰 업데이트와 앱 업데이트는 서버 metadata를 기준으로 판단합니다.

| 구분 | 처리 방식 |
|---|---|
| Rules Update | 룰 버전 비교 후 `rules.zip` 다운로드, SHA-256 검증, 압축 해제, 룰 디렉토리 교체, 캐시 초기화 |
| App Update | 앱 버전 비교 후 `app.zip` 다운로드, zip 해시 검증, 실행 파일 해시 검증, Updater 프로세스로 파일 교체 |

앱 업데이트는 실행 중인 EXE 교체 문제를 피하기 위해 `Updater.exe`가 별도로 처리합니다.

## Important Files

| File | Role |
|---|---|
| `main.cpp` | 프로그램 시작, 초기화, 업데이트 확인, 검사 메뉴 흐름 제어 |
| `cpp/ScanWalker.cpp` | 파일 순회, 파일 타입 분류, YARA 검사, 점수 계산 |
| `cpp/RuleLoader.cpp` | YARA 룰 컴파일 및 캐시 로드 |
| `cpp/YaraScanner.cpp` | YARA 파일 검사 수행 |
| `cpp/UpdateChecker.cpp` | 룰/앱 업데이트 필요 여부 판단 |
| `cpp/UpdateRulesService.cpp` | 룰 다운로드, 검증, 교체 처리 |
| `cpp/UpdateAppService.cpp` | 앱 다운로드, 검증, Updater 실행 |
| `cpp/UpdateApply.cpp` | 기존 프로세스 종료 대기 후 실행 파일 교체 |
| `cpp/WinHttpClient.cpp` | 서버와 metadata/token/download 통신 처리 |
| `cpp/SecurityUtils.cpp` | SHA-256, HMAC, manifest 검증, 문자열 복호화 처리 |
| `cpp/JsonIO.cpp` | metadata, setting, scan report JSON 처리 |
| `header/ConfigData.h` | 버전, 경로, 스캔 확장자, 암호화된 설정 데이터 정의 |

실행 중 생성되는 데이터는 아래 경로를 기준으로 관리됩니다.

```text
C:\ProgramData\CryptoniteAV\config\setting.json
C:\ProgramData\CryptoniteAV\rules\
C:\ProgramData\CryptoniteAV\cache\
C:\ProgramData\CryptoniteAV\reports\
C:\ProgramData\CryptoniteAV\staging\
```

## Requirements

### Development Environment

| 항목 | 내용 |
|---|---|
| OS | Windows |
| IDE | Visual Studio 2022 |
| Language | C++17 이상 |
| Platform | x64 |

### Libraries / SDK

| 항목 | 사용 목적 |
|---|---|
| Windows SDK | WinAPI, WinHTTP, BCrypt, WinTrust, Shell API 사용 |
| VMProtect SDK | 중요 문자열 처리 및 검증 로직 보호 처리 |
| YARA / libyara | YARA 룰 컴파일, 캐시 로드, 파일 검사 |
| nlohmann/json | metadata, setting.json, scan report JSON 처리 |
| OpenSSL / libcrypto | libyara 빌드 구성에 따라 필요한 의존성 |

사용되는 링크 라이브러리는 아래와 같습니다.

```text
winhttp.lib
bcrypt.lib
Crypt32.lib
Wintrust.lib
Shell32.lib
libyara.lib
libcrypto.lib
VMProtectSDK64.lib
```
  
`libyara` 빌드 구성에 따라 OpenSSL / libcrypto 의존성이 필요할 수 있습니다.

## Note

실제 서버와 연결되는 값은 저장소에 포함하지 않았습니다.

- `ConfigData::EncApp`: 서버 주소, User-Agent, API path, 등
- `SecurityUtils.cpp`: 문자열 복호화 키 데이터
- VMProtect 보호 처리는 빌드 후 별도 적용해야 합니다.
- 이 저장소의 코드만으로는 실제 배포 서버에 연결되지 않습니다.


