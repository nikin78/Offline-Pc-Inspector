# Dr.Soft NetClient6 관리번호 파싱 규칙 명세 (PARSING_RULES.md)

> **문서 성격:** `NetClientAssetReader` 구현을 위한 단일 진실 공급원(SSOT).
> **분석 기준일:** 2026-12-21 (개정판: 오프라인 드라이브 `E:\` [`TEST-WORKSTATION`] 및 로컬 `C:\` 교차 재검증 완료 — `n6agent.exe.log` `ComputerName` 폴백 **전면 폐기·사용 금지** 확정)
> **정답 및 오탐 원인 검증 상태:**
> - `C:\` 실측 결과, `n6clientui.exe.log`의 `"AssetNo"`(`<ASSET_NO>` 패턴)가 서버 자산 DB 기준 실제 관리번호임을 확인함.
> - 기존 Stage 1에서 `n6agent.exe.log`가 관리번호 폴백 소스로 오인된 원인은, 해당 샘플 PC(`C:\`)의 Windows `COMPUTERNAME`이 우연히 관리번호와 동일(`C: AssetNo == COMPUTERNAME`)했기 때문임.
> - 오프라인 드라이브 `E:\`(PC 이름: `TEST-WORKSTATION`, `n6clientui.exe.log` 미존재)와 `C:\` 전수 교차 분석 결과, `n6agent.exe.log`에는 애초에 `AssetNo` 필드가 존재하지 않으며 OS `ComputerName`만 기록됨을 100% 입증함.
> **예시 데이터:** 아래 로그 예시는 관찰된 구조를 바탕으로 합성한 값이다. 공개 문서에는 원본 개인·장비·조직 식별자를 기재하지 않는다.

---

## 0. 핵심 결론 요약 (Executive Summary)

1. **유일한 검증 평문 `AssetNo` 소스 확정 (`n6clientui.exe.log` 및 로테이션 `.1`~`.3` 전용):**
   - **허용 소스 (단일 확정 소스):** `X:\ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log` (미검출 시 `.1` → `.2` → `.3`, CP949, BOM 없음)
   - `NDbQuery::QueryData : ParseData() ([{...}])` 라인에 서버 자산 DB가 반환한 공식 **`"AssetNo"`** 키가 평문 JSON으로 기록됨 (`C:\` 실측 504줄 중 86회 검출).
   - `C:\` NetClient6 전체 83개 파일 및 `E:\` 전체 61개 파일(CP949/UTF-8/UTF-16LE) 전수 교차 검증 결과, **`n6clientui.exe.log`(.1~.3 포함) 외에 실제 `AssetNo`가 평문으로 저장되는 로컬 파일은 존재하지 않는다.**
2. **`ComputerName` 폴백 절대 사용 금지 및 `미검출` 반환 규칙 확정:**
   - **`n6agent.exe.log`의 `ComputerName` 필드(`InitConnRequest` / `KeyRequest` / `InitSystemInfo`) 및 Windows OS `ComputerName`은 관리번호 폴백으로 절대 사용 금지한다.**
   - `E:\` (`n6agent.exe.log` JSON 키 182종 전수 검사) 및 `C:\` (`n6agent.exe.log`~`.3`, `.99` JSON 키 202종 전수 검사) 모두 `AssetNo` 관련 키 **0건**으로 확인되었으며, 기록된 값은 100% OS `ComputerName`이다.
   - `n6clientui.exe.log`(.1~.3 포함)가 없거나 모든 유효 소스에서 `"AssetNo"`가 미검출이면 **`미검출`로 반환**한다. 로그 부재는 검사 시점에 디스크에서 확인한 상태다. PC 이름(`ComputerName`), `EquipCode`/`UID`, `EmpNo`/`LoginAccount`로 대체하지 않는다.
3. **역방향(최신 우선) 탐색 + 로테이션 폴백 규칙 유지:**
   - `n6clientui.exe.log`는 **끝줄(최신)부터 첫줄 방향으로 역방향 스캔**하여 **최초 유효 `"AssetNo"` 검출 즉시 중단**한다.
   - 기본 로그(`n6clientui.exe.log`)에서 미검출 시에만 숫자 로테이션 백업 순(**`.log.1` → `.log.2` → `.log.3`**)으로 역방향 탐색을 이어가며, 4개 파일 모두에서 유효값이 없으면 **`미검출`**을 반환한다.
4. **제외 및 금지 범위 최종 고정:**
   - **`n6agent.exe.log` (`ComputerName`) 관리번호 폴백 절대 금지.**
   - **SQLite DB(`cfg\n6cfg.db`, `grpa\cfg\n6cfg.db`) 파싱 제외:** 파일 헤더는 평문 SQLite 3이나 핵심 설정·키·정책 컬럼이 모두 Base64 16B 블록 암호문(알고리즘/키 미확인)이고 평문 테이블에 `AssetNo`가 없음. SQLite 파싱 및 SQLite NuGet 패키지 추가 금지.
   - **오프라인 `SOFTWARE` 하이브 로드 제외:** `HKLM\SOFTWARE\WOW6432Node\Dr.Soft\NetClient6`에 `AssetNo`가 저장되지 않음(잠금 위험 원천 제거).
   - **`EquipCode`/`UID` 및 `EmpNo`/`LoginAccount`/`latest_empno` 관리번호 대체 절대 금지:** 별도 보조 필드로만 분리 표기 가능.

---

## 1. 관리번호(`AssetNo`) 확정 탐색 순서 및 금지 규칙 (드라이브 루트 `X:` 기준)

### 1.1 허용 소스 vs 금지 소스 판정표

| 구분 | 대상 파일 및 필드 | 실제 저장 의미 | 관리번호(`AssetNo`) 소스 허용 여부 |
| :--- | :--- | :--- | :--- |
| **유일한 허용 소스** | `X:\ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log` (→ `.1`~`.3`) 내 `ParseData()` JSON `"AssetNo"` | 서버 자산 DB가 반환한 공식 PC 관리번호 | **허용 (유일한 검증 소스)** |
| **절대 금지 (오탐 유발)** | `X:\ProgramData\Dr.Soft\NetClient6\n6agent.exe.log` (→ `.1`~`.3`) 내 `ComputerName` (`InitConnRequest`, `KeyRequest`, `InitSystemInfo`) | 에이전트가 Windows OS에서 수집한 호스트명 (`TEST-WORKSTATION` 등) | **절대 사용 금지** (`AssetNo` 키 자체 미존재) |
| **절대 금지** | Windows 오프라인/라이브 `SYSTEM` 하이브 `ComputerName` | Windows OS 컴퓨터 이름 | **절대 사용 금지** (별도 `PC 이름` 컬럼 전용) |
| **절대 금지** | `n6agent.exe.log`의 `EquipCode` / 레지스트리 `UID` | NetClient6 내부 장비 식별자 (`<EQUIP_CODE>`, `<EQUIP_CODE>`) | **절대 사용 금지** (보조 식별자 전용) |
| **절대 금지** | `common.ini` `latest_empno` / `N6UI_mirror.ini` `LoginAccount` / JSON `EmpNo` | 사용자 사번 (`<EMPLOYEE_ID>`, `<EMPLOYEE_ID>`) | **절대 사용 금지** (보조 식별자 전용) |

### 1.2 확정 탐색 순서 (Early-Exit, 최신 우선)

모든 파일은 `X:\ProgramData\Dr.Soft\NetClient6\` (32/64비트 Windows 공통 경로) 기준으로 아래 순서대로만 탐색하며, **최초 유효 `"AssetNo"`가 검출되는 즉시 탐색을 중단**한다. 각 파일 내부는 항상 **마지막 줄(최신) → 첫 줄 역방향**으로 스캔한다.

| 단계 | 대상 상대 경로 (`X:\` 기준) | 파싱 대상 | 검출 시 결과 출처 태그 |
| :---: | :--- | :--- | :--- |
| **Step 1** | `ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log` | `NDbQuery::QueryData : ParseData()` JSON 배열 내 `"AssetNo"` | `n6clientui.exe.log (AssetNo 확정)` |
| **Step 2** | `ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log.1` | 동일 | `n6clientui.exe.log.1 (AssetNo 확정)` |
| **Step 3** | `ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log.2` | 동일 | `n6clientui.exe.log.2 (AssetNo 확정)` |
| **Step 4** | `ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log.3` | 동일 | `n6clientui.exe.log.3 (AssetNo 확정)` |
| **종료 (미검출)** | Step 1~4 전부 미존재 또는 유효 `"AssetNo"` 없음 | **폴백 없음 (`n6agent.exe.log` 및 OS `ComputerName` 참조 금지)** | **`미검출`** 반환 |

> **로테이션 근거:** `Program Files (x86)\NetClient6\#n6agent.properties`의 `logtype = 0` (`RollingFileAppender`), `maxFileSize = 2000000` (2MB), `maxBackupIndex = 3`, `path = C:\ProgramData` 설정 및 형제 로그 실측(`.log.1` = 가장 최근 백업, `.log.2` = 차순, `.log.3` = 가장 오래된 백업)에 따름.
> **경로 폴백 참고:** 기본 경로 `X:\ProgramData\Dr.Soft\NetClient6\`가 없을 경우 `X:\Program Files (x86)\NetClient6\#n6agent.properties` (32비트 OS: `X:\Program Files\NetClient6\#n6agent.properties`)의 `path = ...` 값을 참조하되 드라이브 문자만 `X:`로 치환해 `n6clientui.exe.log`(.1~.3) 존재 여부만 보조 확인 가능.

### 1.3 보조 식별자 및 설치 여부 확인 경로 (관리번호와 별도 분리 표시 전용)

| 용도 | 우선순위 | 대상 상대 경로 (`X:\` 기준) | 32/64비트 구분 | 추출 필드 (관리번호 대체 절대 금지) |
| :--- | :---: | :--- | :--- | :--- |
| **NetClient6 설치 판별** | 1 → 2 → 3 | `Program Files (x86)\NetClient6\` → `Program Files\NetClient6\` → `ProgramData\Dr.Soft\NetClient6\` | 64비트 → 32비트 → 공통 | 폴더 존재 여부로 `미설치` vs `미검출` 구분 |
| **장비코드 (`EquipCode`)** | 1 | `ProgramData\Dr.Soft\NetClient6\n6agent.exe.log` (미검출 시 `.1`~`.3`) | 32/64비트 공통 | `"EquipCode":"..."` (보조 필드 전용) |
| **사용자 사번 (`EmpNo`)** | 1 | `ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log` (미검출 시 `.1`~`.3`) | 32/64비트 공통 | `"EmpNo"`, `"Name"`, `"DeptName"`, `"LocationName"` |
| **사용자 사번 (`EmpNo`)** | 2 | `ProgramData\Dr.Soft\NetClient6\common.ini` | 32/64비트 공통 | `[userinfo]` → `latest_empno` (`E:\` 실측에서는 키 미존재) |
| **사용자 사번 (`EmpNo`)** | 3 | `Program Files (x86)\NetClient6\N6UI_mirror.ini` (32비트: `Program Files\...`) | 64비트 → 32비트 | `[n6bas]` → `LoginAccount` |

---

## 2. 저장 매체 전수 판정 및 `E:\` · `C:\` 교차 실측 결과

### 2.1 NetClient6 주요 파일별 저장 매체 판정 (`C:\` 및 `./samples/netclient` 기준)

| 파일 (드라이브 루트 기준 상대 경로) | 앞 16바이트(HEX) / BOM | 저장 매체 판정 | 인코딩 | 관리번호(`AssetNo`) 판정 |
| :--- | :--- | :--- | :--- | :--- |
| `ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log` | `32 30 32 36 2D 30 38 ...` (BOM 없음) | **평문 로그 (JSON 포함)** | **CP949** | **유일한 확정 소스 (`AssetNo` 86회)** — 서버 조회 공식 관리번호 |
| `ProgramData\Dr.Soft\NetClient6\n6agent.exe.log` (`.1`~`.3`, `.99`) | `32 30 32 36 2D ...` (BOM 없음) | 평문 로그 (JSON/구분자) | CP949 | **미포함 (폴백 절대 금지)** — `AssetNo` 키 0건, OS `ComputerName` 및 `EquipCode`만 기록 |
| `ProgramData\Dr.Soft\NetClient6\n6bas.dll.log` (`.1`~`.3`) | `32 30 32 36 2D ...` (BOM 없음) | 평문 로그 | CP949 | 미포함 (`E:\`/`C:\` 모두 `ParseData=0`, `AssetNo=0`) |
| `ProgramData\Dr.Soft\NetClient6\n6start.exe.log` (`.1`~`.3`), `n6sw.dll.log` (`.1`~`.5`), `n6dt.dll.log`, `n6hlp32.exe.log` (`.1`~`.5`), `n6hlp64.exe.log`, `n6hw.exe.log`, `n6hwd.dll.log`, `n6tray.exe.log`, `n6uinfo2.exe.log`, `n6app64.exe.log`, `n6agent2.exe.log`, `n6cmd02.dll.log`, `n6chatc.exe.log`, `nxExt01.dll.log` | `32 30 32 36 2D ...` (BOM 없음) | 평문 로그 | CP949/ASCII | 미포함 (`C:\`·`E:\` 전수 스캔 결과 `AssetNo` 0건) |
| `ProgramData\Dr.Soft\NetClient6\common.ini` | `5B 75 73 65 72 69 6E ...` (BOM 없음) | 평문 INI | ASCII/CP949 | 미포함 (`Exec_WebAssetUI`, `latest_empno`만 기록) |
| `ProgramData\Dr.Soft\NetClient6\Agent.dat`, `System.dat` | `FF FE 7B 00 ...` (UTF-16LE BOM) | 평문 JSON | UTF-16LE (BOM) | 미포함 (DLL/드라이버 버전 목록) |
| `Program Files (x86)\NetClient6\cfg\n6cfg.db`, `grpa\cfg\n6cfg.db` | `53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00` | 평문 SQLite 3 (내부 컬럼 암호화) | SQLite `UTF-16le` | **제외** — 핵심 컬럼 Base64 16B 블록 암호문(키 미확인), 평문 `AssetNo` 없음 |
| `Program Files (x86)\NetClient6\cfg\n6hw.dat`, `n6hw1.dat`, `n6sw1~3,8.dat`, `temp\n6sw6.dat` | `FF FE 7B 00 ...` (UTF-16LE BOM) | 평문 JSON | UTF-16LE (BOM) | 미포함 (하드웨어·SW 인벤토리 데이터) |
| `Program Files (x86)\NetClient6\cfg\nc6_client.dps`, `cfg\*.enc` | Base64 / 암호화 바이너리 | 암호화 파일 | 미확인 | **제외** (복호화 알고리즘/키 미확인) |
| `Program Files (x86)\NetClient6\#n6agent.properties`, `N6UI.ini`, `N6UI_mirror.ini` | BOM 없음 | 평문 INI | CP949/ASCII | 미포함 (`N6UI_mirror.ini`에 `LoginAccount`와 `asset_info_url=...&equipCode={0}` 템플릿만 존재) |
| `Program Files (x86)\NetClient6\n6agent.mt`, `swrpt01.tpl` | UTF-16LE BOM / UTF-8 BOM | 정적 UI 사전 / 리포트 템플릿 | UTF-16LE / UTF-8 | **정적 리소스 (실값 아님)** — UI 라벨 `"자산번호"`/`"AssetNo"` 및 치환자 `{A40B138E-31A8:ASSET_NO}`만 존재 |
| `Program Files (x86)\NetClient6\n6fpdll.dll.log`, `n6fsdll.dll.log`, `nxpmdll.dll.log(.1)`, `nxipcdll.dll.log`, `nxipc64.dll.log`, `ncpow*.log` | `FF FE 28 00 ...` (UTF-16LE BOM) | 평문 로그 | UTF-16LE (BOM) | 미포함 (`AssetNo` 0건) |
| `_reg_export\HKLM_SOFTWARE_DrSoft.reg`, `HKLM_WOW6432_DrSoft.reg` | `FF FE 57 00 ...` (UTF-16LE BOM) | 레지스트리 | UTF-16LE (BOM) | **제외** — `AssetNo` 없음 (`UID`=`EquipCode`, `InstalledDir`, 암호화 값만 존재) |

### 2.2 오프라인 드라이브 `E:\` (`TEST-WORKSTATION`) vs `C:\` 교차 재검증 실측 요약 (2026-12-21)

모든 파일은 `FileAccess.Read` + `FileShare.ReadWrite | FileShare.Delete`로 읽기 전용 접근하여 CP949, UTF-8, UTF-16LE 3종 인코딩으로 전수 검사함.

| 비교 항목 | 오프라인 대상 `E:\` (`TEST-WORKSTATION`) | 현재 PC `C:\` (참고 기준) |
| :--- | :--- | :--- |
| **ProgramData 파일 수** | `E:\ProgramData\Dr.Soft\NetClient6\` **24개** (최근 수정: `2026-10-30 10:30:50`) | `C:\ProgramData\Dr.Soft\NetClient6\` **42개** (최근 수정: `2026-12-21`) |
| **설치 경로 비-바이너리 스캔 수** | `E:\Program Files (x86)\NetClient6\` **37개** (총 61개 전수 스캔; `Users\*\AppData` Dr.Soft 없음) | `C:\Program Files (x86)\NetClient6\` **41개** (총 83개 전수 스캔) |
| **`n6clientui.exe.log` 존재 여부** | **미존재 (없음)** — 실행 파일 `n6clientui.exe` (`2022-07-05 09:05:08`, 3,954,928B) 설치 확인 | **존재** (`253,915B`, 마지막 수정: `2026-12-07 21:37:53`, `"AssetNo"` 86회 검출) |
| **`n6agent.exe.log` 실측** | 256,186B / 2,133줄 (`2026-10-27 14:11:25` ~ `2026-10-30 10:30:50`), JSON 키 **182종** 중 `AssetNo` 키 **0건**. `TEST-WORKSTATION`만 18회(6세션 × 3포맷) 기록 | `.log`~`.3`, `.99` 5개 파일(총 ~3.37MB), JSON 키 **202종** 중 `AssetNo` 키 **0건**. `C:`의 `AssetNo` 문자열과 동일한 값이 찍힌 이유는 `COMPUTERNAME == AssetNo`였기 때문 |
| **기타 로그/설정/`.dat` 내 `AssetNo` 실값** | **0건 (전무)** — `n6agent.mt`/`swrpt01.tpl`의 정적 라벨·플레이스홀더 외 실값 없음 | **0건 (전무)** — `n6clientui.exe.log` 외 82개 파일 어디에도 `AssetNo` 실값 없음 |
| **보조 식별자 확인 (대체 금지)** | `EquipCode`: `<EQUIP_CODE>` (`n6agent.exe.log`), `LoginAccount`: `<EMPLOYEE_ID>` (`N6UI_mirror.ini`), `common.ini`: `Exec_WebAssetUI=0`만 존재 | `EquipCode`: `<EQUIP_CODE>`, `EmpNo`/`latest_empno`/`LoginAccount`: `<EMPLOYEE_ID>` |
| **최종 파싱 기대 결과** | **`미검출`** (PC 이름 `TEST-WORKSTATION` 출력 금지) | **`<ASSET_NO>`** (`n6clientui.exe.log`에서 확정 추출) |

---

## 3. 확정 파싱 규칙, 견고성 규격 및 실측 증거

### 공통 파일 읽기 규격
- **열기 옵션:** `FileMode.Open`, `FileAccess.Read`, `FileShare.ReadWrite | FileShare.Delete` (대상 드라이브 읽기 전용 보장 + Live OS `C:` 실행 중 공유 위반 방지)
- **문자 인코딩:** `Encoding.GetEncoding(949)` (CP949, BOM 없음). 앱 시작 시 `Encoding.RegisterProvider(CodePagesEncodingProvider.Instance)` 필수 등록.
- **탐색 방향:** 파일 내 모든 라인을 읽어 **마지막 줄부터 첫 줄 방향으로 역방향 순회**하여 최초 유효값 검출 즉시 중단 (비정상 초대용량 파일 방어를 위해 단일 파일 크기 상한 예: 20MB 초과 시 끝부분 tail 읽기 권장).
- **무효값 필터링 공통 규칙:** 추출 후 `.Trim()` 적용. `null`, 빈 문자열 `""`, 공백 전용 문자열, `"NULL"`, `"(NULL)"` (대소문자 무시)은 무효값으로 간주해 건너뛰고 이전 라인 탐색을 계속한다.

---

### 3.1 [유일한 허용 소스·확정] `n6clientui.exe.log` (→ `.1` → `.2` → `.3`) 파싱 규칙

- **인코딩 실측 증거:** 파일 앞 3바이트 `32 30 32` (`"202"`), 엄격한 UTF-8 디코딩 시 `DecoderFallbackException` 발생, 제품 표준 한글 라벨 `"사번"`(`"AgentLabelUserNo":"사번"`)이 CP949 바이트열 `BB E7 B9 F8`으로 43회 기록됨.
- **파싱 대상 라인 필터:** 라인에 `NDbQuery::QueryData`와 `ParseData()`가 모두 포함된 라인만 검사 (역방향 순회).
- **2단계 견고성 파싱 알고리즘 (JSON 전체 요소 탐색 + 정규식 폴백):**
  1. **1차 (JSON 정식 파싱):** 아래 정규식으로 `ParseData()` 괄호 안의 JSON 배열 문자열을 추출한다:
     ```regex
     NDbQuery::QueryData\s*:\s*ParseData\(\)\s*\((\[.*\])\)\s*$
     ```
     - 추출된 JSON 배열을 `System.Text.Json.JsonDocument.Parse()`로 파싱하고, `RootElement.ValueKind == JsonValueKind.Array`이면 **배열 내 모든 요소(`foreach (var elem in root.EnumerateArray())`)를 순회**한다(`root[0]`만 보지 않음).
     - 각 요소가 `JsonValueKind.Object`이고 `"AssetNo"` 프로퍼티가 존재하며 `JsonValueKind.String`이고 유효값(공백/`null`/`NULL`/`(NULL)` 아님)이면 즉시 채택하고 탐색을 중단한다. (선택적으로 동일 객체의 `EmpNo`, `Name`, `DeptName`, `LocationName` 등 보조 메타데이터를 함께 수집)
     - 참고: 빈 배열 `([])` (41회) 및 SW 목록 응답(`"Id"`, `"LicenseCode"` 포함, 40회)에는 `"AssetNo"`가 없으므로 자연히 통과된다.
  2. **2차 (정규식 폴백 — 로그 잘림·비표준 이스케이프 방어):**
     - 라인이 중간에 잘려 1차 정규식의 닫는 `])` 매칭이 실패했거나, `JsonDocument.Parse()`에서 `JsonException`이 발생한 경우에 한해 **동일 라인에 대해 아래 정규식 폴백을 적용**한다:
       ```regex
       "AssetNo"\s*:\s*"([^"]+)"
       ```
     - 매칭된 그룹 1이 유효값이면 즉시 채택하고 탐색을 중단한다.
- **최종 미검출 처리:** `n6clientui.exe.log`, `.1`, `.2`, `.3` 4개 파일이 모두 없거나 유효한 `"AssetNo"`가 한 건도 검출되지 않으면, 다른 파일이나 OS `ComputerName`으로 폴백하지 않고 **반드시 `미검출`을 반환**한다.

#### 실측 구조와 합성 예시 (`C:\ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log`, 총 504줄 중 86회 검출, 민감정보 마스킹)
- **Shape A (43회 — L11, L27, ..., L404, L499):**
  ```text
  L499: [INFO] n6clientui.exe NDbQuery::QueryData : ParseData() ([{"EmpNo":"TEST-EMPLOYEE","AssetNo":"TEST-ASSET","AssetEnable":"False","AgentLabelUserNo":"사번"}])
  ```
- **Shape B (43회 — L12, L28, ..., L405, L500):**
  ```text
  L500: [INFO] n6clientui.exe NDbQuery::QueryData : ParseData() ([{"EmpNo":"TEST-EMPLOYEE","AssetNo":"TEST-ASSET","LocationName":"TEST-LOCATION","LoginAccount":"TEST-EMPLOYEE"}])
  ```

---

### 3.2 [사용 금지 확정] `n6agent.exe.log` (`ComputerName`) 폴백 금지 근거 및 실측 증거

- **금지 판정:** `n6agent.exe.log` (및 `.1`~`.3`, `.99`)는 관리번호(`AssetNo`) 파싱 대상으로 **절대 사용하지 않는다.**
- **확정 근거:**
  1. `E:\ProgramData\Dr.Soft\NetClient6\n6agent.exe.log` (2,133줄, JSON 키 182종) 및 `C:\ProgramData\Dr.Soft\NetClient6\n6agent.exe.log*` 5개 파일 (JSON 키 202종) 전수 검사 결과 `AssetNo` / `Asset_No` / `AssetCode` / `관리번호` / `자산번호` 필드가 **단 1건도 존재하지 않음**.
  2. `n6agent.exe.log`에 기록되는 아래 3개 포맷은 모두 에이전트가 Windows OS에서 읽어 서버에 보고하는 **호스트명(`ComputerName`)**이며, PC 이름이 관리번호와 다르게 설정된 `E:\`에서 6개 세션 × 3개 포맷 = 18회 전량이 `TEST-WORKSTATION`로 기록됨:
     - `NKeyHwInfo::InitSystemInfo:` (`L37`, `L115`, `L268`, `L496`, `L1063`, `L1886` — 6회)
     - `NAgentKeyRequest::KeyRequest: Key request Data:` 내 `\"ComputerName\":\"TEST-WORKSTATION\"` (`L46`, `L124`, `L277`, `L505`, `L1072`, `L1895` — 6회)
     - `NAgentInitConn::InitConnRequest: InitConn Req Data:` 내 `"ComputerName":"TEST-WORKSTATION"` (`L52`, `L127`, `L280`, `L508`, `L1075`, `L1898` — 6회)
  3. 따라서 `n6agent.exe.log`의 `ComputerName`을 관리번호 폴백으로 채택하면, `n6clientui.exe.log`가 없는 오프라인 PC에서 Windows PC 이름(`TEST-WORKSTATION` 등)이 관리번호로 오탐 출력되는 치명적 버그가 발생한다.

#### `E:\ProgramData\Dr.Soft\NetClient6\n6agent.exe.log` 오탐 재현에 사용한 로그 구조의 합성 예시
```text
L1886: [INFO] n6agent.exe NKeyHwInfo::InitSystemInfo: <9> <TEST-ID><TEST-MODEL><TEST-VENDOR><TEST-SERIAL><TEST-FIRMWARE><TEST-VENDOR><Desktop><TEST-WORKSTATION>
L1895: [INFO] n6agent.exe NAgentKeyRequest::KeyRequest: Key request Data: {"CmdData":"{\"ComputerName\":\"TEST-WORKSTATION\"}","EquipCode":"TEST-EQUIPMENT"}.
L1898: [INFO] n6agent.exe NAgentInitConn::InitConnRequest: InitConn Req Data: {"ComputerName":"TEST-WORKSTATION"}.
```

---

### 3.3 보조 식별자 파싱 규칙 (별도 필드 전용, 관리번호 대체 절대 금지)

1. **`EquipCode` (NetClient6 내부 장비코드):**
   - 경로: `n6agent.exe.log` (→ `.1`~`.3`, 역방향 탐색)
   - 정규식: `"EquipCode"\s*:\s*"([^"]+)"`
   - 실측 증거: `C:\` (`<EQUIP_CODE>`), `E:\` (`<EQUIP_CODE>`, `L47`/`L125` 등 `RespondData = {"EquipCode":"<EQUIP_CODE>","KeyPath":"..."}`).
2. **`EmpNo` / `LoginAccount` (사용자 사번):**
   - 1순위: `n6clientui.exe.log`의 `ParseData()` JSON 내 `"EmpNo"` / `"LoginAccount"`
   - 2순위: `ProgramData\Dr.Soft\NetClient6\common.ini` `[userinfo]` → `latest_empno`
   - 3순위: `Program Files (x86)\NetClient6\N6UI_mirror.ini` (32비트: `Program Files\...`) `[n6bas]` → `LoginAccount`

---

## 4. 제외 범위 및 금지 사항 최종 확정 (Out-of-Scope / Non-Negotiable)

Stage 2(`ARCH_CONTRACT.md`) 및 Stage 3(`NetClientAssetReader`) 구현 시 아래 4가지는 **절대 준수 금지·제외 범위**로 고정한다.

1. **`ComputerName` 필드의 관리번호 폴백 절대 사용 금지:**
   - `n6agent.exe.log`의 `ComputerName` (`InitConnRequest` / `KeyRequest` / `InitSystemInfo`) 및 Windows `SYSTEM` 하이브/OS의 `ComputerName`을 관리번호 폴백으로 **절대 사용하지 않는다.**
   - 검증된 실제 `AssetNo` 소스(`n6clientui.exe.log` 및 `.1`~`.3`)에서 미검출 시 **반드시 `미검출`로 반환**한다.
2. **SQLite DB (`n6cfg.db`) 파싱 완전 제외:**
   - `Program Files (x86)\NetClient6\cfg\n6cfg.db` 및 `grpa\cfg\n6cfg.db`는 앞 16바이트가 평문 `SQLite format 3\0`이나 핵심 설정/키/정책 컬럼이 모두 Base64 16B 블록 암호문(알고리즘/키 미확인)이고 평문 테이블에 `AssetNo`가 없음.
   - `Microsoft.Data.Sqlite` 등 SQLite 패키지 의존성을 추가하지 않으며, 오프라인 드라이브의 `n6cfg.db`를 열지 않음(WAL/SHM 잠금 위험 원천 제거).
3. **오프라인 `SOFTWARE` 하이브 로드 완전 제외:**
   - `HKLM\SOFTWARE\Dr.Soft` 및 `HKLM\SOFTWARE\WOW6432Node\Dr.Soft\NetClient6`에 `AssetNo`가 저장되지 않으므로 `SOFTWARE` 하이브를 마운트하지 않음.
4. **`EquipCode`/`UID` 및 `EmpNo`/`LoginAccount`의 관리번호 대체 절대 금지:**
   - `n6clientui.exe.log`(.1~.3)에서 `AssetNo`가 미검출되더라도 절대 `AssetNo` 칸에 `EquipCode`/`UID`/`EmpNo`/`LoginAccount`를 대체 기입하지 않고 `미검출`로 반환함(별도 보조 컬럼으로만 분리 표기 가능).

---

## 5. 예상 예외 케이스 및 처리 지침

| 예외 케이스 | 발생 원인 | 확정 처리 동작 (크래시 금지, 예외 격리) |
| :--- | :--- | :--- |
| **1. NetClient6 미설치** | `ProgramData\Dr.Soft\NetClient6` 및 `Program Files (x86)\NetClient6`(32비트: `Program Files\NetClient6`) 모두 미존재 | 상태를 `미설치`로 표시하고 관리번호 미검출/공란 처리. 나머지 OS/네트워크 항목 정상 출력. |
| **2. UI 로그 부재** | 검사 시 `n6clientui.exe.log`(`.1`~`.3` 포함)가 디스크에 없음 | **`미검출`** 상태와 로그 부재를 표시한다. 보존된 파일만으로 과거 UI 실행 여부를 판단할 수 없다. |
| **3. 로그 로테이션 직후 최신 파일 공백** | `n6clientui.exe.log`가 2MB 도달 직후 로테이션되어 대상 라인이 아직 기록되지 않은 경우 | `n6clientui.exe.log` → `.log.1` → `.log.2` → `.log.3` 순으로 역방향 폴백 탐색, 최초 유효 `"AssetNo"` 발견 즉시 중단. 모두 미검출이면 **`미검출`** 반환. |
| **4. 미등록 / 공백 / `null` / `(NULL)`** | `"AssetNo":null`, `"AssetNo":""`, `"AssetNo":"NULL"`, `"AssetNo":"(NULL)"` 기록 | 무효값으로 간주해 건너뛰고 이전 라인/백업 파일 탐색 지속. 전량 무효 시 **`미검출`** 반환 (`ComputerName`/`EquipCode`/`EmpNo` 대체 금지). |
| **5. 로그 잘림 / 비표준 이스케이프 / 손상** | 비정상 종료로 `ParseData()` JSON 라인이 중간에 잘렸거나 제어문자·비표준 이스케이프가 섞인 경우 | 1차 `JsonDocument.Parse()` 실패 또는 닫는 괄호 누락 시 **해당 라인에 정규식 폴백(`"AssetNo"\s*:\s*"([^"]+)"`) 적용**. 그래도 미검출이면 라인 단위 `try/catch`로 건너뛰고 이전 라인 계속 탐색. |
| **6. Live OS(`C:`) 실행 중 파일 잠금** | 현재 실행 중인 PC에서 `n6clientui.exe`가 로그 파일 쓰기 핸들을 점유 중 | `FileAccess.Read` + `FileShare.ReadWrite | FileShare.Delete`로 열어 공유 위반(`IOException`) 방지. |
| **7. SQLite WAL 파일 동반 여부** | `n6cfg.db`의 WAL 도입 가능성 | `n6cfg.db`를 열지 않으므로 WAL/SHM 파일 생성·잠금 영향 없음. |
| **8. NTFS 접근 거부 (ACL) / BitLocker 잠김** | `ProgramData` ACL 제한(`UnauthorizedAccessException`) 또는 BitLocker 잠금 볼륨 | `SeBackupPrivilege` 활성화 상태에서 읽기 전용 접근 시도; 실패 시 사유(`접근 거부` / `볼륨 잠김`)만 표시하고 절대 ACL/소유권 변경 금지. |

---

## 6. 읽기 전용 실측 검증 결과 요약

- **검증 대상 및 방식:** 오프라인 드라이브 `E:\` (61개 파일) 및 현재 PC `C:\` (83개 파일) — 원본 파일 무수정, 임시 파일 미생성, `FileAccess.Read` + `FileShare.ReadWrite | FileShare.Delete` 메모리 내 읽기 전용 전수 검증 (CP949 / UTF-8 / UTF-16LE).
- **`C:\` 검증 결과:** `n6clientui.exe.log` `L500`에서 JSON 정식 파싱으로 `AssetNo = <ASSET_NO>` 즉시 검출(총 86건 일관 일치). 그 외 82개 파일에서 실제 `AssetNo` 키 및 평문 저장소 0건 확인 (`n6agent.exe.log*`의 202개 JSON 키 중 `AssetNo` 0건).
- **`E:\` (`TEST-WORKSTATION`) 검증 결과:** `n6clientui.exe.log`(`.1`~`.3` 포함) 미존재. `n6agent.exe.log` (2,133줄, 182개 JSON 키)에는 `AssetNo` 키 0건이며 OS `ComputerName = TEST-WORKSTATION`만 18회(6세션 × 3포맷) 기록됨. `E:\` 전체 61개 파일 어디에도 실제 관리번호 평문 미존재 → 최종 판정 **`미검출`**.
- **공개 예시:** JSON 필드명과 로그 모양을 재현한 합성 값을 사용했다.

## 7. 외장 Disk 2와 현재 Windows 교차 검증 (2026-12-22)

- **외장 Disk 2 파티션 3:** NetClient6 설치 경로, 제품 데이터 및 사용자 프로필 안의 제품 경로를 확인했다. 제품 파일 950개를 식별했고 이 중 로그·설정 등 평문 파일 117개를 읽었다. `#n6agent.properties`가 가리키는 로그 경로는 `ProgramData\Dr.Soft\NetClient6`이었다. `n6clientui.exe.log` 및 회전본, 실값이 있는 `AssetNo` 필드, 제시된 관리번호 형식과 일치하는 문자열은 0건이었다. `n6agent.exe.log`에는 2026-09-09자 연결 관련 기록이 있고, 에이전트·트레이·시작 프로그램의 Prefetch 항목도 있었다.
- **제품 레지스트리:** 외장 디스크 `SOFTWARE` 사본에서 NetClient6 관련 키 3개, 평문 문자열 값 17개를 확인했다. 관리번호 이름이나 형식과 일치하는 값은 없었다. 사본 하이브는 첫 시도에 언로드했고 외장 볼륨은 오프라인으로 복원했다.
- **현재 Windows `C:\`:** `n6clientui.exe.log` 500번째 줄의 `ParseData()` 응답에서 관리번호를 검출했다. 86개 `AssetNo` 필드가 제시된 형식과 일치했다. 검출된 값은 현재 PC 이름과 달랐고, 과거 에이전트 로그의 PC 이름 중 같은 값이 있었다.
- **형식 확인:** `\AC[0-9]{6}[A-Z][0-9]\z`는 `C` + 숫자 6개 + 영문자 1개 + 숫자 1개(예시 접미사 `H1`)를 검사하는 진단용 정규식이다. 현장에서 이 형식을 만족하는 과거 `ComputerName`도 발견됐으므로, 확정 출처의 `AssetNo` 필드만 채택한다. 접미사별 기종 매핑은 이번 검사 범위에 포함하지 않았다.
