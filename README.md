# Offline PC Inspector

외장 SSD나 HDD에 설치된 Windows의 PC 정보, 네트워크 설정, Dr.Soft NetClient6 관리번호를 조회하는 Windows 도구입니다. 대상 Windows를 부팅할 필요가 없습니다.

## 핵심 기능

- **Windows 식별 정보** — `SYSTEM` 하이브의 활성 ControlSet에서 PC 이름(NetBIOS), TCP/IP 호스트명, 도메인을 읽습니다. `NetSetup.log`에서 빈 값과 `NULL`, `(NULL)`을 건너뛰고 마지막 유효 가입 기록을 읽어 작업 그룹 또는 도메인 이력을 표시합니다.
- **NetClient6 관리번호** — CP949로 저장된 `n6clientui.exe.log`와 회전본 `.1`~`.3`을 최신 줄부터 확인해 `ParseData()`의 `AssetNo`를 읽습니다. `ComputerName`, `EquipCode`, 사번은 관리번호에 사용하지 않습니다.
- **네트워크 설정** — 레지스트리의 연결 이름과 TCP/IP 인터페이스를 GUID로 매칭합니다. 고정 IP를 상단에 강조하고 DHCP 기록, 다중 IP와 서브넷, 게이트웨이, DNS를 정리합니다. IP가 없는 어댑터는 화면에서 숨길 수 있습니다.
- **외장 볼륨** — 드라이브 문자가 없는 볼륨도 GUID로 감지합니다. Windows에서 오프라인으로 표시되고 `ERROR_NOT_READY`를 반환하는 지원 볼륨은 조회 시 `IOCTL_VOLUME_ONLINE`으로 임시 온라인 전환하고, 정리가 끝나면 다시 오프라인으로 돌립니다.
- **결과 활용** — 현재 Windows 볼륨을 Live OS 자가 테스트 대상으로 선택할 수 있습니다. 관리번호와 전체 요약을 클립보드에 복사하거나 UTF-8 BOM CSV로 누적 저장할 수 있습니다.

## 다운로드와 사용

**Windows 10 또는 11 x64**에서 관리자 권한(UAC)이 필요합니다. 배포본은 자체 포함 단일 실행 파일이므로 별도의 .NET 런타임 설치 없이 실행할 수 있습니다.

1. [GitHub Releases](https://github.com/nikin78/Offline-Pc-Inspector/releases)에서 `OfflinePcInspector.UI.exe`를 내려받거나 ZIP을 풀어 실행합니다.
2. UAC를 승인한 뒤 대상 드라이브 또는 볼륨을 선택하고 **조회**를 누릅니다. 장치를 다시 연결했다면 **새로고침**으로 목록을 갱신합니다.
3. 필요한 경우 결과를 복사하거나 **CSV에 누적 저장**을 누릅니다. `offline_pc_inventory.csv`가 실행 파일 옆에 생성됩니다.
4. 하단에 **안전 제거 가능**이 표시되고, 임시 온라인 조회를 했다면 **볼륨 오프라인 복원 완료**까지 표시됐는지 확인합니다. Windows에서 장치를 안전하게 제거한 뒤 분리합니다.

## 소스 빌드와 테스트

Windows x64에서 .NET 8 SDK를 사용합니다. 프로젝트에 서드파티 NuGet 패키지 의존성은 없습니다.

```powershell
dotnet build -c Release

dotnet publish src/OfflinePcInspector.UI/OfflinePcInspector.UI.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:DebugType=none -p:DebugSymbols=false -o publish/win-x64
```

출력은 `publish/win-x64/OfflinePcInspector.UI.exe`입니다. 배포 파일의 SHA-256은 릴리즈에 포함된 `SHA256SUMS.txt`와 대조할 수 있습니다.

CoreChecks에는 로컬 테스트 로그가 필요합니다. 아래 PowerShell 예시는 임시 폴더에 합성 로그를 만들고 검증기를 실행합니다.

```powershell
$fixtures = Join-Path ([IO.Path]::GetTempPath()) ("offline-inspector-checks-" + [guid]::NewGuid().ToString("N"))
$assetLog = Join-Path $fixtures 'netclient\ProgramData\Dr.Soft\NetClient6\n6clientui.exe.log'
$joinLog = Join-Path $fixtures 'windows\Windows\Debug\NetSetup.log'
New-Item -ItemType Directory -Path (Split-Path $assetLog), (Split-Path $joinLog) -Force | Out-Null
Set-Content -LiteralPath $assetLog -Encoding ASCII -Value (@('fixture') * 499 + 'NDbQuery::QueryData : ParseData() ([{"AssetNo":"TEST-ASSET"}])')
Set-Content -LiteralPath $joinLog -Encoding ASCII -Value "lpWorkgroup: 'TEST-WORKGROUP'"
dotnet tests/OfflinePcInspector.CoreChecks/bin/Release/net8.0-windows/OfflinePcInspector.CoreChecks.dll --samples $fixtures
```

## 안전 설계와 제약 사항

- **대상 파일 읽기 전용** — 오프라인 레지스트리는 다른 호스트 볼륨에 복사한 `SYSTEM` 하이브를 자동 로드해 읽습니다. 핸들은 `finally`에서 닫습니다. 언로드가 접근 거부로 실패하면 최대 3회 다시 시도합니다. Live OS 모드에서는 현재 레지스트리를 읽습니다.
- **임시 온라인의 범위** — 대상 볼륨의 경계와 물리 디스크를 확인하고 커널 쓰기 차단 상태에서 조회합니다. 앱이 임시 온라인으로 전환한 볼륨은 조회 후 분리하고 오프라인으로 복원합니다. 디스크 자체가 오프라인이면 상태를 안내합니다. 영구 드라이브 문자나 파티션 정보는 변경하지 않습니다.
- **CSV 쓰기 경계** — 볼륨 GUID 기준으로 실행 파일의 볼륨과 조회 대상이 같으면 저장을 차단합니다. 검사 대상과 분리된 호스트 볼륨에서 앱을 실행하세요. 단일 EXE의 네이티브 구성 요소도 호스트 쪽에 풀리도록 필요하면 실행 전 `DOTNET_BUNDLE_EXTRACT_BASE_DIR`을 호스트 경로로 지정하세요.
- **잠금과 누락** — BitLocker로 잠긴 볼륨은 Windows에서 잠금을 해제한 후 조회할 수 있습니다. NetClient6 UI 로그가 없거나 유효한 `AssetNo`가 남아 있지 않으면 `미검출`로 표시합니다. 분리 전에 하이브 언로드나 볼륨 복원 경고가 남았는지 확인하세요.
- **운영 데이터** — CSV와 클립보드 요약에는 식별 정보와 네트워크 설정이 포함될 수 있으므로 현장 정책에 따라 보관하세요.

## 프로젝트 구조

```text
OfflinePcInspector.sln
├─ src/
│  ├─ OfflinePcInspector.Core/         볼륨 탐색, 하이브 수명주기, 파싱, CSV
│  └─ OfflinePcInspector.UI/           Windows Forms 화면과 배포 설정
├─ tests/
│  └─ OfflinePcInspector.CoreChecks/   파서, 정리 순서, 경로와 CSV 검증기
└─ docs/
   └─ PARSING_RULES.md                 NetClient6 파싱 규칙과 합성 예시
```
