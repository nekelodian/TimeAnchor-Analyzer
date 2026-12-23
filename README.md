# TimeAnchor Analyzer v1.0.0

Android 이미지에서 앱 아티팩트의 타임스탬프가 **Device(스마트폰 시스템 시각)** 인지
**External(서버, 네트워크 등 외부 참조 시각)** 인지 판별하고, 같은 행위의 두 시각 차
(Δ = Device - External)로 시스템 시각 조작 여부와 조작 오프셋을 추정한다.

## 실행

**실행 파일 (Windows, Python 설치 불필요)**

```
TimeAnchor.exe                                          # GUI
TimeAnchor-cli.exe "<케이스 폴더 또는 이미지>" --html out.html
TimeAnchor-cli.exe --batch "<이미지 최상위 폴더>"
```

**소스 실행 (Python 3.10+)**

```
python -m pip install -r requirements.txt
python -m timeanchor                                    # GUI
python -m timeanchor.cli "<케이스 폴더 또는 이미지>" --html out.html
```

**실행 파일 빌드**: `build_exe.bat` 실행 → `dist\TimeAnchor.exe`, `dist\TimeAnchor-cli.exe`

**명령줄 옵션**

| 옵션 | 내용 | 기본값 |
|---|---|---|
| `--batch <폴더>` | 하위의 모든 이미지(zip, .bin, tar 폴더, 세션 폴더) 일괄 분석 | |
| `--tol <초>` | 일치 판정 허용 오차 | 600 |
| `--tz <시간>` | 표시 시간대 (UTC 기준) | 9 |
| `--year <연도>` | 연도 없는 로그의 기준 연도 | UFED 수집 연도, 없으면 올해 |
| `--all-clusters` | 단일 앱 그룹도 출력 | |
| `--csv <파일>`, `--html <파일>` | 레코드 CSV, HTML 보고서 저장 | |

## 지원 입력

| 형식 | 예 | 방식 |
|---|---|---|
| UFED 이미지 zip | FFS, 논리 추출 결과 zip | 압축 해제 없이 직접 읽기. mtime은 zip 확장 시각 필드(UTC) |
| 물리 덤프 | `blk0_mmcblk0.bin` | GPT → USERDATA(ext4, 복호화 상태) → dissect.extfs |
| 패키지별 tar | `com.whatsapp.<32hex>.<32hex>.tar` 여러 개가 놓인 폴더 | tar 직접 읽기. `<패키지>/...` → `/data/data/<패키지>/...`, mtime은 tar 헤더(UTC) |
| forensic 세션 | `forensic_<시리얼>_<시각>_<id>/` (`manifest.json`, `logical/*.tar`) | 볼륨 tar(`data_user_0`, `storage_emulated_0`, `data_misc_ce` 등)를 `/data/...`로 합쳐 읽기. `partials/*.tar.partial`(미완료) 제외 |
| 단일 tar | `.tar` 파일 1개 | 볼륨 tar와 같은 방식 |
| 추출 폴더 | 이미지를 풀어 둔 폴더, 다른 도구의 추출 결과 | 폴더 안의 Android 경로 구조 자동 인식 (아래 표) |

- 폴더 선택 시 판별 순서: forensic 세션 → 패키지별 tar → 하위 이미지 파일(Android 경로가 든 zip, `.bin`) → 추출 폴더
- 이미지 zip은 파일 이름이 아닌 내용(Android 경로 포함 여부)으로 판별
- 하위 이미지가 여러 개이면 목록 표시 후 선택 요청
- UFED `.ufd` 파일이 같은 폴더나 상위 폴더에 있으면 기기 정보(제조사, 모델, OS, 수집 일시) 표시

**경로 정규화** (zip, 추출 폴더): 폴더 이름과 무관하게 아래 구조를 찾아 `/data/...`로 변환. 앞의 감싼 폴더(`Dump/`, `fs/` 등)는 무시

| 추출 결과의 경로 | 분석 경로 |
|---|---|
| `.../data/data/<패키지>/...`, `.../data/user/0/<패키지>/...` | `/data/data/<패키지>/...` |
| `.../data/user_de/0/...`, `.../data/system_ce/0/...` | 그대로 |
| `.../data/media/0/...`, `.../storage/emulated/0/...`, `.../sdcard/...` | `/data/media/0/...` |
| USERDATA 파티션 루트 (최상위에 `data/`, `media/`, `user_de/`, `system_ce/`) | `/data/...` |
| ADB 백업 `apps/<패키지>/db, f, r, c, sp/...` | `/data/data/<패키지>/databases, files, ., cache, shared_prefs/...` |
| ADB 백업 `shared/0/...` | `/data/media/0/...` |

**입력 시 유의 사항**

- 추출 폴더는 **파일 수정 시각(mtime)이 보존된 상태** 필요. 카메라, 녹음, 첨부 파일, 알림 기록, 웹 캐시는 mtime을 Device 시각으로 사용
- 패키지별 tar: `/data/data`만 포함. 카메라, 녹음 파일, 알림 기록 미탐지, Drive 항목 대부분 판정 제외(로컬 파일 대조 불가)
- ADB 백업: `user_de`, `system_ce` 영역(Samsung 메시지 일부, 알림 기록 등) 미포함

## 흐름

1. **수집**: 증거를 열고 앱별 아티팩트 위치 탐색. 기기·수집 정보 표시
2. **분석**: 허용 오차, 표시 시간대, 로그 기준 연도(UFED 수집 연도로 자동 설정) 지정 후 실행
   - 필드별 시각 출처 지정 → Δ 계산 및 판정
   - 불일치 레코드를 Δ에 따라 그룹으로 분류 (같은 Δ라도 외부 참조 시각의 간격이 12시간을 초과하면 별도 구간)
   - 복수 앱이 지지하면 조작 오프셋으로 추정 → Device만 있는 레코드에 보정 시각 제시
3. **결과**: 요약, 레코드, Time Anomaly, 시각 필드 판별 기준 탭. CSV, HTML 보고서 저장
   - 요약: 추정 조작 오프셋과 앱별 집계. 그룹 더블클릭 시 해당 레코드만 표시. 단일 앱 그룹은 선택 시 회색 행으로 표시
   - 레코드: 앱, 판정, 검색어 필터
   - 레코드, Time Anomaly: 행 선택 시 **이미지에서 원본을 다시 읽어** 아래 3개 탭으로 표시

| 상세 탭 | 내용 |
|---|---|
| 판정 근거 | 도구의 해석. 사용한 Device/External 필드와 값, Δ, 기준, 결과, 판정 제외 사유, 소속 그룹, 보정 시각 |
| 원본 레코드 | 이미지에서 다시 읽은 값. DB 행 전체(SELECT *), 파일 헤더·EXIF, 로그 전후 줄, 캐시 응답 헤더. 판정에 사용한 필드에 `◀ Device`, `◀ External` 표시 |
| 아티팩트 정보 | 파일 경로, 크기, mtime, SHA-256 (`-wal`, `-journal` 포함) |

- 원본 아티팩트(+ `-wal`, `-journal`)를 SHA-256 목록(`SHA256SUMS.txt`)과 함께 내보내기 가능

## 지원 앱

| 모듈 | 아티팩트 | Device | External |
|---|---|---|---|
| 통화 | calllog.db | calls.date | 없음 |
| SMS/MMS | mmssms.db, message_content.db, bugle_db | date, created_timestamp, received_timestamp | date_sent, sent_timestamp (수신만) |
| 메모 | sdoc.db, keep.db | lastModifiedAt, last_changes_seen_timestamp | serverTimestamp, time_last_updated |
| 녹음 | Recordings/, Voice Recorder/*.m4a, recording_database | 파일 mtime, created_time | 없음 |
| 카메라 | DCIM/Camera | 파일 mtime, EXIF | 없음 |
| 알림 기록 | system_ce/0/notification_history/history (Android 11+) | 파일 mtime, posted_time_ms | 파일명 epoch |
| WhatsApp | msgstore.db + 첨부 파일 | 첨부 파일 mtime | message.timestamp |
| Gmail | bigTopDataDB | message_synced_time_ms | display_timestamp_ms |
| Chrome | History | visit_time | 검색 URL sxsrf epoch (보조) |
| 웹 캐시 | Chrome, Samsung Internet `cache/Cache/Cache_Data/*_0` | 캐시 response_time | 응답 헤더 `Date` (조건 통과 항목만) |
| Google Drive | cello.db + 로컬 파일 | created_date(업로드), 파일 mtime | recency_date, created_date(다운로드) |
| 앱 로그 | Samsung 메시지/Notes 로그, WhatsApp 로그(whatsapp.log 포함), Chrome LevelDB LOG/LOG.old | 로그 시각 | 없음 (Time Anomaly) |

## Time Anomaly 종류

| 종류 | 대상 | 기준 |
|---|---|---|
| 시각 변경 기록 | Samsung Notes 로그 등 | `ACTION_TIME_CHANGED`, `TIME_SET` 기록 |
| 로그 시각 역행 | Samsung 메시지/Notes 로그, WhatsApp 로그 | 직전 줄 시각 > 다음 줄 시각 + 1분 |
| 세션 로그 역행 | Chrome LevelDB (LOG.old → LOG) | 이전 세션 마지막 시각 > 현재 세션 첫 시각 + 1분 |
| ID-시각 역전 | calllog, mmssms, message_content, bugle_db, sdoc, keep, Chrome visits | 레코드 번호 증가, Device 시각 감소 폭 1분 초과 |

## 웹 캐시 판정 기준

`Date`가 응답 시점의 서버 시각이라고 확신할 수 있는 항목만 사용. TA5 이미지 4개에서 아래 조건을 모두 통과한
6,134개 항목은 전부 실제 시각과 7초 이내 (필터 미적용 시 24%가 과거 쪽으로 최대 8,570시간 차이).

| 조건 | 제외 이유 |
|---|---|
| `Age` 헤더 없음 | 중간 캐시 서버(CDN)가 저장해 둔 응답은 `Date`가 과거에 머묾 |
| response_time과 original_response_time의 차이 1초 이내 | 재검증(304)된 항목은 수신 시각만 갱신되고 `Date`는 이전 값일 수 있음 |
| 요청에서 수신까지 0~10초 | 요청 중 시각 변경, 지연 응답 배제 |
| 2xx 응답 | 리다이렉트 응답 중 서버 시계가 틀린 사례 확인 |
| 파일 mtime과 수신 시각 1분 이내 | 저장 후 다시 쓰인 항목 배제 |

- 판정 단위는 **페이지 로드 묶음** (수신 시각 5초 이내로 이어진 항목). 항목 수백 개가 앵커 수백 건으로 보이지 않게 묶음 1개를 레코드 1건으로 셈
- 묶음 Δ는 중앙값이고, 서로 다른 서버 2곳 이상이 같은 Δ(±10초)일 때만 판정. 서버 1곳이면 판정 제외
- 같은 URL을 다시 받거나 용량이 차면 항목이 교체되므로, 캐시에 흔적이 없다고 조작이 없었다고 볼 수 없음

## 그룹 집계 방식

- **근거 앱 수**: 모듈이 아니라 앱 단위 (Chrome History와 Chrome 캐시는 같은 앱 1개). 2개 이상이면 신뢰 "높음"
- **독립 사건 수**: 같은 앱에서 5초 이내로 이어진 레코드는 1건. 괄호 안은 레코드 수

## 판정 제외 규칙

- Gmail: 인접 동기화 간격 5초 이내인 첨부 3건 이상. 일괄 재동기화 가능성으로 판정 제외
- Drive: 분석 이미지의 /data/media/0 아래 같은 이름의 항목 미확인 시 판정 제외. 다른 기기·웹 업로드 가능성
- 웹 캐시: 위 조건 미통과 항목, 서버 1곳뿐인 묶음
- 단일 앱 그룹은 지연 수신(SMS)나 재동기화일 수 있어 기본 숨김

## 알려진 한계

- Android 전용 (iOS 미지원)
- 기본 사용자(user 0)만 분석. 보안 폴더, 다른 사용자 프로필 제외
- 암호화된 물리 덤프 미지원 (복호화된 ext4 USERDATA 필요)
- 네트워크 OFF 실험은 External 시각이 거의 남지 않아 그룹이 형성되지 않음 (Time Anomaly로만 확인)
- Samsung Notes serverTimestamp는 앞선 조작의 서버 오프셋이 캐시되어 실제 서버 시각과 다를 수 있음
- 허용 오차는 전체 앱에 단일 값 적용

## 구성

| 경로 | 내용 |
|---|---|
| `timeanchor/source.py` | 증거 열기, 경로 정규화 (zip, tar, ext4, 폴더) |
| `timeanchor/modules.py` | 앱별 아티팩트 탐색, 시각 필드 추출, Time Anomaly 탐지 |
| `timeanchor/engine.py` | Δ 판정, 그룹 분류, 조작 오프셋 추정, 보정 시각 |
| `timeanchor/viewer.py` | 판정 근거, 원본 레코드, 아티팩트 정보 생성, 원본 내보내기 |
| `timeanchor/gui.py`, `cli.py` | GUI, 명령줄 |
| `timeanchor/report.py` | CSV, HTML 보고서 |
| `timeanchor/model.py` | 레코드, 그룹 데이터 구조, 시각 표시 |
| `packaging/`, `build_exe.bat` | 실행 파일 빌드 |

## 저작자 및 라이선스

- 저작자: jh <jangjh1423@gmail.com>
- 라이선스: GNU Affero General Public License v3.0 (`LICENSE` 참고)
- 사용 라이브러리

| 라이브러리 | 용도 | 라이선스 |
|---|---|---|
| dissect.extfs | 물리 덤프 ext4 파싱 | AGPL-3.0-or-later |
| dissect.cstruct, dissect.util | dissect.extfs 의존성 | Apache-2.0 |
| PyInstaller | 실행 파일 빌드 | GPL-2.0-or-later (빌드 결과물 예외 조항) |
