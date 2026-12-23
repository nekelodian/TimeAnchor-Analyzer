"""분석 결과 데이터 구조와 시간 표시 유틸리티.

시각 출처 용어
  Device   : 단말 시스템 시계로 생성된 시각 (조작 시 함께 이동)
  External : 서버, 네트워크, 클라우드 등 외부에서 받은 시각 (조작과 무관)
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

SAME = 'same'                # Device ≈ External 이어야 정상 (동일 행위의 두 시각)
TD_AFTER_TE = 'td_after_te'  # Device ≥ External 이어야 정상 (순서 관계만 보장)

V_MATCH = '일치'
V_MATCH_ORDER = '일치(순서)'
V_MISMATCH = '불일치'
V_MISMATCH_ORDER = '불일치(순서 역전)'
V_DEVICE_ONLY = 'Device만'
V_EXTERNAL_ONLY = 'External만'
V_EXCLUDED = '판정 제외'
V_NONE = '시각 없음'


def ref_sql(path, table, key, value):
    """SQLite 원본 행 참조."""
    return {'kind': 'sqlite', 'path': path, 'table': table, 'key': key, 'value': value}


def ref_file(path):
    return {'kind': 'file', 'path': path}


@dataclass
class Record:
    module: str            # 앱 모듈 이름
    artifact: str          # 아티팩트 경로
    item: str              # 레코드 식별 (id, 제목 등)
    td_field: str = ''     # Device 시각 필드
    td: int = None         # Device 시각, epoch ms (UTC)
    te_field: str = ''     # External 시각 필드
    te: int = None         # External 시각, epoch ms (UTC)
    expect: str = SAME
    note: str = ''
    exclude: str = ''      # 판정 제외 사유
    refs: list = field(default_factory=list)   # 원본 아티팩트 참조 (ref_sql / ref_file / ...)
    app: str = ''          # 앱 단위 집계용 (비면 module). 같은 앱의 여러 모듈이 별개 근거로 세지지 않게
    # 엔진이 채움
    delta_s: float = None
    verdict: str = ''
    est_real: int = None   # 조작 구간 보정 추정 실제 시각 (epoch ms)
    cluster: int = None    # 소속 오프셋 군집 번호


@dataclass
class Anomaly:
    module: str
    artifact: str
    kind: str
    when: str              # 표시용 시각 문자열
    detail: str
    refs: list = field(default_factory=list)


@dataclass
class Cluster:
    no: int
    offset_s: float
    count: int              # 레코드 수
    modules: list
    td_from: int
    td_to: int
    te_from: int
    te_to: int
    confidence: str
    apps: list = field(default_factory=list)   # 근거 앱 (신뢰도 판단 기준)
    events: int = 0         # 독립 사건 수: 같은 앱에서 5초 이내로 이어진 레코드는 하나로 셈


@dataclass
class Result:
    records: list = field(default_factory=list)
    anomalies: list = field(default_factory=list)
    clusters: list = field(default_factory=list)
    artifacts: dict = field(default_factory=dict)   # module -> [경로]
    errors: list = field(default_factory=list)


def tzinfo(tz_hours):
    return timezone(timedelta(hours=tz_hours))


def fmt_ts(ms, tz_hours=9):
    if ms is None:
        return ''
    try:
        dt = datetime.fromtimestamp(ms / 1000, tz=tzinfo(tz_hours))
    except (OverflowError, OSError, ValueError):
        return str(ms)
    return dt.strftime('%Y-%m-%d %H:%M:%S')


def fmt_delta(sec):
    if sec is None:
        return ''
    sign = '-' if sec < 0 else '+'
    s = int(round(abs(sec)))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return f'{sign}{d}d {h:02d}:{m:02d}:{s:02d}' if d else f'{sign}{h:02d}:{m:02d}:{s:02d}'


def fmt_span(sec):
    """시간 차를 단위별로: -6d 8h 23m 0s, +1h 2m 3s, -45s."""
    sign = '-' if sec < 0 else '+'
    s = int(round(abs(sec)))
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    parts = [f'{d}d'] if d else []
    if d or h:
        parts.append(f'{h}h')
    if d or h or m:
        parts.append(f'{m}m')
    parts.append(f'{s}s')
    return sign + ' '.join(parts)


def valid_ms(v):
    """0/음수/비정상 값은 None. 초 단위로 저장된 값은 ms로 환산."""
    if v is None:
        return None
    try:
        v = int(v)
    except (TypeError, ValueError):
        return None
    if v <= 0:
        return None
    if v < 10**11:          # 초 단위
        v *= 1000
    if v > 4 * 10**12:      # 마이크로초 등
        return None
    return v


def guess_time(v):
    """원본 값이 타임스탬프로 보이면 (단위 설명, epoch ms)를 돌려준다. 원본 레코드 뷰어용."""
    if isinstance(v, str) and v.isdigit():
        v = int(v)
    if not isinstance(v, int) or isinstance(v, bool):
        return None
    if 10**12 <= v < 4 * 10**12:
        return 'epoch ms', v
    if 10**9 <= v < 4 * 10**9:
        return 'epoch s', v * 1000
    if 11 * 10**15 <= v < 14 * 10**15:
        return 'WebKit µs', v // 1000 - 11644473600000
    return None
