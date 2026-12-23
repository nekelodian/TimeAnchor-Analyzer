"""분석 엔진: 모듈 실행 → 레코드 판정 → 오프셋 군집(조작 구간 추정)."""
import re
import traceback
from datetime import date
from statistics import median

from .model import (Result, Cluster, SAME, fmt_ts, V_MATCH, V_MATCH_ORDER, V_MISMATCH, V_MISMATCH_ORDER,
                    V_DEVICE_ONLY, V_EXTERNAL_ONLY, V_EXCLUDED, V_NONE)
from .modules import ALL_MODULES

SEGMENT_GAP_MS = 12 * 3600 * 1000   # 같은 Δ라도 실제 시각이 12시간 이상 떨어지면 다른 조작 구간
EVENT_GAP_MS = 5000                 # 같은 앱에서 이 간격 이내로 이어진 레코드는 한 사건 (예: 한 번의 페이지 로드)


def app_of(r):
    return r.app or r.module


def count_events(recs):
    n = 0
    for app in {app_of(r) for r in recs}:
        tds = sorted(r.td for r in recs if app_of(r) == app)
        n += 1 + sum(1 for a, b in zip(tds, tds[1:]) if b - a > EVENT_GAP_MS)
    return n


def guess_year(info):
    """연도 없는 로그 라인의 기준 연도: UFED 수집 일시가 있으면 그 연도, 없으면 올해."""
    m = re.search(r'(19|20)\d\d', info.get('수집 시작', ''))
    return int(m.group(0)) if m else date.today().year


class Context:
    def __init__(self, tolerance=600, tz_hours=9, year=None):
        self.tolerance = tolerance      # 정상 판정 허용 오차 (초)
        self.tz_hours = tz_hours
        self.year = year or date.today().year   # 연도 없는 로그 라인에 적용

    def fmt(self, ms):
        return fmt_ts(ms, self.tz_hours)


def scan(src, modules=ALL_MODULES):
    """수집 단계: 모듈별 아티팩트 위치 탐색."""
    return {m.name: m.locate(src) for m in modules}


def judge(rec, tol):
    if rec.td is not None and rec.te is not None:
        rec.delta_s = (rec.td - rec.te) / 1000
        if rec.exclude:
            rec.verdict = V_EXCLUDED
        elif rec.expect == SAME:
            rec.verdict = V_MATCH if abs(rec.delta_s) <= tol else V_MISMATCH
        else:
            rec.verdict = V_MATCH_ORDER if rec.delta_s >= -tol else V_MISMATCH_ORDER
    elif rec.td is not None:
        rec.verdict = V_DEVICE_ONLY
    elif rec.te is not None:
        rec.verdict = V_EXTERNAL_ONLY
    else:
        rec.verdict = V_NONE


def cluster_offsets(records, tol):
    """불일치 레코드를 Δ로 묶고, 같은 Δ 안에서도 실제 시각(External)이 떨어져 있으면 구간을 나눈다."""
    cand = sorted((r for r in records if r.verdict == V_MISMATCH and r.expect == SAME), key=lambda r: r.delta_s)
    by_delta, cur = [], []
    for r in cand:
        if cur and r.delta_s - cur[-1].delta_s > tol:
            by_delta.append(cur)
            cur = []
        cur.append(r)
    if cur:
        by_delta.append(cur)
    segments = []
    for g in by_delta:
        g.sort(key=lambda r: r.te)
        seg = [g[0]]
        for r in g[1:]:
            if r.te - seg[-1].te > SEGMENT_GAP_MS:
                segments.append(seg)
                seg = []
            seg.append(r)
        segments.append(seg)
    out = []
    for seg in sorted((s for s in segments if len(s) >= 2), key=lambda s: min(r.te for r in s)):
        mods = sorted({r.module for r in seg})
        apps = sorted({app_of(r) for r in seg})
        c = Cluster(no=len(out) + 1, offset_s=median(r.delta_s for r in seg), count=len(seg), modules=mods,
                    td_from=min(r.td for r in seg), td_to=max(r.td for r in seg),
                    te_from=min(r.te for r in seg), te_to=max(r.te for r in seg),
                    confidence='높음' if len(apps) >= 2 else '보통 (단일 앱)', apps=apps, events=count_events(seg))
        for r in seg:
            r.cluster = c.no
        out.append(c)
    return out


def apply_clusters(records, clusters, tol):
    """Device 시각만 있는 레코드가 추정 조작 구간(단말 시각 기준) 안에 있으면 보정 시각을 제시."""
    usable = [c for c in clusters if len(c.apps) >= 2]
    for r in records:
        if r.verdict != V_DEVICE_ONLY or r.td is None:
            continue
        for c in usable:
            if c.td_from - tol * 1000 <= r.td <= c.td_to + tol * 1000:
                r.est_real = int(r.td - c.offset_s * 1000)
                break


def analyze(src, ctx, modules=ALL_MODULES, progress=None):
    res = Result()
    for i, m in enumerate(modules):
        if progress:
            progress(i, len(modules), m.label)
        try:
            res.artifacts[m.name] = m.locate(src)
            recs, anoms = m.analyze(src, ctx)
            res.records += recs
            res.anomalies += anoms
        except Exception:  # noqa: BLE001 - 한 모듈 실패가 전체 분석을 멈추지 않게
            res.errors.append(f'[{m.label}] ' + traceback.format_exc(limit=3))
    for r in res.records:
        judge(r, ctx.tolerance)
    res.clusters = cluster_offsets(res.records, ctx.tolerance)
    apply_clusters(res.records, res.clusters, ctx.tolerance)
    res.records.sort(key=lambda r: (r.td if r.td is not None else (r.te or 0)))
    if progress:
        progress(len(modules), len(modules), '완료')
    return res
