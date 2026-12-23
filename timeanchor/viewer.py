"""판정 근거 뷰어: 결과 행 → 실제 아티팩트의 원본 행, 파일, 로그 라인을 다시 읽어 보여준다.

결과는 탭 3개로 나눈다.
  판정 근거     : 도구의 해석 (사용한 시각, Δ, 기준, 결과, 군집)
  원본 레코드   : 이미지에서 다시 읽은 값 그대로 (DB 행, 파일 헤더, 로그 라인, 캐시 항목)
  아티팩트 정보 : 파일 경로, 크기, mtime, SHA-256
"""
import hashlib
import os
import sqlite3

from .model import fmt_ts, fmt_delta, guess_time, SAME
from .modules import parse_notification_history, read_log_lines, parse_cache_entry, EXIF_DT

TABS = ('판정 근거', '원본 레코드', '아티팩트 정보')

_hash_cache = {}


def sha256(src, path):
    key = (id(src), path)
    if key not in _hash_cache:
        _hash_cache[key] = hashlib.sha256(src.read(path)).hexdigest()
    return _hash_cache[key]


def _val(v, tz, mark=''):
    if isinstance(v, bytes):
        return f'<BLOB {len(v)} bytes> {v[:24].hex()}{"…" if len(v) > 24 else ""}'
    s = repr(v) if isinstance(v, str) else str(v)
    if len(s) > 160:
        s = s[:160] + '…'
    t = guess_time(v)
    if t:
        s += f'   ⇒ {fmt_ts(t[1], tz)} [{t[0]}]'
    return s + mark


def artifact_block(src, path, tz):
    out = [f'[{os.path.basename(path)}]',
           f'  이미지 내 경로 : {path}',
           f'  크기           : {src.size(path):,} bytes',
           f'  파일 mtime     : {fmt_ts(src.mtime(path), tz)} (Device 시각)',
           f'  SHA-256        : {sha256(src, path)}']
    for side in ('-wal', '-journal'):
        p2 = path + side
        if src.exists(p2):
            out.append(f'  {side[1:]:15s}: {src.size(p2):,} bytes (분석 시 병합), SHA-256 {sha256(src, p2)}')
    return out


def sqlite_block(src, ref, tz, rec=None):
    con = sqlite3.connect(src.local_copy(ref['path']))
    con.text_factory = lambda b: b.decode('utf-8', 'replace')   # TEXT 열에 protobuf가 든 경우 (Drive cello.db)
    sql = f'SELECT * FROM "{ref["table"]}" WHERE "{ref["key"]}" = ?'
    out = [f'[{os.path.basename(ref["path"])} › {ref["table"]}]  ({ref["key"]} = {ref["value"]!r})',
           f'  SQL: {sql.replace("?", repr(ref["value"]))}']
    cur = con.execute(sql + ' LIMIT 5', (ref['value'],))
    cols = [d[0] for d in cur.description]
    rows = cur.fetchall()
    if not rows:
        out.append('  (행 없음)')
    used = {}
    if rec is not None:
        for f, tag in ((rec.td_field, '   ◀ Device'), (rec.te_field, '   ◀ External')):
            if f:
                used[f.split('.')[-1]] = tag
    w = max(len(c) for c in cols)
    for row in rows:
        for c, v in zip(cols, row):
            out.append(f'  {c:<{w}}  {_val(v, tz, used.get(c, ""))}')
        if len(rows) > 1:
            out.append('  ' + '-' * 40)
    con.close()
    return out


def file_block(src, ref, tz):
    p = ref['path']
    out = [f'[{os.path.basename(p)}]']
    head = src.read(p, 65536)
    out.append(f'  헤더(hex)      : {head[:32].hex(" ")}')
    m = EXIF_DT.search(head)
    if m and p.lower().endswith(('.jpg', '.jpeg', '.heic')):
        out.append(f'  EXIF DateTime  : {m.group(0).decode()} (촬영 기기 시각)')
    return out


def notif_block(src, ref, tz):
    p = ref['path']
    name = int(os.path.basename(p))
    entries = parse_notification_history(src.read(p))
    out = [f'[notification_history/history/{name}]',
           f'  파일명         : {name}   ⇒ {fmt_ts(name, tz)} [epoch ms]   ◀ External',
           f'  파일 mtime     : {fmt_ts(src.mtime(p), tz)}   ◀ Device',
           f'  알림 {len(entries)}건 (protobuf 디코딩):']
    for i, n in enumerate(entries):
        mark = '▶' if i == ref.get('index') else ' '
        out.append(f'  {mark} [{i}] posted={n["posted"]} ⇒ {fmt_ts(n["posted"], tz)}  {n["package"]}')
        out.append(f'        title={n["title"]!r}  text={n["text"][:80]!r}')
    return out


def log_block(src, ref, tz, ctx_lines=6):
    p, no = ref['path'], ref['line']
    lines = read_log_lines(src, p)
    out = [f'[{os.path.basename(p)}]  ({no + 1}번째 줄 전후)']
    for i in range(max(0, no - ctx_lines), min(len(lines), no + ctx_lines + 1)):
        out.append(f'  {"▶" if i == no else " "} {i + 1:6d}: {lines[i][:200]}')
    return out


def cache_raw(src, rep, tz):
    """대표 캐시 항목의 파싱 결과."""
    e = parse_cache_entry(src.read(rep))
    req, resp, orig = e['raw_times']
    out = [f'[{os.path.basename(rep)}]  (묶음 중앙값 Δ에 가장 가까운 대표 항목)',
           f'  URL                  : {e["url"][:200]}',
           f'  상태                 : {e["status_line"]}',
           f'  request_time         : {req}  ⇒ {fmt_ts(e["req"], tz)} [WebKit µs]',
           f'  response_time        : {resp}  ⇒ {fmt_ts(e["resp"], tz)} [WebKit µs]   ◀ Device',
           f'  original_resp_time   : {orig}  ⇒ {fmt_ts(e["orig"], tz)} [WebKit µs]',
           '  응답 헤더:']
    w = max((len(k) for k in e['headers']), default=0)
    for k, v in e['headers'].items():
        out.append(f'    {k:<{w}}  {v[:160]}' + ('   ◀ External' if k == 'date' else ''))
    return out


def cache_judge(src, refs, tz, max_rows=80):
    """페이지 로드 묶음에서 판정에 사용한 항목과 제외한 항목."""
    used = [r for r in refs if r.get('use')]
    dropped = [r for r in refs if not r.get('use')]
    out = [f'[캐시 항목] 판정에 사용 {len(used)}개, 제외 {len(dropped)}개 (같은 페이지 로드 시점)',
           f'  {"수신 시각 (Device)":<21s} {"Date (External)":<21s} {"Δ(초)":>10s}  서버']
    for r in used[:max_rows]:
        x = parse_cache_entry(src.read(r['path']))
        out.append(f'  {fmt_ts(x["resp"], tz):<21s} {fmt_ts(x["date"], tz):<21s} {(x["resp"] - x["date"]) / 1000:>10,.1f}  '
                   f'{x["host"]}  {os.path.basename(r["path"])}')
    if len(used) > max_rows:
        out.append(f'  … 외 {len(used) - max_rows}개')
    if dropped:
        out += ['', '  제외한 항목 (사유)']
        for r in dropped[:max_rows]:
            x = parse_cache_entry(src.read(r['path']))
            d = f'{(x["resp"] - x["date"]) / 1000:,.1f}' if x['date'] else '-'
            out.append(f'  {fmt_ts(x["resp"], tz):<21s} Δ {d:>14s}  {x["host"]}  {r["reason"]}')
        if len(dropped) > max_rows:
            out.append(f'  … 외 {len(dropped) - max_rows}개')
    return out


def ref_block(src, ref, tz, rec=None):
    try:
        if ref['kind'] == 'sqlite':
            return sqlite_block(src, ref, tz, rec)
        if ref['kind'] == 'file':
            return file_block(src, ref, tz)
        if ref['kind'] == 'notif':
            return notif_block(src, ref, tz)
        if ref['kind'] == 'log':
            return log_block(src, ref, tz)
    except Exception as e:  # noqa: BLE001 - 뷰어 오류가 GUI를 멈추지 않게
        return [f'[원본 읽기 실패] {ref.get("path")}: {e}']
    return []


def _raw_and_meta(src, refs, tz, rec=None):
    """원본 레코드 탭과 아티팩트 정보 탭 내용. 캐시 묶음은 대표 항목만 원본으로 보인다."""
    raw, meta, paths = [], [], []
    cache = [r for r in refs if r['kind'] == 'cache']
    if cache:
        rep = next((r for r in cache if r.get('use')), cache[0])['path']
        try:
            raw += cache_raw(src, rep, tz)
        except Exception as e:  # noqa: BLE001
            raw.append(f'[원본 읽기 실패] {rep}: {e}')
        raw.append('')
        paths.append(rep)
        if len(cache) > 1:
            meta += [f'캐시 항목 {len(cache)}개 중 대표 항목만 표시. 전체 항목은 원본 아티팩트 내보내기로 저장', '']
    for ref in refs:
        if ref['kind'] == 'cache':
            continue
        raw += ref_block(src, ref, tz, rec) + ['']
        if ref['path'] not in paths:
            paths.append(ref['path'])
    for p in paths:
        try:
            meta += artifact_block(src, p, tz)
        except Exception as e:  # noqa: BLE001
            meta.append(f'[읽기 실패] {p}: {e}')
        meta.append('')
    return '\n'.join(raw), '\n'.join(meta)


def describe_record(src, rec, ctx, clusters=()):
    """레코드 → {탭 이름: 내용}."""
    tz = ctx.tz_hours
    out = ['[사용한 시각]']
    if rec.td is not None:
        out.append(f'  Device   {rec.td_field:<40s} = {rec.td}  ⇒ {fmt_ts(rec.td, tz)} (UTC{tz:+d})')
    if rec.te is not None:
        out.append(f'  External {rec.te_field:<40s} = {rec.te}  ⇒ {fmt_ts(rec.te, tz)} (UTC{tz:+d})')
    out += ['', '[판정]']
    if rec.delta_s is not None:
        rule = f'|Δ| ≤ {ctx.tolerance}초 이면 일치' if rec.expect == SAME else f'Δ ≥ -{ctx.tolerance}초 이면 일치 (Device가 External 이후여야 함)'
        out.append(f'  Δ = Device - External = {rec.delta_s:,.3f}초 ({fmt_delta(rec.delta_s)})')
        out.append(f'  기준: {rule}')
        out.append(f'  결과: {rec.verdict}')
    else:
        out.append(f'  결과: {rec.verdict}  (Device, External 중 한쪽만 있어 단독 검증 불가)')
    if rec.exclude:
        out.append(f'  판정 제외 사유: {rec.exclude}')
    if rec.note:
        out.append(f'  비고: {rec.note}')
    c = next((c for c in clusters if c.no == rec.cluster), None) if rec.cluster is not None else None
    if c or rec.est_real is not None:
        out += ['', '[그룹 및 보정]']
    if c:
        out.append(f'  소속 그룹 #{c.no}: Δ {fmt_delta(c.offset_s)}, 독립 사건 {c.events}건 (레코드 {c.count}건), '
                   f'근거 앱 {len(c.apps)}개 ({", ".join(c.modules)})')
    if rec.est_real is not None:
        out.append(f'  보정 추정 시각: {fmt_ts(rec.est_real, tz)} (Device 시각 - 그룹 Δ)')
    cache = [r for r in rec.refs if r['kind'] == 'cache']
    if cache:
        out.append('')
        try:
            out += cache_judge(src, cache, tz)
        except Exception as e:  # noqa: BLE001
            out.append(f'[캐시 읽기 실패] {e}')
    raw, meta = _raw_and_meta(src, rec.refs, tz, rec)
    return dict(zip(TABS, ('\n'.join(out), raw, meta)))


def describe_anomaly(src, an, ctx):
    lines = ['[Time Anomaly]', f'  유형: {an.kind}', f'  시각: {an.when}']
    parts = an.detail.split(' | ')
    if len(parts) > 1:      # 'id 증가 | 시각 감소' 형식은 항목별로 한 줄씩
        lines += ['  내용:'] + [f'    {p}' for p in parts]
    else:
        lines.append(f'  내용: {an.detail}')
    judge = '\n'.join(lines)
    raw, meta = _raw_and_meta(src, an.refs, ctx.tz_hours)
    return dict(zip(TABS, (judge, raw, meta)))


def export_refs(src, refs, folder):
    """원본 아티팩트(+ -wal/-journal)를 폴더에 저장하고 SHA-256 목록을 남긴다."""
    os.makedirs(folder, exist_ok=True)
    paths = []
    for ref in refs:
        for p in (ref['path'], ref['path'] + '-wal', ref['path'] + '-journal'):
            if src.exists(p) and p not in paths:
                paths.append(p)
    lines = []
    for p in paths:
        data = src.read(p)
        dest = os.path.join(folder, os.path.basename(p))
        with open(dest, 'wb') as f:
            f.write(data)
        lines.append(f'{hashlib.sha256(data).hexdigest()}  {p}')
    with open(os.path.join(folder, 'SHA256SUMS.txt'), 'a', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')
    return paths
