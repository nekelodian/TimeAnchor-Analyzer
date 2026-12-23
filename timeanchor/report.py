"""결과 내보내기 (CSV / HTML)."""
import csv
import html
from datetime import datetime

from .model import fmt_ts, fmt_delta

REC_HEADER = ['앱', '아티팩트', '항목', 'Device 필드', 'Device 시각', 'External 필드', 'External 시각',
              'Δ = Device-External', 'Δ(초)', '판정', '그룹', '보정 추정 시각', '비고']


def rec_row(r, tz):
    note = '; '.join(x for x in (r.exclude, r.note) if x)
    return [r.module, r.artifact, r.item, r.td_field, fmt_ts(r.td, tz), r.te_field, fmt_ts(r.te, tz),
            fmt_delta(r.delta_s), '' if r.delta_s is None else f'{r.delta_s:.3f}', r.verdict,
            '' if r.cluster is None else f'#{r.cluster}', fmt_ts(r.est_real, tz), note]


def write_csv(res, path, tz=9):
    with open(path, 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f)
        w.writerow(REC_HEADER)
        for r in res.records:
            w.writerow(rec_row(r, tz))


def write_html(res, path, info, tz=9):
    e = html.escape
    parts = [f'''<!doctype html><html lang="ko"><head><meta charset="utf-8"><title>TimeAnchor 분석 결과</title>
<style>body{{font-family:'Malgun Gothic',sans-serif;margin:24px;color:#14171c}}table{{border-collapse:collapse;font-size:12px;margin:8px 0 24px}}
th,td{{border:1px solid #d5d9e0;padding:4px 6px;text-align:left}}th{{background:#eef0f3}}.bad{{background:#feeceb}}h2{{margin-top:28px}}</style></head><body>
<h1>TimeAnchor 분석 결과</h1><p>생성: {datetime.now():%Y-%m-%d %H:%M:%S}, 표시 시간대 UTC{tz:+d}<br>
Device는 스마트폰 시스템 시각, External은 서버·네트워크의 외부 참조 시각</p><table>''']
    for k, v in info.items():
        parts.append(f'<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>')
    parts.append('</table><h2>추정 조작 오프셋</h2><table><tr><th>#</th><th>Δ</th><th>독립 사건 (레코드)</th><th>근거 앱 수 (모듈)</th>'
                 '<th>스마트폰 시각 구간 (Device)</th><th>외부 참조 시각 구간 (External)</th><th>신뢰</th></tr>')
    for c in res.clusters:
        parts.append(f'<tr><td>{c.no}</td><td>{fmt_delta(c.offset_s)}</td><td>{c.events} ({c.count})</td><td>{len(c.apps)} ({e(", ".join(c.modules))})</td>'
                     f'<td>{fmt_ts(c.td_from, tz)} ~ {fmt_ts(c.td_to, tz)}</td><td>{fmt_ts(c.te_from, tz)} ~ {fmt_ts(c.te_to, tz)}</td>'
                     f'<td>{c.confidence}</td></tr>')
    parts.append('</table><h2>Time Anomaly</h2><table><tr><th>앱</th><th>유형</th><th>시각</th><th>내용</th><th>아티팩트</th></tr>')
    for a in res.anomalies:
        parts.append(f'<tr><td>{e(a.module)}</td><td>{e(a.kind)}</td><td>{e(a.when)}</td><td>{e(a.detail)}</td><td>{e(a.artifact)}</td></tr>')
    parts.append('</table><h2>레코드</h2><table><tr>' + ''.join(f'<th>{h}</th>' for h in REC_HEADER) + '</tr>')
    for r in res.records:
        cls = ' class="bad"' if r.verdict.startswith('불일치') else ''
        parts.append(f'<tr{cls}>' + ''.join(f'<td>{e(str(x))}</td>' for x in rec_row(r, tz)) + '</tr>')
    parts.append('</table></body></html>')
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(parts))
