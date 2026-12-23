"""명령줄 실행.

  python -m timeanchor.cli <케이스 폴더, 이미지 zip/.bin 또는 추출 폴더> [--csv out.csv] [--html out.html]
  python -m timeanchor.cli --batch "<이미지 최상위 폴더>"   # 하위 이미지 전체
"""
import argparse
import os
import sys
from collections import Counter

from .engine import Context, analyze, guess_year
from .model import fmt_delta, fmt_ts
from .report import write_csv, write_html
from .source import EvidenceSource, find_images


def _fix_output_encoding():
    """파이프나 리디렉션으로 출력할 때 한글이 깨지지 않게 한다.

    Windows에서 출력이 콘솔이 아니면 Python은 ANSI 코드 페이지(cp949)로 쓰지만, PowerShell 등 받는 쪽은
    콘솔 출력 코드 페이지([Console]::OutputEncoding, 예: 65001)로 읽는다. 받는 쪽과 같은 코드 페이지로 맞추고,
    콘솔이 없으면 UTF-8로 쓴다. 표현할 수 없는 문자는 '?'로 바꿔 출력이 멈추지 않게 한다.
    """
    enc = 'utf-8'
    if sys.platform == 'win32':
        try:
            import ctypes
            cp = ctypes.windll.kernel32.GetConsoleOutputCP()
            if cp:
                enc = 'utf-8' if cp == 65001 else f'cp{cp}'
        except (AttributeError, OSError):
            pass
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and not stream.isatty() and hasattr(stream, 'reconfigure'):
            try:
                stream.reconfigure(encoding=enc, errors='replace')
            except LookupError:
                stream.reconfigure(encoding='utf-8', errors='replace')


def run_one(path, a, verbose=True):
    src = EvidenceSource(path)
    info = src.device_info()
    ctx = Context(a.tol, a.tz, a.year or guess_year(info))
    res = analyze(src, ctx)
    if verbose:
        for k, v in info.items():
            print(f'{k}: {v}')
        print('\n== 아티팩트')
        for m, ps in res.artifacts.items():
            print(f'  {m:13s} {len(ps)}개')
        print('\n== 판정 집계')
        for (m, v), n in sorted(Counter((r.module, r.verdict) for r in res.records).items()):
            print(f'  {m:13s} {v:16s} {n}')
        print(f'\n== Time Anomaly {len(res.anomalies)}건')
        for an in res.anomalies[:30]:
            print(f'  [{an.module}] {an.kind} {an.when} {an.detail}')
    print('\n== 추정 조작 오프셋 (복수 앱)' if not a.all_clusters else '\n== 추정 조작 오프셋')
    for c in res.clusters:
        if len(c.apps) < 2 and not a.all_clusters:
            continue
        print(f'  #{c.no} Δ {fmt_delta(c.offset_s):>16s} 사건 {c.events:3d} (레코드 {c.count:3d}) 앱 {len(c.apps)} [{", ".join(c.modules)}]  '
              f'외부 참조 시각 {fmt_ts(c.te_from, a.tz)} ~ {fmt_ts(c.te_to, a.tz)}')
    for err in res.errors:
        print('ERROR', err, file=sys.stderr)
    return src, res, info


def main(argv=None):
    _fix_output_encoding()
    ap = argparse.ArgumentParser(description='TimeAnchor: Android 시스템 시각 조작 탐지')
    ap.add_argument('path', nargs='?', help='UFED 케이스 폴더, 이미지 zip, 물리 덤프(.bin), 패키지별 tar 폴더, '
                                            'forensic 세션 폴더, .tar 또는 추출 폴더')
    ap.add_argument('--batch', help='하위의 모든 이미지(zip, .bin, tar 폴더, 세션 폴더)를 차례로 분석할 최상위 폴더')
    ap.add_argument('--tol', type=int, default=600, help='일치 판정 허용 오차(초)')
    ap.add_argument('--tz', type=int, default=9, help='표시 시간대 (UTC 기준 시간)')
    ap.add_argument('--year', type=int, help='연도 없는 로그의 기준 연도 (기본: UFED 수집 연도, 없으면 올해)')
    ap.add_argument('--all-clusters', action='store_true', help='단일 앱의 그룹도 출력')
    ap.add_argument('--csv')
    ap.add_argument('--html')
    a = ap.parse_args(argv)

    if a.batch:
        for img in find_images(a.batch):
            print('\n' + '#' * 100 + f'\n# {os.path.relpath(img, a.batch)}')
            try:
                src, _, _ = run_one(img, a, verbose=False)
                src.close()
            except Exception as e:  # noqa: BLE001
                print('  실패:', e)
        return
    if not a.path:
        ap.error('이미지 경로 또는 --batch 지정 필요')
    src, res, info = run_one(a.path, a)
    if a.csv:
        write_csv(res, a.csv, a.tz)
    if a.html:
        write_html(res, a.html, info, a.tz)
    src.close()


if __name__ == '__main__':
    main()
