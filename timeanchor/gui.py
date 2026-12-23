"""TimeAnchor Analyzer GUI (tkinter): ① 수집 → ② 분석 → ③ 결과."""
import os
import queue
import threading
import tkinter as tk
from collections import Counter
from tkinter import ttk, filedialog, messagebox

from . import __version__
from .engine import Context, analyze, scan, guess_year
from .model import fmt_ts, fmt_delta, V_MATCH, V_MATCH_ORDER, V_MISMATCH, V_MISMATCH_ORDER, V_DEVICE_ONLY, \
    V_EXTERNAL_ONLY, V_EXCLUDED
from .modules import ALL_MODULES
from .report import write_csv, write_html
from .source import EvidenceSource
from .viewer import TABS, describe_record, describe_anomaly, export_refs

LABEL = {m.name: m.label for m in ALL_MODULES}
MONO = ('Consolas', 10)


def make_tree(parent, columns, widths, height=12):
    frame = ttk.Frame(parent)
    tree = ttk.Treeview(frame, columns=columns, show='headings', height=height)
    for c, w in zip(columns, widths):
        tree.heading(c, text=c)
        tree.column(c, width=w, stretch=w >= 200, anchor='w')
    ys = ttk.Scrollbar(frame, orient='vertical', command=tree.yview)
    xs = ttk.Scrollbar(frame, orient='horizontal', command=tree.xview)
    tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
    tree.grid(row=0, column=0, sticky='nsew')
    ys.grid(row=0, column=1, sticky='ns')
    xs.grid(row=1, column=0, sticky='ew')
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    return frame, tree


def make_text(parent, height=14):
    frame = ttk.Frame(parent)
    txt = tk.Text(frame, height=height, font=MONO, wrap='none', background='#fbfbfc', state='disabled')
    ys = ttk.Scrollbar(frame, orient='vertical', command=txt.yview)
    xs = ttk.Scrollbar(frame, orient='horizontal', command=txt.xview)
    txt.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
    txt.grid(row=0, column=0, sticky='nsew')
    ys.grid(row=0, column=1, sticky='ns')
    xs.grid(row=1, column=0, sticky='ew')
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    txt.tag_configure('dev', foreground='#9a3412', font=MONO + ('bold',))
    txt.tag_configure('ext', foreground='#123f8f', font=MONO + ('bold',))
    txt.tag_configure('head', font=MONO + ('bold',), background='#eef0f3')
    txt.tag_configure('mark', background='#fff4e5')
    return frame, txt


def set_text(txt, content):
    txt.configure(state='normal')
    txt.delete('1.0', 'end')
    for line in content.split('\n'):
        tags = ()
        if line.startswith('['):
            tags = ('head',)
        elif '◀ Device' in line or line.lstrip().startswith('Device '):
            tags = ('dev',)
        elif '◀ External' in line or line.lstrip().startswith('External '):
            tags = ('ext',)
        elif line.lstrip().startswith('▶'):
            tags = ('mark',)
        txt.insert('end', line + '\n', tags)
    txt.configure(state='disabled')


def make_detail(parent):
    """판정 근거 / 원본 레코드 / 아티팩트 정보 탭."""
    nb = ttk.Notebook(parent)
    texts = {}
    for name in TABS:
        f, texts[name] = make_text(nb)
        nb.add(f, text=name)
    return nb, texts


def set_detail(texts, content=None):
    for name, txt in texts.items():
        set_text(txt, (content or {}).get(name, ''))


def _dpi_aware():
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass


class App(tk.Tk):
    def __init__(self):
        _dpi_aware()
        super().__init__()
        self.title(f'TimeAnchor Analyzer v{__version__}')
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1600, int(sw * 0.9)), min(980, int(sh * 0.88))
        self.geometry(f'{w}x{h}+{(sw - w) // 2}+{(sh - h) // 3}')
        self.minsize(1000, 640)
        style = ttk.Style(self)
        if 'vista' in style.theme_names():
            style.theme_use('vista')
        style.configure('Treeview', rowheight=22)
        self.src = None
        self.result = None
        self.ctx = None
        self.q = queue.Queue()
        self._rec_index, self._an_index = {}, {}
        self._cluster_filter = None

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill='both', expand=True, padx=8, pady=8)
        self.tab_collect = ttk.Frame(self.nb, padding=10)
        self.tab_analyze = ttk.Frame(self.nb, padding=10)
        self.tab_result = ttk.Frame(self.nb, padding=10)
        self.nb.add(self.tab_collect, text='  ① 수집  ')
        self.nb.add(self.tab_analyze, text='  ② 분석  ')
        self.nb.add(self.tab_result, text='  ③ 결과  ')
        self.status = tk.StringVar(value='분석할 증거 이미지 선택')
        ttk.Label(self, textvariable=self.status, anchor='w', padding=(10, 2)).pack(fill='x', side='bottom')

        self._build_collect()
        self._build_analyze()
        self._build_result()
        self.after(100, self._poll)

    # ================================================================ ① 수집
    def _build_collect(self):
        t = self.tab_collect
        top = ttk.Frame(t)
        top.pack(fill='x')
        ttk.Label(top, text='증거 경로').pack(side='left')
        self.path_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.path_var).pack(side='left', fill='x', expand=True, padx=6)
        ttk.Button(top, text='폴더…', command=self._pick_dir).pack(side='left')
        ttk.Button(top, text='이미지 파일…', command=self._pick_file).pack(side='left', padx=4)
        ttk.Button(top, text='열기 및 아티팩트 탐색', command=self._open_source).pack(side='left')
        ttk.Label(t, foreground='#5a6270',
                  text='지원 형식: UFED 이미지 zip(FFS, 논리 추출), 물리 덤프(.bin, 복호화된 ext4), '
                       '패키지별 tar 폴더, forensic 세션 폴더(logical/*.tar), 단일 .tar, '
                       '추출 폴더(data/data, sdcard, ADB 백업 apps/ 등). 하위 폴더 구조 자동 인식'
                  ).pack(anchor='w', pady=(4, 0))

        body = ttk.Panedwindow(t, orient='horizontal')
        body.pack(fill='both', expand=True, pady=(8, 0))
        left = ttk.Labelframe(body, text='기기 / 수집 정보', padding=6)
        right = ttk.Labelframe(body, text='앱별 아티팩트 탐색 결과', padding=6)
        body.add(left, weight=1)
        body.add(right, weight=3)
        f, self.info_tree = make_tree(left, ('항목', '값'), (90, 260))
        f.pack(fill='both', expand=True)

        self.art_tree = ttk.Treeview(right, columns=('경로', '크기', 'mtime'), show='tree headings')
        self.art_tree.heading('#0', text='앱 모듈')
        self.art_tree.column('#0', width=280)
        for c, w in (('경로', 560), ('크기', 100), ('mtime', 170)):
            self.art_tree.heading(c, text=c)
            self.art_tree.column(c, width=w, anchor='w')
        ys = ttk.Scrollbar(right, orient='vertical', command=self.art_tree.yview)
        self.art_tree.configure(yscrollcommand=ys.set)
        self.art_tree.pack(side='left', fill='both', expand=True)
        ys.pack(side='left', fill='y')

        bottom = ttk.Frame(t)
        bottom.pack(fill='x', pady=(8, 0))
        ttk.Button(bottom, text='다음: 분석 설정 →', command=lambda: self.nb.select(self.tab_analyze)).pack(side='right')

    def _pick_dir(self):
        d = filedialog.askdirectory(title='폴더 선택 (UFED 케이스 폴더, 패키지별 tar 폴더, forensic 세션 폴더, 추출 폴더)')
        if d:
            self.path_var.set(d)
            self._open_source()

    def _pick_file(self):
        f = filedialog.askopenfilename(title='이미지 파일 선택', filetypes=[
            ('이미지', '*.zip *.bin *.tar'), ('모든 파일', '*.*')])
        if f:
            self.path_var.set(f)
            self._open_source()

    def _open_source(self):
        path = self.path_var.get().strip()
        if not path:
            return
        if self.src:
            self.src.close()
            self.src = None
        self.status.set('증거 여는 중… (파일 목록 색인)')
        self.update_idletasks()
        try:
            self.src = EvidenceSource(path)
        except Exception as e:  # noqa: BLE001
            messagebox.showerror('열기 실패', str(e))
            self.status.set('열기 실패')
            return
        info = self.src.device_info()
        self.year_var.set(guess_year(info))
        self.info_tree.delete(*self.info_tree.get_children())
        for k, v in info.items():
            self.info_tree.insert('', 'end', values=(k, v))
        self.art_tree.delete(*self.art_tree.get_children())
        found = scan(self.src)
        total = 0
        for m in ALL_MODULES:
            paths = found[m.name]
            total += len(paths)
            node = self.art_tree.insert('', 'end', text=f'{m.label}  ({len(paths)})' if paths else f'{m.label}  (없음)')
            for p in paths[:500]:
                self.art_tree.insert(node, 'end', text='', values=(p, f'{self.src.size(p):,}', fmt_ts(self.src.mtime(p), self._tz())))
        self.status.set(f'{self.src.kind} 열기 완료. 아티팩트 {total}개 확인. ② 분석 탭에서 분석 실행 가능')

    # ================================================================ ② 분석
    def _build_analyze(self):
        t = self.tab_analyze
        opt = ttk.Labelframe(t, text='분석 설정', padding=10)
        opt.pack(fill='x')
        self.tol_var = tk.IntVar(value=600)
        self.tz_var = tk.IntVar(value=9)
        self.year_var = tk.IntVar(value=guess_year({}))
        for i, (lab, var, lo, hi, hint) in enumerate((
                ('허용 오차(초)', self.tol_var, 0, 86400, '|Device - External|가 허용 오차 이내이면 일치'),
                ('표시 시간대(UTC±)', self.tz_var, -12, 14, '화면·보고서에 적용할 시간대. 내부 계산은 UTC'),
                ('로그 기준 연도', self.year_var, 2000, 2100, '연도가 없는 로그의 MM-DD에 적용. UFED 수집 연도로 자동 설정'))):
            ttk.Label(opt, text=lab).grid(row=i, column=0, sticky='w', pady=2)
            ttk.Spinbox(opt, from_=lo, to=hi, textvariable=var, width=10).grid(row=i, column=1, sticky='w', padx=6)
            ttk.Label(opt, text=hint, foreground='#5a6270').grid(row=i, column=2, sticky='w')

        mods = ttk.Labelframe(t, text='분석 대상 앱 모듈', padding=10)
        mods.pack(fill='x', pady=10)
        self.mod_vars = {}
        for i, m in enumerate(ALL_MODULES):
            v = tk.BooleanVar(value=True)
            self.mod_vars[m.name] = v
            ttk.Checkbutton(mods, text=m.label, variable=v).grid(row=i // 4, column=i % 4, sticky='w', padx=6, pady=2)

        run = ttk.Frame(t)
        run.pack(fill='x')
        self.run_btn = ttk.Button(run, text='▶ 분석 실행', command=self._run)
        self.run_btn.pack(side='left')
        self.pbar = ttk.Progressbar(run, mode='determinate', length=400)
        self.pbar.pack(side='left', padx=10)
        self.log = tk.Text(t, height=12, font=MONO, state='disabled', background='#f8f9fb')
        self.log.pack(fill='both', expand=True, pady=(10, 0))

    def _tz(self):
        try:
            return int(self.tz_var.get())
        except (tk.TclError, ValueError, AttributeError):
            return 9

    def _log(self, msg):
        self.log.configure(state='normal')
        self.log.insert('end', msg + '\n')
        self.log.see('end')
        self.log.configure(state='disabled')

    def _run(self):
        if not self.src:
            messagebox.showinfo('안내', '① 수집 탭에서 증거 이미지를 연 후 분석 실행')
            self.nb.select(self.tab_collect)
            return
        mods = [m for m in ALL_MODULES if self.mod_vars[m.name].get()]
        self.ctx = Context(int(self.tol_var.get()), self._tz(), int(self.year_var.get()))
        self.run_btn.configure(state='disabled')
        self.pbar.configure(maximum=len(mods), value=0)
        self._log(f'분석 시작: 모듈 {len(mods)}개, 허용 오차 {self.ctx.tolerance}초')

        def work():
            try:
                res = analyze(self.src, self.ctx, mods, progress=lambda i, n, lab: self.q.put(('prog', i, lab)))
                self.q.put(('done', res))
            except Exception as e:  # noqa: BLE001
                self.q.put(('fail', str(e)))
        threading.Thread(target=work, daemon=True).start()

    def _poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == 'prog':
                    self.pbar.configure(value=msg[1])
                    self._log(f'  [{msg[1]}] {msg[2]}')
                elif msg[0] == 'done':
                    self.result = msg[1]
                    self.run_btn.configure(state='normal')
                    for e in self.result.errors:
                        self._log('오류: ' + e)
                    self._log(f'완료: 레코드 {len(self.result.records)}건, Time Anomaly {len(self.result.anomalies)}건')
                    self._fill_result()
                    self.nb.select(self.tab_result)
                elif msg[0] == 'fail':
                    self.run_btn.configure(state='normal')
                    self._log('실패: ' + msg[1])
                    messagebox.showerror('분석 실패', msg[1])
        except queue.Empty:
            pass
        self.after(100, self._poll)

    # ================================================================ ③ 결과
    def _build_result(self):
        t = self.tab_result
        self.verdict_var = tk.StringVar(value='분석 결과 없음')
        ttk.Label(t, textvariable=self.verdict_var, font=('Malgun Gothic', 12, 'bold'), padding=(0, 0, 0, 8),
                  wraplength=1400).pack(fill='x')
        self.inner = ttk.Notebook(t)
        self.inner.pack(fill='both', expand=True)

        # --- 요약
        s = ttk.Frame(self.inner, padding=6)
        self.inner.add(s, text='요약')
        hdr = ttk.Frame(s)
        hdr.pack(fill='x')
        ttk.Label(hdr, text='추정 조작 오프셋. 불일치 레코드를 Δ로 분류. 행을 두 번 클릭하면 해당 레코드만 표시',
                  font=('Malgun Gothic', 10, 'bold')).pack(side='left')
        self.show_single = tk.BooleanVar(value=False)
        ttk.Checkbutton(hdr, text='단일 앱 그룹도 표시. 회색 행은 지연 수신·재동기화 가능성', variable=self.show_single,
                        command=self._fill_clusters).pack(side='right')
        f, self.cl_tree = make_tree(s, ('#', 'Δ = Device-External', '독립 사건 (레코드)', '근거 앱 수 (모듈)', '외부 참조 시각 구간 (External)',
                                        '스마트폰 시각 구간 (Device)'),
                                    (40, 150, 130, 300, 300, 300), height=7)
        f.pack(fill='x', pady=(4, 12))
        self.cl_tree.tag_configure('single', foreground='#7a808a', background='#f1f2f4')
        self.cl_tree.bind('<Double-1>', self._cluster_drill)
        ttk.Label(s, text='앱별 집계', font=('Malgun Gothic', 10, 'bold')).pack(anchor='w')
        f, self.sum_tree = make_tree(s, ('앱', '레코드', 'Device+External 앵커', '일치', '불일치', 'Device만', 'External만',
                                         '판정 제외', 'Anomaly'), (240, 70, 150, 70, 70, 80, 90, 80, 80), height=11)
        f.pack(fill='both', expand=True, pady=(4, 0))

        # --- 레코드 (위: 목록 / 아래: 원본 근거)
        r = ttk.Frame(self.inner, padding=6)
        self.inner.add(r, text='레코드')
        flt = ttk.Frame(r)
        flt.pack(fill='x', pady=(0, 6))
        ttk.Label(flt, text='앱').pack(side='left')
        self.f_mod = ttk.Combobox(flt, state='readonly', width=28, values=['전체'] + [m.label for m in ALL_MODULES])
        self.f_mod.set('전체')
        self.f_mod.pack(side='left', padx=4)
        ttk.Label(flt, text='판정').pack(side='left', padx=(10, 0))
        self.f_ver = ttk.Combobox(flt, state='readonly', width=20, values=[
            '전체', '앵커(Device+External)', '불일치', '일치', V_DEVICE_ONLY, V_EXTERNAL_ONLY, V_EXCLUDED, '보정 추정 있음'])
        self.f_ver.set('전체')
        self.f_ver.pack(side='left', padx=4)
        ttk.Label(flt, text='검색').pack(side='left', padx=(10, 0))
        self.f_txt = tk.StringVar()
        e = ttk.Entry(flt, textvariable=self.f_txt, width=30)
        e.pack(side='left', padx=4)
        for w in (self.f_mod, self.f_ver):
            w.bind('<<ComboboxSelected>>', lambda _e: self._fill_records())
        e.bind('<Return>', lambda _e: self._fill_records())
        ttk.Button(flt, text='필터 초기화', command=self._reset_filter).pack(side='left', padx=6)
        self.rec_count = tk.StringVar()
        ttk.Label(flt, textvariable=self.rec_count).pack(side='right')

        pane = ttk.Panedwindow(r, orient='vertical')
        pane.pack(fill='both', expand=True)
        cols = ('앱', '항목', 'Device 필드', 'Device 시각', 'External 필드', 'External 시각', 'Δ = Device-External',
                '판정', '그룹', '보정 추정 시각')
        f, self.rec_tree = make_tree(pane, cols, (80, 320, 210, 165, 210, 165, 140, 120, 50, 165), height=12)
        pane.add(f, weight=3)
        self.rec_tree.tag_configure('bad', background='#feeceb')
        self.rec_tree.tag_configure('ok', background='#eef8f1')
        self.rec_tree.tag_configure('est', background='#fff4e5')
        self.rec_tree.bind('<<TreeviewSelect>>', self._show_record)
        det = ttk.Labelframe(pane, text='선택한 레코드. 판정 근거는 도구의 해석, 원본 레코드는 이미지에서 다시 읽은 값, 아티팩트 정보는 경로·해시값', padding=4)
        pane.add(det, weight=2)
        bar = ttk.Frame(det)
        bar.pack(fill='x')
        ttk.Button(bar, text='원본 아티팩트 내보내기 (SHA-256 포함)…', command=lambda: self._export_refs(self._sel_record())).pack(side='left')
        ttk.Button(bar, text='경로 복사', command=lambda: self._copy_path(self._sel_record())).pack(side='left', padx=6)
        f, self.rec_detail = make_detail(det)
        f.pack(fill='both', expand=True, pady=(4, 0))

        # --- Anomaly
        a = ttk.Frame(self.inner, padding=6)
        self.inner.add(a, text='Time Anomaly')
        pane2 = ttk.Panedwindow(a, orient='vertical')
        pane2.pack(fill='both', expand=True)
        f, self.an_tree = make_tree(pane2, ('앱', '유형', '시각(로그/스마트폰)', '내용', '아티팩트'), (90, 150, 160, 520, 420), height=12)
        pane2.add(f, weight=3)
        self.an_tree.bind('<<TreeviewSelect>>', self._show_anomaly)
        det2 = ttk.Labelframe(pane2, text='선택한 Anomaly. 원본 레코드 탭에서 해당 로그의 전후 내용 확인', padding=4)
        pane2.add(det2, weight=2)
        bar2 = ttk.Frame(det2)
        bar2.pack(fill='x')
        ttk.Button(bar2, text='원본 아티팩트 내보내기 (SHA-256 포함)…', command=lambda: self._export_refs(self._sel_anomaly())).pack(side='left')
        f, self.an_detail = make_detail(det2)
        f.pack(fill='both', expand=True, pady=(4, 0))

        # --- 필드 판별 기준
        g = ttk.Frame(self.inner, padding=6)
        self.inner.add(g, text='시각 필드 판별 기준')
        ttk.Label(g, foreground='#5a6270', text='Device는 스마트폰 시스템 시계로 생성한 타임스탬프로 시각 조작의 영향 대상. '
                                                'External은 서버·네트워크·클라우드에서 수신한 외부 참조 시각').pack(anchor='w', pady=(0, 6))
        f, src_tree = make_tree(g, ('앱', '아티팩트', '필드', '출처', '설명'), (220, 200, 330, 110, 500), height=20)
        f.pack(fill='both', expand=True)
        for m in ALL_MODULES:
            for art, fld, kind, desc in m.time_sources:
                src_tree.insert('', 'end', values=(m.label, art, fld, kind, desc))

        bar = ttk.Frame(t)
        bar.pack(fill='x', pady=(8, 0))
        ttk.Button(bar, text='HTML 보고서 저장…', command=self._export_html).pack(side='right')
        ttk.Button(bar, text='CSV 저장…', command=self._export_csv).pack(side='right', padx=6)

    def _fill_result(self):
        res, tz = self.result, self._tz()
        strong = [c for c in res.clusters if len(c.apps) >= 2]
        if strong:
            parts = [f'{fmt_delta(c.offset_s)} ({fmt_ts(c.te_from, tz)[:10]})'
                     for c in strong]
            self.verdict_var.set(f'시스템 시각 조작 정황 {len(strong)}구간: ' + ', '.join(parts))
        else:
            self.verdict_var.set('복수 앱에서 확인된 시각 오프셋 없음. 조작 정황 미검출')
        self._cluster_filter = None
        self._fill_clusters()
        self.sum_tree.delete(*self.sum_tree.get_children())
        an = Counter(x.module for x in res.anomalies)
        for m in ALL_MODULES:
            rs = [x for x in res.records if x.module == m.name]
            v = Counter(x.verdict for x in rs)
            anchors = sum(1 for x in rs if x.td is not None and x.te is not None)
            if not rs and not an[m.name]:
                continue
            self.sum_tree.insert('', 'end', values=(m.label, len(rs), anchors, v[V_MATCH] + v[V_MATCH_ORDER],
                                                    v[V_MISMATCH] + v[V_MISMATCH_ORDER], v[V_DEVICE_ONLY],
                                                    v[V_EXTERNAL_ONLY], v[V_EXCLUDED], an[m.name]))
        self.an_tree.delete(*self.an_tree.get_children())
        self._an_index = {}
        for x in res.anomalies:
            self._an_index[self.an_tree.insert('', 'end', values=(x.module, x.kind, x.when, x.detail, x.artifact))] = x
        set_detail(self.an_detail)
        self._fill_records()

    def _fill_clusters(self):
        if not self.result:
            return
        tz = self._tz()
        self.cl_tree.delete(*self.cl_tree.get_children())
        for c in self.result.clusters:
            single = len(c.apps) < 2
            if single and not self.show_single.get():
                continue
            self.cl_tree.insert('', 'end', iid=f'c{c.no}', tags=('single',) if single else (), values=(
                c.no, fmt_delta(c.offset_s), f'{c.events} ({c.count})', f'{len(c.apps)} ({", ".join(c.modules)})',
                f'{fmt_ts(c.te_from, tz)} ~ {fmt_ts(c.te_to, tz)}', f'{fmt_ts(c.td_from, tz)} ~ {fmt_ts(c.td_to, tz)}'))

    def _cluster_drill(self, _e):
        sel = self.cl_tree.selection()
        if not sel:
            return
        self._cluster_filter = int(sel[0][1:])
        self.f_mod.set('전체')
        self.f_ver.set('전체')
        self.f_txt.set('')
        self._fill_records()
        self.inner.select(1)

    def _reset_filter(self):
        self._cluster_filter = None
        self.f_mod.set('전체')
        self.f_ver.set('전체')
        self.f_txt.set('')
        self._fill_records()

    def _filtered(self):
        mod, ver = self.f_mod.get(), self.f_ver.get()
        txt = self.f_txt.get().strip().lower()
        for r in self.result.records:
            if self._cluster_filter is not None and r.cluster != self._cluster_filter:
                continue
            if mod != '전체' and LABEL[r.module] != mod:
                continue
            if ver == '앵커(Device+External)' and not (r.td is not None and r.te is not None):
                continue
            if ver == '보정 추정 있음' and r.est_real is None:
                continue
            if ver in ('불일치', '일치') and not r.verdict.startswith(ver):
                continue
            if ver in (V_DEVICE_ONLY, V_EXTERNAL_ONLY, V_EXCLUDED) and r.verdict != ver:
                continue
            if txt and txt not in (r.item + r.artifact).lower():
                continue
            yield r

    def _fill_records(self):
        if not self.result:
            return
        tz = self._tz()
        self.rec_tree.delete(*self.rec_tree.get_children())
        self._rec_index = {}
        n = 0
        for r in self._filtered():
            tag = 'bad' if r.verdict.startswith('불일치') else 'ok' if r.verdict.startswith('일치') else 'est' if r.est_real else ''
            iid = self.rec_tree.insert('', 'end', tags=(tag,), values=(
                r.module, r.item, r.td_field, fmt_ts(r.td, tz), r.te_field, fmt_ts(r.te, tz),
                fmt_delta(r.delta_s), r.verdict, '' if r.cluster is None else f'#{r.cluster}', fmt_ts(r.est_real, tz)))
            self._rec_index[iid] = r
            n += 1
        cf = f' (그룹 #{self._cluster_filter})' if self._cluster_filter is not None else ''
        self.rec_count.set(f'{n:,}건 표시{cf}')
        set_detail(self.rec_detail)

    def _sel_record(self):
        sel = self.rec_tree.selection()
        return self._rec_index.get(sel[0]) if sel else None

    def _sel_anomaly(self):
        sel = self.an_tree.selection()
        return self._an_index.get(sel[0]) if sel else None

    def _show_record(self, _e=None):
        r = self._sel_record()
        if r:
            set_detail(self.rec_detail, describe_record(self.src, r, self.ctx, self.result.clusters))

    def _show_anomaly(self, _e=None):
        a = self._sel_anomaly()
        if a:
            set_detail(self.an_detail, describe_anomaly(self.src, a, self.ctx))

    def _export_refs(self, item):
        if not item or not item.refs:
            return
        d = filedialog.askdirectory(title='원본 아티팩트를 저장할 폴더')
        if d:
            paths = export_refs(self.src, item.refs, d)
            self.status.set(f'{len(paths)}개 파일 저장 + SHA256SUMS.txt: {d}')

    def _copy_path(self, item):
        if item:
            self.clipboard_clear()
            self.clipboard_append('\n'.join(dict.fromkeys(ref['path'] for ref in item.refs)) or item.artifact)
            self.status.set('아티팩트 경로 클립보드 복사 완료')

    def _export_csv(self):
        if not self.result:
            return
        p = filedialog.asksaveasfilename(defaultextension='.csv', filetypes=[('CSV', '*.csv')], initialfile='timeanchor_records.csv')
        if p:
            write_csv(self.result, p, self._tz())
            self.status.set(f'CSV 저장: {p}')

    def _export_html(self):
        if not self.result:
            return
        p = filedialog.asksaveasfilename(defaultextension='.html', filetypes=[('HTML', '*.html')], initialfile='timeanchor_report.html')
        if p:
            write_html(self.result, p, self.src.device_info(), self._tz())
            self.status.set(f'HTML 보고서 저장: {p}')
            if messagebox.askyesno('저장 완료', '보고서를 열까요?'):
                os.startfile(p)


def main():
    App().mainloop()


if __name__ == '__main__':
    main()
