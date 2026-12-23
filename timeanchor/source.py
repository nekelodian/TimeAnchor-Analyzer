"""증거 소스 접근 계층 (수집 단계).

지원 입력
  - UFED 이미지 zip (FFS, 논리 추출), 물리 덤프(.bin, 복호화된 ext4 USERDATA)
  - tar: 패키지별 tar 폴더, forensic 세션 폴더(logical/*.tar), 단일 .tar
  - 추출 폴더: 이미 풀어 둔 결과. 상위 폴더 이름과 무관하게 Android 경로 구조를 찾는다.
zip, tar는 풀지 않고 직접 읽는다.

내부 경로는 모두 '/data/...' 형태로 정규화한다. 추출 도구마다 다른 경로 표기를 같은 경로로 맞춘다 (zip, 폴더).
  .../data/data/<pkg>/...                     → /data/data/<pkg>/...  (앞의 'Dump/', 'fs/' 등 감싼 폴더는 무시)
  .../data/user/0/<pkg>/...                   → /data/data/<pkg>/...
  .../storage/emulated/0/..., .../sdcard/...  → /data/media/0/...
  ADB 백업 형식 apps/<pkg>/db|f|r|c|sp/...    → /data/data/<pkg>/databases|files|.|cache|shared_prefs/...
  ADB 백업 형식 shared/0/...                  → /data/media/0/...
"""
import configparser
import glob
import io
import json
import os
import stat
import re
import shutil
import struct
import tarfile
import tempfile
import threading
import time
import zipfile


_BACKUP_DIRS = {'db': 'databases/', 'f': 'files/', 'r': '', 'c': 'cache/', 'sp': 'shared_prefs/'}
_ANCHORS = (
    (re.compile(r'(?:^|/)data/(data|user/\d+|user_de/\d+|system_ce|system_de|system|media/\d+|misc)/(.*)'),
     lambda m: f'/data/{m.group(1)}/{m.group(2)}'),
    (re.compile(r'(?:^|/)(?:storage/emulated/\d+|mnt/sdcard|sdcard)/(.*)'),
     lambda m: f'/data/media/0/{m.group(1)}'),
    (re.compile(r'(?:^|/)apps/([^/]+)/(db|f|r|c|sp)/(.*)'),
     lambda m: f'/data/data/{m.group(1)}/{_BACKUP_DIRS[m.group(2)]}{m.group(3)}'),
    (re.compile(r'(?:^|/)shared/\d+/(.*)'),
     lambda m: f'/data/media/0/{m.group(1)}'),
)
_USER0 = re.compile(r'^/data/user/0/')


def _norm(p):
    """추출 도구별 경로 → '/data/...' 정규 경로. Android 경로로 볼 수 없으면 None."""
    p = p.replace('\\', '/').lstrip('/')
    best = None
    for rx, conv in _ANCHORS:
        m = rx.search(p)
        if m and (best is None or m.start() < best[0]):
            best = (m.start(), conv(m))
    if best is None:
        return None
    return _USER0.sub('/data/data/', best[1])


def _is_android_zip(path):
    try:
        with zipfile.ZipFile(path) as z:
            return any(_norm(n) for n in z.namelist()[:5000])
    except (zipfile.BadZipFile, OSError):
        return False


def _image_files(root):
    """폴더 아래의 이미지 파일 (Android 경로가 든 zip, 물리 덤프 .bin)."""
    zips = [z for z in glob.glob(os.path.join(root, '**', '*.zip'), recursive=True) if _is_android_zip(z)]
    bins = glob.glob(os.path.join(root, '**', 'blk0_mmcblk0.bin'), recursive=True)
    return sorted(zips + bins)


def _find_ufd(start, stop=None):
    """이미지 위치에서 상위로 올라가며 UFED 케이스 정보 파일(.ufd)을 찾는다."""
    d = os.path.abspath(start)
    stop = os.path.abspath(stop) if stop else None
    for _ in range(4):
        hits = glob.glob(os.path.join(d, '*.ufd'))
        if hits:
            return hits[0]
        if d == stop or os.path.dirname(d) == d:
            break
        d = os.path.dirname(d)
    return None


PACKAGE_TAR = re.compile(r'^([A-Za-z][\w.]*)\.[0-9a-f]{32}\.[0-9a-f]{32}\.tar$')


def _package_of(tar_path):
    """패키지별 추출 tar('<패키지>.<32hex>.<32hex>.tar')면 패키지 이름, 아니면 None."""
    m = PACKAGE_TAR.match(os.path.basename(tar_path))
    return m.group(1) if m else None


def _tar_path(tar_path, name):
    """tar 멤버 이름 → 정규화 경로.

    패키지 tar: '<패키지>/...'                                   → /data/data/<패키지>/...
    볼륨 tar  : data_user_0 'user/0/...', storage_emulated_0 'media/0/...',
                data_misc_ce 'misc_ce/...' 등 /data 기준 상대 경로 → /data/...
                data_remaining 'data/...' (/data 자체)          → /data/...
    """
    n = name.replace('\\', '/')
    while n.startswith('./'):
        n = n[2:]
    n = n.lstrip('/')
    pkg = _package_of(tar_path)
    if pkg and (n == pkg or n.startswith(pkg + '/')):
        p = '/data/data/' + n
    elif n.startswith('data/'):
        p = '/' + n
    else:
        p = '/data/' + n
    if p.startswith('/data/user/0/'):
        p = '/data/data/' + p[len('/data/user/0/'):]
    return p


def _session_tars(path):
    """forensic 수집 세션 폴더(manifest.json + logical/*.tar)의 완료된 볼륨 tar. 미완료 partials/*.tar.partial은 제외."""
    if not os.path.isfile(os.path.join(path, 'manifest.json')):
        return []
    return sorted(glob.glob(os.path.join(path, 'logical', '*.tar')))


def find_images(root):
    """일괄 분석 대상: 이미지 파일(zip, .bin), forensic 세션 폴더, 패키지별 tar 폴더."""
    hits = _image_files(root)
    for d, _, files in os.walk(root):
        if 'manifest.json' in files and glob.glob(os.path.join(d, 'logical', '*.tar')):   # forensic 세션 폴더
            hits.append(d)
        elif any(_package_of(f) for f in files):                                            # 패키지별 tar 폴더
            hits.append(d)
    return sorted(hits)


class _TarEntry:
    __slots__ = ('tf', 'info')

    def __init__(self, tf, info):
        self.tf, self.info = tf, info


class _OffsetIO(io.RawIOBase):
    """원본 디스크 이미지의 한 파티션을 독립 파일처럼 읽게 해 주는 래퍼."""

    def __init__(self, f, offset, size):
        self.f, self.offset, self.size, self.pos = f, offset, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, pos, whence=0):
        self.pos = pos if whence == 0 else self.pos + pos if whence == 1 else self.size + pos
        return self.pos

    def tell(self):
        return self.pos

    def readinto(self, b):
        self.f.seek(self.offset + self.pos)
        data = self.f.read(min(len(b), max(0, self.size - self.pos)))
        b[:len(data)] = data
        self.pos += len(data)
        return len(data)


def gpt_partitions(f):
    """GPT 파티션 목록 [(이름, 시작 바이트, 크기 바이트)]."""
    f.seek(512)
    hdr = f.read(92)
    if hdr[:8] != b'EFI PART':
        return []
    lba, count, esize = struct.unpack('<QII', hdr[72:88])
    f.seek(lba * 512)
    table = f.read(count * esize)
    out = []
    for i in range(count):
        e = table[i * esize:(i + 1) * esize]
        if e[:16] == b'\0' * 16:
            continue
        first, last = struct.unpack('<QQ', e[32:48])
        out.append((e[56:128].decode('utf-16le').rstrip('\0'), first * 512, (last - first + 1) * 512))
    return out


# ext4 이미지에서 분석에 필요한 /data 하위 폴더만 색인한다 (전체 순회는 수십 분 소요)
EXT4_ROOTS = ('data', 'user_de', 'system_ce', 'system_de', 'media')


class EvidenceSource:
    """UFED 케이스 폴더 / EXTRACTION_FFS.zip / 추출 폴더 / 물리 덤프(.bin) /
    패키지별 tar 폴더 / forensic 세션 폴더(logical/*.tar) / 단일 .tar 를 동일한 인터페이스로 다룬다."""

    def __init__(self, path):
        self.input_path = path
        self.zip = None
        self.root = None
        self.ext = None
        self.ufd = None
        self.tars = []          # 열린 tar 경로
        self.manifest = None    # forensic 세션 manifest.json
        self._tfs = []
        self._tar_lock = threading.Lock()   # TarFile은 파일 객체 하나를 공유하므로 읽기를 직렬화 (GUI 스레드 + 분석 스레드)
        self._entries = {}      # 정규화 경로 -> ZipInfo / _TarEntry / ext4 inode / 실제 파일 경로
        self._tmp = tempfile.mkdtemp(prefix='timeanchor_')
        self._open(path)

    # ---------- 열기 ----------
    def _open(self, path):
        if os.path.isfile(path) and path.lower().endswith('.zip'):
            self._open_zip(path)
            return
        if os.path.isfile(path) and path.lower().endswith('.bin'):
            self._open_ext4(path)
            return
        if os.path.isfile(path) and path.lower().endswith('.tar'):
            self._open_tars([path])
            return
        if os.path.isfile(path) and path.lower().endswith('.ufd'):
            path = os.path.dirname(path)
        if not os.path.isdir(path):
            raise FileNotFoundError(path)
        # forensic 수집 세션 폴더: logical/ 의 볼륨 tar
        tars = _session_tars(path)
        if tars:
            with open(os.path.join(path, 'manifest.json'), encoding='utf-8-sig') as f:
                self.manifest = json.load(f)
            self._open_tars(tars)
            return
        # 패키지별 추출 tar가 바로 아래에 놓인 폴더
        tars = sorted(t for t in glob.glob(os.path.join(path, '*.tar')) if _package_of(t))
        if tars:
            self._open_tars(tars)
            return
        # 케이스 폴더: 하위의 이미지 파일(Android 경로가 든 zip, .bin), 없으면 폴더 자체를 추출 폴더로 읽음
        imgs = _image_files(path)
        if len(imgs) > 1:
            raise ValueError('이미지가 여러 개 포함된 폴더. 기기별 폴더 또는 이미지 파일 선택 필요\n' + '\n'.join(imgs))
        if imgs:
            self._open(imgs[0])
            return
        self._open_dir(path)

    def _open_ext4(self, bpath):
        try:
            from dissect.extfs import ExtFS
        except ImportError as e:
            raise RuntimeError('물리 덤프 분석에 dissect.extfs 설치 필요\npython -m pip install dissect.extfs') from e
        f = open(bpath, 'rb')
        parts = {name.upper(): (off, size) for name, off, size in gpt_partitions(f)}
        if 'USERDATA' not in parts:
            raise ValueError('GPT에서 USERDATA 파티션 미확인')
        off, size = parts['USERDATA']
        f.seek(off + 0x438)
        if f.read(2) != b'\x53\xef':
            raise ValueError('USERDATA가 ext4 형식이 아니거나 암호화된 상태. 복호화된 ext4 덤프 필요')
        self.ext = ExtFS(io.BufferedReader(_OffsetIO(f, off, size), 1 << 20))
        self._ext_file = f

        def walk(inode, path, depth):
            try:
                children = inode.listdir()
            except Exception:  # noqa: BLE001 - 손상 디렉터리는 건너뜀
                return
            for name, child in children.items():
                if name in ('.', '..'):
                    continue
                p = f'{path}/{name}'
                try:
                    if child.filetype == stat.S_IFDIR:
                        if depth < 40:
                            walk(child, p, depth + 1)
                    elif child.filetype == stat.S_IFREG:
                        self._entries[p] = child
                except Exception:  # noqa: BLE001
                    continue
        root = self.ext.get('/')
        for top, node in root.listdir().items():
            if top in EXT4_ROOTS:
                walk(node, '/data/' + top, 1)
        self.ufd = _find_ufd(os.path.dirname(bpath))

    def _open_zip(self, zpath):
        self.zip = zipfile.ZipFile(zpath)
        for info in self.zip.infolist():
            if not info.is_dir():
                self._add(info.filename, info)
        if not self._entries:
            raise ValueError('zip 안에서 Android 경로(data/data, data/media 등) 미확인')
        self.ufd = _find_ufd(os.path.dirname(zpath))

    def _add(self, raw, entry):
        p = _norm(raw)
        if p and p not in self._entries:
            self._entries[p] = entry

    def _open_tars(self, paths):
        for tp in paths:
            tf = tarfile.open(tp, 'r:')
            self._tfs.append(tf)
            self.tars.append(tp)
            for info in tf:
                if info.isfile():
                    self._entries[_tar_path(tp, info.name)] = _TarEntry(tf, info)
            tf.members = []     # 색인은 _entries에 있으므로 TarFile 내부 목록은 비워 둠 (볼륨 tar는 수십만 항목)

    def _open_dir(self, dpath):
        self.root = dpath
        # USERDATA 파티션을 그대로 풀어 둔 폴더 (최상위에 data/, media/, system_ce/ 등)
        top = set(os.listdir(dpath))
        prefix = 'data/' if 'data' in top and top & {'media', 'system_ce', 'user_de', 'system_de'} else ''
        for dirpath, _, files in os.walk(dpath):
            for f in files:
                full = os.path.join(dirpath, f)
                self._add(prefix + os.path.relpath(full, dpath), full)
        if not self._entries:
            raise ValueError('폴더 안에서 Android 경로(data/data, data/media 등) 미확인')
        self.ufd = _find_ufd(dpath, dpath)

    def close(self):
        if self.zip:
            self.zip.close()
        if self.ext:
            self._ext_file.close()
        for tf in self._tfs:
            tf.close()
        shutil.rmtree(self._tmp, ignore_errors=True)

    # ---------- 조회 ----------
    @property
    def kind(self):
        if self.tars:
            if self.manifest is not None:
                return f'forensic 세션 tar ({len(self.tars)}개 볼륨)'
            if all(_package_of(t) for t in self.tars):
                return f'패키지별 tar ({len(self.tars)}개)'
            return 'tar'
        return '이미지 zip' if self.zip else '물리 덤프 (ext4 USERDATA)' if self.ext else '추출 폴더'

    def _is_ext(self, e):
        return self.ext is not None and not isinstance(e, (str, zipfile.ZipInfo, _TarEntry))

    def paths(self):
        return self._entries.keys()

    def exists(self, p):
        return p in self._entries

    def find(self, regex):
        r = re.compile(regex)
        return sorted(p for p in self._entries if r.search(p))

    def size(self, p):
        e = self._entries[p]
        if self._is_ext(e):
            return e.size
        if isinstance(e, _TarEntry):
            return e.info.size
        return e.file_size if isinstance(e, zipfile.ZipInfo) else os.path.getsize(e)

    def mtime(self, p):
        """파일 시스템 수정 시각 (epoch ms, UTC). 단말 시각(Device)."""
        e = self._entries.get(p)
        if e is None:
            return None
        if self._is_ext(e):
            return int(e.mtime.timestamp() * 1000)
        if isinstance(e, _TarEntry):
            return int(float(e.info.mtime) * 1000)    # tar 헤더 mtime: epoch 초(UTC), PAX면 소수 포함
        if not isinstance(e, zipfile.ZipInfo):
            return int(os.path.getmtime(e) * 1000)
        ex = e.extra
        i = 0
        while i + 4 <= len(ex):
            hid, sz = struct.unpack('<HH', ex[i:i + 4])
            data = ex[i + 4:i + 4 + sz]
            if hid == 0x5455 and sz >= 5 and data[0] & 1:   # extended timestamp
                return struct.unpack('<I', data[1:5])[0] * 1000
            i += 4 + sz
        return int(time.mktime(e.date_time + (0, 0, -1)) * 1000)

    def read(self, p, limit=None):
        e = self._entries[p]
        if self._is_ext(e):
            fh = e.open()
            return fh.read(limit) if limit else fh.read()
        if isinstance(e, _TarEntry):
            with self._tar_lock:
                fh = e.tf.extractfile(e.info)
                return fh.read(limit) if limit else fh.read()
        if isinstance(e, zipfile.ZipInfo):
            with self.zip.open(e) as f:
                return f.read(limit) if limit else f.read()
        with open(e, 'rb') as f:
            return f.read(limit) if limit else f.read()

    def local_copy(self, p):
        """SQLite DB를 -wal/-journal과 함께 임시 폴더로 복사하고 로컬 경로를 돌려준다."""
        dest_dir = os.path.join(self._tmp, str(abs(hash(p))))
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, os.path.basename(p))
        for suffix in ('', '-wal', '-journal'):
            src = p + suffix
            if src in self._entries and not os.path.exists(dest + suffix):
                with open(dest + suffix, 'wb') as out:
                    out.write(self.read(src))
        return dest

    def device_info(self):
        info = {'입력': self.input_path, '형식': self.kind, '파일 수': f'{len(self._entries):,}'}
        if self.tars:
            info['tar'] = ', '.join(_package_of(t) or os.path.basename(t) for t in self.tars)
        if self.manifest:
            m = self.manifest
            for k_out, k in (('모델', 'model'), ('시리얼', 'serial'), ('빌드', 'build'),
                             ('수집 방식', 'acquisition_kind'), ('수집 상태', 'status')):
                if m.get(k):
                    info[k_out] = m[k]
            vols = [f"{os.path.basename(v['file'])}={v.get('status', '')}"
                    for v in m.get('volume_results', []) if v.get('file')]
            if vols:
                info['볼륨 상태'] = ', '.join(vols) + '  (분석은 logical/*.tar만, partials 제외)'
        if self.ufd:
            cp = configparser.ConfigParser(strict=False, interpolation=None)
            cp.optionxform = str
            try:
                cp.read(self.ufd, encoding='utf-8-sig')
            except UnicodeDecodeError:
                cp.read(self.ufd, encoding='cp949')
            g = cp['General'] if cp.has_section('General') else {}
            d = cp['DeviceInfo'] if cp.has_section('DeviceInfo') else {}
            for k_out, sec, k in (('제조사', d, 'Vendor'), ('모델', d, 'Model'), ('OS', d, 'OS'),
                                  ('수집 도구', g, 'AcquisitionTool'), ('수집 방식', g, 'SelectedExtraction'),
                                  ('수집 시작', g, 'Date'), ('수집 종료', g, 'EndTime')):
                if k in sec:
                    info[k_out] = sec[k]
        return info
