"""앱별 분석 모듈.

각 모듈은 아티팩트 경로 패턴(수집 단계에서 탐색)과 analyze()를 가진다.
analyze()는 타임스탬프 필드마다 시각 출처(Device: 단말 시스템 시각 / External: 외부 참조 시각)를
지정한 Record와 Time Anomaly를 만들고, 각 레코드가 나온 원본 행과 파일을 refs로 남긴다.
필드별 시각 출처는 논문(Jang et al., 2026) Table 5와 TA 실험 이미지에서 확인한 결과를 따른다.
"""
import gzip
import os
import re
import sqlite3
import struct
from datetime import datetime
from email.utils import parsedate_to_datetime
from statistics import median
from urllib.parse import unquote, urlparse

from .model import Record, Anomaly, TD_AFTER_TE, valid_ms, ref_sql, ref_file, fmt_span

MEDIA = '/data/media/0'


def _db(src, path):
    con = sqlite3.connect(src.local_copy(path))
    con.row_factory = sqlite3.Row
    return con


def _has(con, table):
    return con.execute("select 1 from sqlite_master where type='table' and name=?", (table,)).fetchone() is not None


def _short(s, n=40):
    if s is None:
        return ''
    s = str(s).replace('\n', ' ').replace('\r', ' ')
    return s if len(s) <= n else s[:n] + '…'


def order_detail(id_label, id1, id2, field, t1, t2, ctx):
    """ID-시각 역전 내용. 'sms._id 25→26 (증가) | date 2026-11-28 09:42:09 → 2026-11-22 01:19:10 (-6d 8h 23m 0s 감소)'"""
    return f'{id_label} {id1}→{id2} (증가) | {field} {ctx.fmt(t1)} → {ctx.fmt(t2)} ({fmt_span((t2 - t1) / 1000)} 감소)'


def order_anomalies(module, path, table, key, field, rows, ctx):
    """레코드 번호(rows: [(id, ms)], id 순)는 증가하는데 Device 시각이 1분 이상 감소한 지점."""
    out, prev = [], None
    for rid, ms in rows:
        if ms is None:
            continue
        if prev and ms < prev[1] - 60_000:
            out.append(Anomaly(module, path, 'ID-시각 역전', ctx.fmt(ms),
                               order_detail(f'{table}.{key}', prev[0], rid, field, prev[1], ms, ctx),
                               refs=[ref_sql(path, table, key, prev[0]), ref_sql(path, table, key, rid)]))
        prev = (rid, ms)
    return out


class Module:
    name = ''
    label = ''
    patterns = []          # [(설명, 정규식)]
    time_sources = []      # [(아티팩트, 필드, 출처, 설명)], 결과 화면의 필드 판별 표

    def locate(self, src):
        found = []
        for _, rx in self.patterns:
            found += src.find(rx)
        return sorted(set(found))

    def analyze(self, src, ctx):
        raise NotImplementedError


# ------------------------------------------------------------------ 1. 통화
class Calls(Module):
    name = 'calls'
    label = '통화 (Phone)'
    patterns = [('calllog.db', r'^/data/(data|user_de/0)/com\.(samsung\.)?android\.providers\.contacts/databases/calllog\.db$')]
    time_sources = [('calllog.db', 'calls.date', 'Device', '통화 시각, 외부 시각 없음')]

    def analyze(self, src, ctx):
        recs, anoms = [], []
        kinds = {1: '수신', 2: '발신', 3: '부재중', 5: '거절', 6: '차단'}
        for p in self.locate(src):
            con = _db(src, p)
            if not _has(con, 'calls'):
                continue
            rows = con.execute('select _id, type, date, duration, number from calls order by _id').fetchall()
            for r in rows:
                recs.append(Record(self.name, p, f"#{r['_id']} {kinds.get(r['type'], r['type'])} {r['number'] or ''} ({r['duration']}s)",
                                   td_field='calls.date', td=valid_ms(r['date']),
                                   refs=[ref_sql(p, 'calls', '_id', r['_id'])]))
            anoms += order_anomalies(self.name, p, 'calls', '_id', 'date', [(r['_id'], valid_ms(r['date'])) for r in rows], ctx)
        return recs, anoms


# ------------------------------------------------------------------ 2. SMS/MMS
class Sms(Module):
    name = 'sms'
    label = 'SMS/MMS (메시지)'
    patterns = [
        ('mmssms.db', r'^/data/(data|user_de/0)/com\.android\.providers\.telephony/databases/mmssms\.db$'),
        ('Samsung message_content.db', r'^/data/(data|user_de/0)/com\.samsung\.android\.messaging/databases/message_content\.db$'),
        ('Google Messages bugle_db', r'^/data/(data|user_de/0)/com\.google\.android\.apps\.messaging/databases/bugle_db$'),
    ]
    time_sources = [
        ('mmssms.db', 'sms.date', 'Device', '스마트폰 저장 시각'),
        ('mmssms.db', 'sms.date_sent', 'External', 'SMSC 제출 시각 (수신만, 발신은 0)'),
        ('message_content.db', 'messages.created_timestamp', 'Device', ''),
        ('message_content.db', 'messages.sent_timestamp', 'External', '수신 메시지만'),
        ('bugle_db', 'messages.received_timestamp', 'Device', ''),
        ('bugle_db', 'messages.sent_timestamp', 'External', '수신 메시지만 (발신은 Device)'),
    ]

    def analyze(self, src, ctx):
        recs, anoms, seen = [], [], set()
        for p in self.locate(src):
            con = _db(src, p)
            if p.endswith('mmssms.db') and _has(con, 'sms'):
                rows = con.execute('select _id, type, date, date_sent, address, body from sms order by _id').fetchall()
                anoms += order_anomalies(self.name, p, 'sms', '_id', 'date', [(r['_id'], valid_ms(r['date'])) for r in rows], ctx)
                for r in rows:
                    key = (r['date'], r['date_sent'], r['type'], r['body'])
                    if key in seen:          # data/ 와 user_de/ 사본 중복 제거
                        continue
                    seen.add(key)
                    incoming = r['type'] == 1
                    recs.append(Record(self.name, p,
                                       f"sms #{r['_id']} {'수신' if incoming else '발신'} {_short(r['body'], 30)}",
                                       td_field='sms.date', td=valid_ms(r['date']),
                                       te_field='sms.date_sent' if incoming else '',
                                       te=valid_ms(r['date_sent']) if incoming else None,
                                       note='' if incoming else '발신 메시지: date_sent=0',
                                       refs=[ref_sql(p, 'sms', '_id', r['_id'])]))
            elif p.endswith('message_content.db') and _has(con, 'messages'):
                rows = con.execute('select _id, message_box_type b, created_timestamp c, sent_timestamp s from messages order by _id').fetchall()
                anoms += order_anomalies(self.name, p, 'messages', '_id', 'created_timestamp',
                                         [(r['_id'], valid_ms(r['c'])) for r in rows], ctx)
                for r in rows:
                    incoming = r['b'] == 100
                    recs.append(Record(self.name, p, f"message #{r['_id']} {'수신' if incoming else '발신/기타'}",
                                       td_field='messages.created_timestamp', td=valid_ms(r['c']),
                                       te_field='messages.sent_timestamp' if incoming else '',
                                       te=valid_ms(r['s']) if incoming else None,
                                       refs=[ref_sql(p, 'messages', '_id', r['_id'])]))
            elif p.endswith('bugle_db') and _has(con, 'messages'):
                has_parts = _has(con, 'parts')
                sql = ('select m._id, m.message_status st, m.sent_timestamp s, m.received_timestamp rcv'
                       + (', (select text from parts where message_id=m._id and text is not null limit 1) txt' if has_parts else ", '' txt")
                       + ' from messages m order by m._id')
                rows = con.execute(sql).fetchall()
                anoms += order_anomalies(self.name, p, 'messages', '_id', 'received_timestamp',
                                         [(r['_id'], valid_ms(r['rcv'])) for r in rows], ctx)
                for r in rows:
                    incoming = (r['st'] or 0) >= 100
                    refs = [ref_sql(p, 'messages', '_id', r['_id'])]
                    if has_parts:
                        refs.append(ref_sql(p, 'parts', 'message_id', r['_id']))
                    recs.append(Record(self.name, p, f"bugle #{r['_id']} {'수신' if incoming else '발신'} {_short(r['txt'], 30)}",
                                       td_field='messages.received_timestamp', td=valid_ms(r['rcv']),
                                       te_field='messages.sent_timestamp' if incoming else '',
                                       te=valid_ms(r['s']) if incoming else None, refs=refs))
        return recs, anoms


# ------------------------------------------------------------------ 3. 메모
class Notes(Module):
    name = 'notes'
    label = '메모 (Samsung Notes / Keep)'
    patterns = [
        ('Samsung Notes sdoc.db', r'^/data/data/com\.samsung\.android\.app\.notes/databases/sdoc\.db$'),
        ('Google Keep keep.db', r'^/data/data/com\.google\.android\.keep/databases/keep\.db$'),
    ]
    time_sources = [
        ('sdoc.db', 'sdoc.createdAt / lastModifiedAt', 'Device', ''),
        ('sdoc.db', 'sdoc.serverTimestamp', 'External', '서버 동기화 시각. 미동기화 시 0. 이전 조작의 서버 오프셋이 캐시에 남아 있을 가능성'),
        ('keep.db', 'tree_entity.time_created / last_changes_seen_timestamp', 'Device', ''),
        ('keep.db', 'tree_entity.time_last_updated / user_edited_timestamp', 'External', ''),
    ]

    def analyze(self, src, ctx):
        recs, anoms = [], []
        for p in self.locate(src):
            con = _db(src, p)
            if p.endswith('sdoc.db') and _has(con, 'sdoc'):
                rows = con.execute('select _id, title, createdAt, lastModifiedAt, serverTimestamp from sdoc order by _id').fetchall()
                anoms += order_anomalies(self.name, p, 'sdoc', '_id', 'createdAt', [(r['_id'], valid_ms(r['createdAt'])) for r in rows], ctx)
                for r in rows:
                    recs.append(Record(self.name, p, f"메모 '{_short(r['title'], 30)}'",
                                       td_field='sdoc.lastModifiedAt', td=valid_ms(r['lastModifiedAt']),
                                       te_field='sdoc.serverTimestamp', te=valid_ms(r['serverTimestamp']),
                                       refs=[ref_sql(p, 'sdoc', '_id', r['_id'])]))
            elif p.endswith('keep.db') and _has(con, 'tree_entity'):
                rows = con.execute('select _id, title, time_created, time_last_updated, last_changes_seen_timestamp seen '
                                   'from tree_entity where type=0 or type is null order by _id').fetchall()
                anoms += order_anomalies(self.name, p, 'tree_entity', '_id', 'time_created',
                                         [(r['_id'], valid_ms(r['time_created'])) for r in rows], ctx)
                for r in rows:
                    recs.append(Record(self.name, p, f"Keep '{_short(r['title'], 30)}'",
                                       td_field='tree_entity.last_changes_seen_timestamp', td=valid_ms(r['seen']),
                                       te_field='tree_entity.time_last_updated', te=valid_ms(r['time_last_updated']),
                                       refs=[ref_sql(p, 'tree_entity', '_id', r['_id'])]))
        return recs, anoms


# ------------------------------------------------------------------ 4. 녹음
class Recorder(Module):
    name = 'recorder'
    label = '녹음 (Voice Recorder / Recorder)'
    patterns = [
        ('Samsung 녹음 파일', r'^/data/media/0/(Recordings|Voice Recorder|Sounds)/.*\.(m4a|3gp|amr|wav)$'),
        ('Google Recorder DB', r'^/data/data/com\.google\.android\.apps\.recorder/databases/recording_database$'),
    ]
    time_sources = [
        ('녹음 파일', '파일 수정 시간(mtime)', 'Device', ''),
        ('recording_database', 'recording_meta.created_time', 'Device', ''),
    ]

    def analyze(self, src, ctx):
        recs = []
        for p in self.locate(src):
            if p.endswith('recording_database'):
                con = _db(src, p)
                if not _has(con, 'recording_meta'):
                    continue
                for r in con.execute('select uuid, title, created_time, file_path from recording_meta order by created_time'):
                    fp = (r['file_path'] or '').replace('/data/user/0/', '/data/data/')
                    refs = [ref_sql(p, 'recording_meta', 'uuid', r['uuid'])]
                    if src.exists(fp):
                        refs.append(ref_file(fp))
                    recs.append(Record(self.name, p, f"녹음 '{r['title']}'", td_field='recording_meta.created_time',
                                       td=valid_ms(r['created_time']), refs=refs))
            else:
                recs.append(Record(self.name, p, os.path.basename(p), td_field='파일 mtime', td=src.mtime(p), refs=[ref_file(p)]))
        return recs, []


# ------------------------------------------------------------------ 5. 카메라
EXIF_DT = re.compile(rb'(\d{4}):(\d{2}):(\d{2}) (\d{2}):(\d{2}):(\d{2})')


class Camera(Module):
    name = 'camera'
    label = '카메라 (DCIM)'
    patterns = [('DCIM/Camera', r'^/data/media/0/DCIM/Camera/[^/]+\.(jpe?g|heic|mp4|png)$')]
    time_sources = [('사진/영상 파일', '파일 mtime, EXIF DateTime', 'Device', '수신 이미지의 EXIF는 원본 기기 시각')]

    def analyze(self, src, ctx):
        recs = []
        for p in self.locate(src):
            exif = ''
            if p.lower().endswith(('.jpg', '.jpeg')):
                m = EXIF_DT.search(src.read(p, 65536))
                if m:
                    exif = 'EXIF ' + '-'.join(x.decode() for x in m.groups()[:3]) + ' ' + ':'.join(x.decode() for x in m.groups()[3:])
            recs.append(Record(self.name, p, os.path.basename(p), td_field='파일 mtime', td=src.mtime(p), note=exif,
                               refs=[ref_file(p)]))
        return recs, []


# ------------------------------------------------------------------ 6. 알림 기록
def _varint(b, i):
    shift = val = 0
    while True:
        c = b[i]
        i += 1
        val |= (c & 0x7f) << shift
        if not c & 0x80:
            return val, i
        shift += 7


def _pb(b):
    i, n = 0, len(b)
    while i < n:
        key, i = _varint(b, i)
        f, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(b, i)
        elif wt == 1:
            v, i = b[i:i + 8], i + 8
        elif wt == 2:
            ln, i = _varint(b, i)
            v, i = b[i:i + ln], i + ln
        elif wt == 5:
            v, i = b[i:i + 4], i + 4
        else:
            raise ValueError('wire type')
        yield f, wt, v


def parse_notification_history(data):
    """AOSP NotificationHistoryProto: 1=string_pool, 3=notification(1 package, 2 package_index, 9 posted_time_ms, 10 title, 11 text)."""
    pool, out = [], []
    fields = list(_pb(data))
    for f, wt, v in fields:
        if f == 1 and wt == 2:
            pool = [s.decode('utf-8', 'replace') for ff, w, s in _pb(v) if ff == 2 and w == 2]
    for f, wt, v in fields:
        if f != 3 or wt != 2:
            continue
        n = {'package': '', 'posted': None, 'title': '', 'text': ''}
        for ff, w, x in _pb(v):
            if ff == 1 and w == 2:
                n['package'] = x.decode('utf-8', 'replace')
            elif ff == 2 and w == 0 and not n['package'] and 0 < x <= len(pool):
                n['package'] = pool[x - 1]
            elif ff == 9 and w == 0:
                n['posted'] = x
            elif ff == 10 and w == 2:
                n['title'] = x.decode('utf-8', 'replace')
            elif ff == 11 and w == 2:
                n['text'] = x.decode('utf-8', 'replace')
        out.append(n)
    return out


class NotificationHistory(Module):
    name = 'notification'
    label = '알림 기록 (Notification History)'
    patterns = [('notification_history', r'^/data/system_ce/0/notification_history/history/\d+$')]
    time_sources = [
        ('history/<epoch>', '파일명 epoch', 'External', '논문 기준: 외부 시각으로 해석'),
        ('history/<epoch>', '파일 mtime', 'Device', ''),
        ('history/<epoch>', 'notification.posted_time_ms', 'Device', '개별 알림 게시 시각'),
    ]

    def analyze(self, src, ctx):
        recs, anoms = [], []
        files = sorted(self.locate(src), key=lambda p: int(os.path.basename(p)))
        prev = None
        for p in files:
            name_ms = int(os.path.basename(p))
            mt = src.mtime(p)
            try:
                entries = parse_notification_history(src.read(p))
            except Exception as e:  # noqa: BLE001 - 손상 파일은 건너뛰되 기록
                entries = []
                anoms.append(Anomaly(self.name, p, '파싱 실패', '', str(e), refs=[ref_file(p)]))
            recs.append(Record(self.name, p, f'history 파일 {os.path.basename(p)} (알림 {len(entries)}건)',
                               td_field='파일 mtime', td=mt, te_field='파일명 epoch', te=name_ms, expect=TD_AFTER_TE,
                               refs=[{'kind': 'notif', 'path': p, 'index': None}]))
            for i, n in enumerate(entries):
                recs.append(Record(self.name, p, f"알림 {n['package']} | {_short(n['title'], 25)} | {_short(n['text'], 25)}",
                                   td_field='posted_time_ms', td=valid_ms(n['posted']),
                                   refs=[{'kind': 'notif', 'path': p, 'index': i}]))
            if prev and mt is not None and prev[1] is not None and mt < prev[1] - ctx.tolerance * 1000:
                anoms.append(Anomaly(self.name, p, '파일명-mtime 정렬 역전', ctx.fmt(mt),
                                     f'파일명 순서상 다음 파일인데 mtime이 앞 파일({os.path.basename(prev[0])})보다 이전',
                                     refs=[ref_file(prev[0]), ref_file(p)]))
            prev = (p, mt)
        return recs, anoms


# ------------------------------------------------------------------ 7. WhatsApp
class WhatsApp(Module):
    name = 'whatsapp'
    label = 'WhatsApp (메신저)'
    patterns = [('msgstore.db', r'^/data/data/com\.whatsapp/databases/msgstore\.db$')]
    time_sources = [
        ('msgstore.db', 'message.timestamp', 'External', '서버 시각 (송수신 모두)'),
        ('msgstore.db', 'message.received_timestamp / receipt_server_timestamp', 'External', '방향에 따라 0'),
        ('첨부 파일', '파일 mtime', 'Device', '스마트폰 저장 시각'),
    ]
    MEDIA_ROOTS = [MEDIA + '/Android/media/com.whatsapp/WhatsApp/', MEDIA + '/WhatsApp/']

    def analyze(self, src, ctx):
        recs = []
        for p in self.locate(src):
            con = _db(src, p)
            if not _has(con, 'message'):
                continue
            media = {}
            if _has(con, 'message_media'):
                media = {r[0]: r[1] for r in con.execute('select message_row_id, file_path from message_media where file_path is not null')}
            for r in con.execute('select _id, from_me, timestamp, text_data from message where timestamp > 0 order by _id'):
                d = '발신' if r['from_me'] else '수신'
                refs = [ref_sql(p, 'message', '_id', r['_id'])]
                fp = media.get(r['_id'])
                if fp:
                    local = next((root + fp for root in self.MEDIA_ROOTS if src.exists(root + fp)), None)
                    refs.append(ref_sql(p, 'message_media', 'message_row_id', r['_id']))
                    if local:
                        refs.append(ref_file(local))
                    recs.append(Record(self.name, p, f"msg #{r['_id']} {d} 첨부 {os.path.basename(fp)}",
                                       td_field='첨부 파일 mtime', td=src.mtime(local) if local else None,
                                       te_field='message.timestamp', te=valid_ms(r['timestamp']),
                                       note='' if local else '첨부 파일이 이미지에 없음', refs=refs))
                else:
                    recs.append(Record(self.name, p, f"msg #{r['_id']} {d} {_short(r['text_data'], 30)}",
                                       te_field='message.timestamp', te=valid_ms(r['timestamp']), refs=refs))
        return recs, []


# ------------------------------------------------------------------ 8. Gmail
class Gmail(Module):
    name = 'gmail'
    label = 'Gmail (이메일)'
    patterns = [('bigTopDataDB', r'^/data/data/com\.google\.android\.gm/databases/bigTopDataDB\.\d+$')]
    time_sources = [
        ('bigTopDataDB', 'item_visibility.display_timestamp_ms', 'External', '메시지 서버 시각'),
        ('bigTopDataDB', 'item_message_attachments.message_synced_time_ms', 'Device', '첨부 동기화 시각'),
    ]

    def analyze(self, src, ctx):
        recs = []
        for p in self.locate(src):
            con = _db(src, p)
            if not (_has(con, 'item_message_attachments') and _has(con, 'item_visibility')):
                continue
            rows = con.execute('''select a.row_id, a.attachment_file_name fn, a.message_synced_time_ms syn, m.items_row_id item,
                    (select max(v.display_timestamp_ms) from item_visibility v where v.items_row_id = m.items_row_id) disp
                    from item_message_attachments a join item_messages m on m.row_id = a.item_messages_row_id
                    order by a.message_synced_time_ms''').fetchall()
            # 동기화 시각이 5초 이내로 몰린 첨부 3건 이상 = 과거 메일의 일괄 재동기화 → 판정 제외
            groups, cur = [], []
            for r in rows:
                if cur and (r['syn'] or 0) - (cur[-1]['syn'] or 0) > 5000:
                    groups.append(cur)
                    cur = []
                cur.append(r)
            groups.append(cur)
            for g in groups:
                for r in g:
                    recs.append(Record(self.name, p, f"첨부 #{r['row_id']} {r['fn']}",
                                       td_field='item_message_attachments.message_synced_time_ms', td=valid_ms(r['syn']),
                                       te_field='item_visibility.display_timestamp_ms', te=valid_ms(r['disp']),
                                       exclude=f'인접 동기화 간격 5초 이내인 첨부 {len(g)}건. 일괄 재동기화 가능성' if len(g) >= 3 else '',
                                       refs=[ref_sql(p, 'item_message_attachments', 'row_id', r['row_id']),
                                             ref_sql(p, 'item_visibility', 'items_row_id', r['item'])]))
        return recs, []


# ------------------------------------------------------------------ 9. Chrome
SXSRF = re.compile(r'sxsrf=[^&]*?(?:%3A|:)(\d{13})')


class Chrome(Module):
    name = 'chrome'
    label = 'Chrome (웹 브라우저)'
    patterns = [('Chrome History', r'^/data/data/com\.android\.chrome/app_chrome/Default/History$')]
    time_sources = [
        ('History', 'visits.visit_time / urls.last_visit_time', 'Device', ''),
        ('History', 'Google 검색 URL sxsrf epoch', 'External', '보조: 이전 페이지 로드 시각일 수 있음'),
    ]

    def analyze(self, src, ctx):
        recs, anoms = [], []
        for p in self.locate(src):
            con = _db(src, p)
            if not _has(con, 'visits'):
                continue
            rows = con.execute('select v.id, v.visit_time vt, u.id uid, u.url from visits v join urls u on u.id = v.url order by v.id').fetchall()
            first_sx = set()
            prev = None
            for r in rows:
                td = (r['vt'] // 1000 - 11644473600000) if r['vt'] else None   # WebKit µs -> epoch ms
                m = SXSRF.search(r['url'] or '')
                q = re.search(r'[?&]q=([^&]*)', r['url'] or '')
                label = unquote(q.group(1)).replace('+', ' ') if q else _short(r['url'], 50)
                refs = [ref_sql(p, 'visits', 'id', r['id']), ref_sql(p, 'urls', 'id', r['uid'])]
                if m and m.group(1) not in first_sx:
                    first_sx.add(m.group(1))
                    recs.append(Record(self.name, p, f"visit #{r['id']} 검색 '{_short(label, 30)}'",
                                       td_field='visits.visit_time', td=td, te_field='URL sxsrf', te=int(m.group(1)), refs=refs))
                else:
                    recs.append(Record(self.name, p, f"visit #{r['id']} {_short(label, 40)}", td_field='visits.visit_time', td=td, refs=refs))
                if prev and td is not None and prev[1] is not None and td < prev[1] - 60_000:
                    anoms.append(Anomaly(self.name, p, 'ID-시각 역전', ctx.fmt(td),
                                         order_detail('visits.id', prev[0], r['id'], 'visit_time', prev[1], td, ctx),
                                         refs=[ref_sql(p, 'visits', 'id', prev[0]), ref_sql(p, 'visits', 'id', r['id'])]))
                prev = (r['id'], td)
        return recs, anoms


# ------------------------------------------------------------------ 9-1. 웹 캐시 (Chromium HTTP 캐시)
CACHE_MAGIC = bytes.fromhex('305c72a71b6dfbfc')   # Chromium simple cache 항목 파일 시그니처 (0xfcfb6d1ba7725c30, LE)
WEBKIT_EPOCH_MS = 11644473600000
BROWSERS = {'com.android.chrome': ('chrome', 'Chrome'), 'com.sec.android.app.sbrowser': ('sbrowser', 'Samsung Internet')}
BURST_GAP_MS = 5000       # 수신 시각이 이 간격 이내로 이어지면 한 번의 페이지 로드로 묶음
BURST_AGREE_MS = 10000    # 묶음 중앙값 Δ와 이 범위 안이면 같은 Δ를 가리키는 항목


def parse_cache_entry(b):
    """Chromium simple cache 항목(_0 파일)에서 URL, 요청/수신/원본수신 시각(Device), 응답 헤더를 읽는다.
    HttpResponseInfo 피클: ... request_time, response_time, original_response_time(int64, WebKit µs), 헤더 길이, 헤더."""
    if len(b) < 32 or b[:8] != CACHE_MAGIC:
        return None
    klen = struct.unpack('<I', b[12:16])[0]
    key = b[24:24 + klen].decode('latin1', 'replace')
    i = b.rfind(b'HTTP/')
    while i >= 28:
        hl = struct.unpack('<I', b[i - 4:i])[0]
        req, resp, orig = struct.unpack('<qqq', b[i - 28:i - 4])
        if i + hl <= len(b) and all(11 * 10**15 <= t < 14 * 10**15 for t in (req, resp, orig)):
            break
        i = b.rfind(b'HTTP/', 0, i)
    else:
        return None
    lines = [x.decode('latin1') for x in b[i:i + hl].split(b'\0') if x]
    headers = {}
    for x in lines[1:]:
        k, _, v = x.partition(':')
        headers.setdefault(k.strip().lower(), v.strip())
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        status = 0
    try:
        date = int(parsedate_to_datetime(headers['date']).timestamp() * 1000)
    except (KeyError, TypeError, ValueError):
        date = None
    ms = lambda t: t // 1000 - WEBKIT_EPOCH_MS
    url = key.split(' ')[-1]
    return {'url': url, 'host': urlparse(url).hostname or '?', 'status': status, 'status_line': lines[0],
            'headers': headers, 'req': ms(req), 'resp': ms(resp), 'orig': ms(orig), 'date': date,
            'raw_times': (req, resp, orig)}


def cache_reject(e, mtime):
    """Date 헤더가 응답 시점의 서버 시각이라고 확신할 수 없는 항목의 제외 사유. 통과하면 ''."""
    if e['date'] is None:
        return 'Date 헤더 없음'
    if 'age' in e['headers']:
        return 'Age 헤더 포함. 중간 캐시 서버의 응답으로 Date가 과거 시각일 가능성'
    if abs(e['resp'] - e['orig']) > 1000:
        return '재검증된 항목. 수신 시각만 갱신되고 Date는 이전 값일 가능성'
    if not 0 <= e['resp'] - e['req'] <= 10_000:
        return '요청-수신 간격 이상 (음수 또는 10초 초과)'
    if not 200 <= e['status'] < 300:
        return f'HTTP {e["status"]} (2xx 응답 아님)'
    if mtime is not None and abs(mtime - e['resp']) > 60_000:
        return '파일 수정 시간과 수신 시각의 차이가 1분 초과. 저장 후 파일 변경 가능성'
    return ''


class WebCache(Module):
    name = 'webcache'
    label = '웹 캐시 (Chrome, Samsung Internet)'
    patterns = [(f'{b[1]} HTTP 캐시', rf'^/data/data/{re.escape(pkg)}/cache/Cache/Cache_Data/[0-9a-f]{{16}}_0$')
                for pkg, b in BROWSERS.items()]
    time_sources = [
        ('HTTP 캐시 항목', 'response_time (응답 수신 시각)', 'Device', 'History visit_time과 같은 시계'),
        ('HTTP 캐시 항목', '응답 헤더 Date', 'External', 'Age 헤더 없음, 재검증 안 됨, 2xx, 요청-수신 10초 이내인 항목만 사용'),
        ('HTTP 캐시 항목', '페이지 로드 묶음', '판정 단위', '수신 5초 이내 연속 항목을 1건으로 셈, 서버 2곳 이상 같은 Δ일 때만 판정'),
    ]

    def analyze(self, src, ctx):
        recs = []
        for pkg, (app, bname) in BROWSERS.items():
            entries, rejected = [], []
            for p in self.locate(src):
                if f'/{pkg}/' not in p:
                    continue
                e = parse_cache_entry(src.read(p))
                if not e:
                    continue
                e['path'] = p
                why = cache_reject(e, src.mtime(p))
                (rejected if why else entries).append((e, why))
            entries = [e for e, _ in sorted(entries, key=lambda x: x[0]['resp'])]
            bursts = []
            for e in entries:
                if bursts and e['resp'] - bursts[-1][-1]['resp'] <= BURST_GAP_MS:
                    bursts[-1].append(e)
                else:
                    bursts.append([e])
            cache_dir = f'/data/data/{pkg}/cache/Cache/Cache_Data'
            for b in bursts:
                mid = median(e['resp'] - e['date'] for e in b)
                agree = [e for e in b if abs(e['resp'] - e['date'] - mid) <= BURST_AGREE_MS]
                other = [e for e in b if e not in agree]
                hosts = sorted({e['host'] for e in agree})
                rep = min(agree, key=lambda e: abs(e['resp'] - e['date'] - mid))
                lo, hi = b[0]['resp'] - BURST_GAP_MS, b[-1]['resp'] + BURST_GAP_MS
                near = [(e, why) for e, why in rejected if lo <= e['resp'] <= hi]
                refs = ([{'kind': 'cache', 'path': rep['path'], 'use': True}]
                        + [{'kind': 'cache', 'path': e['path'], 'use': True} for e in agree if e is not rep]
                        + [{'kind': 'cache', 'path': e['path'], 'use': False, 'reason': '묶음 중앙값 Δ와 10초 초과 차이'} for e in other]
                        + [{'kind': 'cache', 'path': e['path'], 'use': False, 'reason': why} for e, why in near])
                recs.append(Record(
                    self.name, cache_dir,
                    f'{bname} 페이지 로드 1건 (항목 {len(agree)}개, 서버 {len(hosts)}곳: {_short(", ".join(hosts[:3]), 60)})',
                    td_field='캐시 response_time', td=rep['resp'], te_field='응답 헤더 Date', te=rep['date'], app=app,
                    exclude='' if len(hosts) >= 2 else '서버 1곳뿐 (교차 확인 불가)',
                    note=f'묶음 내 사용 항목 {len(agree)}개가 같은 Δ(±10초), 불일치 {len(other)}개, 주변 제외 항목 {len(near)}개',
                    refs=refs))
        return recs, []


# ------------------------------------------------------------------ 10. Google Drive
class Drive(Module):
    name = 'drive'
    label = 'Google Drive (클라우드)'
    patterns = [('cello.db', r'^/data/data/com\.google\.android\.apps\.docs/app_cello/[^/]+/cello\.db$')]
    time_sources = [
        ('cello.db', 'items.created_date', 'Device/External', '업로드 시 스마트폰 시각의 영향. 다운로드 시 외부 생성 시각'),
        ('cello.db', 'items.recency_date', 'External', ''),
        ('다운로드 파일', '파일 mtime', 'Device', 'items.title과 파일명 매칭'),
    ]

    def analyze(self, src, ctx):
        recs = []
        local, anywhere = {}, set()
        for path in src.find(r'^/data/media/0/'):
            name = os.path.basename(path)
            anywhere.add(name)
            if re.match(r'^/data/media/0/(Download|Documents)/[^/]+$', path):
                local.setdefault(name, path)
        for p in self.locate(src):
            con = _db(src, p)
            if not _has(con, 'items'):
                continue
            acct = p.split('/app_cello/')[1].split('/')[0]
            for r in con.execute('select stable_id, title, created_date, recency_date from items where is_folder = 0 order by created_date'):
                # 공유 계정의 Drive 목록에는 다른 기기나 웹에서 올린 항목도 있다. 이 기기에 같은 이름의
                # 파일이 있는 항목만 이 기기의 행위로 보고 판정한다.
                ref = ref_sql(p, 'items', 'stable_id', r['stable_id'])
                recs.append(Record(self.name, p, f"[{acct}] {r['title']}",
                                   td_field='items.created_date', td=valid_ms(r['created_date']),
                                   te_field='items.recency_date', te=valid_ms(r['recency_date']),
                                   note='created_date는 업로드 시 Device, 다운로드 항목은 External',
                                   exclude='' if r['title'] in anywhere else '분석 이미지의 /data/media/0 아래 같은 이름의 항목 미확인. 다른 기기·웹 업로드 가능성',
                                   refs=[ref]))
                lp = local.get(r['title'])
                if lp:
                    recs.append(Record(self.name, lp, f"로컬 파일 {r['title']}", td_field='파일 mtime', td=src.mtime(lp),
                                       te_field='items.created_date', te=valid_ms(r['created_date']), expect=TD_AFTER_TE,
                                       note='다운로드 파일 저장 시각은 Drive 생성 시각 이후여야 함',
                                       refs=[ref_file(lp), ref]))
        return recs, []


# ------------------------------------------------------------------ 11. 앱 내부 로그 (Time Anomaly)
LOG_LINE = re.compile(r'^(?:(\d{2})-)?(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d{3})')        # Samsung 앱 로그
WA_LINE = re.compile(r'^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})\.(\d{3})')             # WhatsApp 로그
LDB_LINE = re.compile(r'^(\d{4})/(\d{2})/(\d{2})-(\d{2}):(\d{2}):(\d{2})\.(\d{3})')            # Chrome LevelDB LOG


def read_log_lines(src, p):
    raw = src.read(p)
    if p.endswith('.gz'):
        raw = gzip.decompress(raw)
    return raw.decode('utf-8', 'replace').splitlines()


class Logs(Module):
    name = 'logs'
    label = '앱 내부 로그 (Time Anomaly)'
    patterns = [
        ('Samsung 메시지 로그', r'^/data/(data|user_de/0)/com\.samsung\.android\.messaging/Log/FileLog\d\.log(\.\d+)?$'),
        ('Samsung Notes 로그', r'^/data/data/com\.samsung\.android\.app\.notes/log/NotesFileLog\d\.log$'),
        ('WhatsApp 로그', r'^/data/data/com\.whatsapp/files/Logs/whatsapp(-[\d-]+\.\d+)?\.log(\.gz)?$'),
        ('Chrome LevelDB 로그', r'^/data/data/com\.android\.chrome/app_chrome/.+/LOG(\.old)?$'),
    ]
    time_sources = [
        ('앱 로그', '로그 라인 시각', 'Device', '역행, ACTION_TIME_CHANGED 탐지'),
        ('Chrome LevelDB LOG / LOG.old', '세션 로그 시각', 'Device', '이전 세션(LOG.old)이 현재 세션(LOG)보다 늦으면 역행'),
    ]

    @staticmethod
    def _parse(lines, year):
        """[(줄 번호, datetime, 줄)]. 연도 없는 Samsung 로그는 앞선 YY 또는 기준 연도를 쓴다."""
        out = []
        for no, line in enumerate(lines):
            m = LOG_LINE.match(line) or WA_LINE.match(line) or LDB_LINE.match(line)
            if not m:
                continue
            g = m.groups()
            try:
                if len(g[0] or '') == 4:
                    cur = datetime(int(g[0]), int(g[1]), int(g[2]), int(g[3]), int(g[4]), int(g[5]), int(g[6]) * 1000)
                else:
                    if g[0]:
                        year = 2000 + int(g[0])
                    cur = datetime(year, int(g[1]), int(g[2]), int(g[3]), int(g[4]), int(g[5]), int(g[6]) * 1000)
            except ValueError:
                continue
            out.append((no, cur, line[m.end():].strip()))
        return out

    def analyze(self, src, ctx):
        anoms, parsed = [], {}
        for p in self.locate(src):
            if src.size(p) == 0:
                continue
            try:
                entries = self._parse(read_log_lines(src, p), ctx.year)
            except OSError:
                continue
            parsed[p] = entries
            prev = None
            for no, cur, rest in entries:
                stamp = cur.strftime('%Y-%m-%d %H:%M:%S')
                ref = [{'kind': 'log', 'path': p, 'line': no}]
                if 'TIME_CHANGED' in rest or 'TIME_SET' in rest:
                    anoms.append(Anomaly(self.name, p, '시각 변경 기록', stamp, _short(rest, 90), refs=ref))
                if prev and (prev - cur).total_seconds() > 60:
                    back = (prev - cur).total_seconds()
                    anoms.append(Anomaly(self.name, p, '로그 시각 역행', stamp,
                                         f"{prev:%Y-%m-%d %H:%M:%S} → {stamp} ({fmt_span(-back)} 역행)", refs=ref))
                prev = cur
        # Chrome LevelDB: LOG.old(이전 세션)의 마지막 시각이 LOG(현재 세션)의 첫 시각보다 늦으면 시계가 뒤로 감
        for p, cur_entries in parsed.items():
            old = parsed.get(p + '.old')
            if not p.endswith('/LOG') or not old or not cur_entries:
                continue
            o_last = max(old, key=lambda e: e[1])
            c_first = min(cur_entries, key=lambda e: e[1])
            back = (o_last[1] - c_first[1]).total_seconds()
            if back > 60:
                db = p.split('/app_chrome/')[-1].rsplit('/LOG', 1)[0]
                anoms.append(Anomaly(self.name, p, '세션 로그 역행', c_first[1].strftime('%Y-%m-%d %H:%M:%S'),
                                     f"Chrome {db} | 이전 세션 끝 {o_last[1]:%Y-%m-%d %H:%M:%S} → 현재 세션 시작 "
                                     f"{c_first[1]:%Y-%m-%d %H:%M:%S} ({fmt_span(-back)} 역행)",
                                     refs=[{'kind': 'log', 'path': p + '.old', 'line': o_last[0]},
                                           {'kind': 'log', 'path': p, 'line': c_first[0]}]))
        return [], anoms


ALL_MODULES = [Calls(), Sms(), Notes(), Recorder(), Camera(), NotificationHistory(),
               WhatsApp(), Gmail(), Chrome(), WebCache(), Drive(), Logs()]
