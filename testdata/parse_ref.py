#!/usr/bin/env python3
"""參考實作: 把 slapd 的 stats log 變成一個人的登入紀錄。
只用來說明規則和產生預期結果，不是產品程式。正式的用 Go 寫，拿 slapd-sample.expected.json 對答案。
用法: python3 parse_ref.py slapd-sample.log > slapd-sample.expected.json"""
import json, re, sys
from datetime import datetime, timedelta

LINE = re.compile(r'^(\S+Z) \S+ slapd\[\d+\]: (.*)$')
CONN = re.compile(r'^conn=(\d+) (?:fd=\d+|op=(\d+)) (.*)$')
PERSON = re.compile(r'^uid=([^,]+),(?!.*ou=services)', re.I)
SERVICE = re.compile(r'^cn=([^,]+),ou=services,', re.I)
APP = re.compile(r'memberOf=cn=app-([^,)]+),', re.I)
TYPED = re.compile(r'\((?:uid|mail)=([^)]+)\)', re.I)  # 他在登入畫面打的帳號，有的服務是用 email 登入
MAX_FAILURE, COUNT_INTERVAL, LOCKOUT = 5, 900, 900      # 要和 cn=default 那份密碼政策一樣
NEARBY = timedelta(seconds=5)                           # 查人和登入分兩條連線時，最多差多久還算同一次

def when(s): return datetime.fromisoformat(s[:26].rstrip('Z') + '+00:00')
def quoted(s, key): m = re.search(key + r'="([^"]*)"', s); return m and m[1]

def parse(lines):
    conns, events, recent, run = {}, [], [], 0
    for raw in lines:
        m = LINE.match(raw)
        if not m: continue
        t, body = when(m[1]), m[2]
        if body.startswith('slapd starting'):           # conn 編號重開機後從 1000 重新開始
            run += 1; conns.clear(); continue
        m = CONN.match(body)
        if not m: continue
        key, op, rest = (run, m[1]), m[2], m[3]
        c = conns.setdefault(key, dict(ip=None, app=None, dn='', last=None, ops={}))
        def add(uid, what, **more):
            e = dict(time=t.isoformat(timespec='milliseconds'), uid=uid.lower(), app=more.pop('app', None), ip=c['ip'], what=what, **more)
            events.append(e); return e
        if rest.startswith('ACCEPT from IP='):
            c['ip'] = rest[15:].split(' ')[0].rsplit(':', 1)[0]
        elif rest.startswith('BIND dn=') and 'method=128' in rest:
            c['ops'][op] = ('bind', quoted(rest, 'dn'))
        elif rest.startswith('SRCH base='):
            f = quoted(rest, 'filter') or ''; u, a = TYPED.search(f), APP.search(f)
            c['ops'][op] = ('search', u and u[1].lower(), a and a[1].lower())
        elif rest.startswith('PASSMOD'):                # 沒有 id 就是改自己的
            c['ops'][op] = ('password', quoted(rest, 'id') or c['dn'])
        elif rest.startswith('MOD dn='):
            c['ops'][op] = ('modify', quoted(rest, 'dn'), set())
        elif rest.startswith('MOD attr=') and op in c['ops']:
            c['ops'][op][2].update(rest[9:].split())
        elif 'RESULT ' in rest and 'err=' in rest:
            done, err = c['ops'].pop(op, None), int(re.search(r'err=(\d+)', rest)[1])
            if not done: continue
            kind = done[0]
            if kind == 'bind':
                svc, who = SERVICE.match(done[1]), PERSON.match(done[1])
                if err == 0: c['dn'] = done[1]
                if svc and err == 0: c['app'] = svc[1].lower()
                elif svc and err == 49: add('cn=' + svc[1], 'service_denied', app=svc[1].lower())   # 服務自己的密碼錯，大家都會登不進去
                elif who:
                    app = c['app']
                    if not app:                         # 一次查人只配一次登入，配過就拿掉。先找帳號一樣的，再找用 email 查的
                        near = [r for r in reversed(recent) if r['ip'] == c['ip'] and t - r['t'] <= NEARBY]
                        hit = next((r for r in near if r['uid'] == who[1].lower()), None) or next((r for r in near if '@' in r['uid']), None)
                        if hit: app = hit['app']; recent.remove(hit)
                    c['last'] = add(who[1], {0: 'ok', 49: 'denied'}.get(err, f'error {err}'), app=app)
            elif kind == 'search':
                if err == 50 and 'Operations are restricted' in rest and c['last']:
                    c['last']['what'] = 'must_change'   # 密碼對，但是要先改密碼才能用
                elif err == 0 and done[1] and (done[2] or c['app']):
                    app = done[2] or c['app']
                    if 'nentries=0' in rest: add(done[1], 'not_found', app=app)   # 沒在群組裡，或是沒這個人
                    else: recent = recent[-199:] + [dict(uid=done[1], app=app, ip=c['ip'], t=t)]
            elif err == 0 and (who := PERSON.match(done[1] or '')):
                me = PERSON.match(c['dn']); by = 'self' if c['dn'].lower() == done[1].lower() else me[1].lower() if me else c['dn'].split(',')[0]
                if kind == 'password': add(who[1], 'password_changed', by=by)
                elif 'pwdAccountLockedTime' in done[2]: add(who[1], 'unlocked', by=by)
        elif rest.startswith('closed'): conns.pop(key, None)
    return events

def mark_locked(events, max_failure=MAX_FAILURE, count_interval=COUNT_INTERVAL, lockout=LOCKOUT):
    """log 裡被鎖住和打錯密碼都是 err=49，照密碼政策推回去哪些是「密碼可能是對的，但帳號鎖住了」"""
    state = {}
    for e in events:                                    # slapd 只比到整秒，這裡也一樣，不然邊界上會差一次
        s = state.setdefault(e['uid'], dict(fails=[], until=0)); t = int(datetime.fromisoformat(e['time']).timestamp())
        if e['what'] in ('ok', 'must_change', 'password_changed', 'unlocked'): s.update(fails=[], until=0)
        elif e['what'] == 'denied':
            if t < s['until']: e['what'] = 'locked'; continue
            expired, s['until'] = s['until'] > 0, 0     # 鎖過期後的第一次打錯，slapd 只會清掉舊的鎖，不會馬上再鎖
            s['fails'] = [f for f in s['fails'] if not count_interval or t <= f + count_interval] + [t]
            if len(s['fails']) >= max_failure and not expired: s['until'] = t + lockout; e['locks'] = True
    return events

def retry_period(times, least=5):
    """同一個人、同一個 app 的失敗時間。有程式規律重試就回間隔秒數，不然回 None"""
    gaps = sorted((b - a).total_seconds() for a, b in zip(times, times[1:]))
    if len(times) < least: return None
    mid = gaps[len(gaps) // 2]
    if not 20 <= mid <= 7200: return None
    near = sum(abs(g - mid) <= max(3, mid * 0.05) for g in gaps)
    return round(mid) if near / len(gaps) >= 0.8 else None

if __name__ == '__main__':
    print(json.dumps(mark_locked(parse(open(sys.argv[1], encoding='utf-8'))), ensure_ascii=False, indent=1))
