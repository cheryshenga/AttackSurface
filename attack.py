#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
attack.py — 攻击面收集 + LLM 分析建议

功能:
  1. IP / 域名解析、IP 反查 (PTR)
  2. 子域名枚举 (crt.sh 接口 + 内置字典 DNS 爆破)
  3. 域名 WHOIS (RDAP 接口)
  4. IP 归属地 / 服务器位置 (公开接口)
  5. 全端口快速扫描 (优先 nmap -sS SYN半连接; 无 nmap 则纯 Python 并发 TCP connect)
  6. 绕过 ICMP ping 禁用 (TCP 存活探测)
  7. 端口协议服务识别 (banner 抓取 + HTTP 指纹)
  8. 汇总所有 IP 资产再次扫描
  9. LLM 生成安全分析建议 (仅建议, 不执行任何操作)
"""
import argparse, concurrent.futures, ctypes, ipaddress, json, os, re, shutil
import socket, subprocess, sys, threading, time, urllib3
import requests
urllib3.disable_warnings()

try:
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')
except Exception:
    pass

# ---------- 终端颜色 (Windows 启用 VT) ----------
def _enable_vt():
    if os.name == 'nt':
        try:
            ctypes.windll.kernel32.SetConsoleMode(ctypes.windll.kernel32.GetStdHandle(-11), 7)
        except Exception:
            pass
_enable_vt()
class C:
    R='\033[0m'      # reset
    A='\033[1;38;5;105m'   # 主色: 蓝紫加粗(蓝为主带紫) — 标题/框线/成功/关键信息
    S='\033[97m'     # 辅色: 亮白 — 基本/普通描述/警告/错误

# ---------- 配置 ----------
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36'
CRTSH_URL = 'https://crt.sh/?q=%25.{d}&output=json'
RDAP_DOMAIN = 'https://rdap.org/domain/{d}'
RDAP_IP = 'https://rdap.org/ip/{ip}'
GEO_URLS = [
    'http://ip-api.com/json/{ip}?lang=zh-CN&fields=status,country,regionName,city,isp,org,as,asname,lat,lon,timezone,reverse',
    'https://ipwho.is/{ip}',
    'https://ip.sb/geoip/{ip}',
]
DEEPSEEK_URL = 'https://api.deepseek.com/chat/completions'
DEEPSEEK_MODEL = 'deepseek-chat'

REPORT_LINES = []
def P(t='', color=None, rec=True):
    print(color + t + C.R if color else t)
    if rec: REPORT_LINES.append(t)
def POK(t): P('  [+] ' + t, C.A)
def PWARN(t): P('  [!] ' + t, C.S)
def PERR(t): P('  [x] ' + t, C.S)
def box(title, total=1, idx=1):
    P('┌' + '─' * 60 + '┐', C.A)
    P('│' + C.A + f' [{idx}/{total}] {title}'.ljust(59) + '│' + C.R)
    P('└' + '─' * 60 + '┘')

# 常见端口默认服务
SVC = {21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',81:'HTTP',110:'POP3',
111:'RPC',123:'NTP',135:'MS-RPC',139:'NetBIOS',143:'IMAP',161:'SNMP',389:'LDAP',443:'HTTPS',
445:'SMB',465:'SMTPS',500:'IKE',514:'Syslog',587:'SMTP',636:'LDAPS',873:'rsync',993:'IMAPS',
995:'POP3S',1080:'SOCKS',1099:'RMI',1433:'MSSQL',1521:'Oracle',1723:'PPTP',1883:'MQTT',
2049:'NFS',2181:'ZooKeeper',2222:'SSH',2375:'Docker',2376:'Docker-TLS',3000:'Grafana',
3128:'Proxy',3306:'MySQL',3389:'RDP',3690:'SVN',4369:'Erlang',5000:'Web',5432:'PostgreSQL',
5601:'Kibana',5672:'RabbitMQ',5900:'VNC',5984:'CouchDB',5985:'WinRM',6000:'X11',6379:'Redis',
7001:'WebLogic',8000:'HTTP',8080:'HTTP',8081:'HTTP',8082:'HTTP',8088:'HTTP',8443:'HTTPS',
8888:'HTTP',9000:'Web',9042:'Cassandra',9092:'Kafka',9200:'Elasticsearch',9300:'ES-node',
10000:'Webmin',11211:'Memcached',15672:'RabbitMQ-UI',27017:'MongoDB',28017:'MongoDB-UI',
50000:'SAP',61616:'ActiveMQ'}
HTTP_PORTS = {80,81,443,3000,5000,7001,8000,8080,8081,8082,8088,8443,8888,9000,9200,
              10000,15672,28017,9090,9092,5601}
ALIVE_PORTS = [80, 443, 22, 21, 23, 53, 445, 3389, 8080, 8443]

# ---------- 基础工具 ----------
def is_ip(s):
    try: ipaddress.ip_address(s); return True
    except Exception: return False

def get_json(url, timeout=25, **kw):
    try:
        r = requests.get(url, headers={'User-Agent': UA, 'Accept': 'application/json'}, timeout=timeout, verify=False, **kw)
        if r.ok: return r.json()
    except Exception:
        pass
    return None

def dns_resolve(name):
    try: infos = socket.getaddrinfo(name, None)
    except Exception: return []
    return sorted({i[4][0] for i in infos if ':' not in i[4][0]})

def dns_ptr(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except Exception: return None

def tcp_probe(ip, port, timeout=1.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(timeout)
    try:
        ok = s.connect_ex((ip, port)) == 0
    except Exception: ok = False
    finally: s.close()
    return ok

def is_admin():
    if os.name == 'nt':
        try: return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except Exception: return False
    try: return os.geteuid() == 0
    except Exception: return False

def find_nmap():
    """只从 Windows 环境变量 PATH 解析 nmap, 不做目录探测。"""
    return shutil.which('nmap') or None

# ---------- 1. 子域名枚举 ----------
SUB_DICT = ('www','mail','smtp','pop','pop3','imap','ftp','ssh','vpn','api','app','dev',
'admin','manage','portal','login','auth','oauth','sso','test','staging','beta','demo','crm',
'oa','hr','erp','shop','mall','pay','payment','git','svn','jenkins','ci','cdn','static','img',
'img1','img2','video','download','files','file','upload','downloads','m','mobile','wap','h5',
'web','www2','mssql','mysql','db','database','db1','db2','redis','cache','memcached','mq',
'kafka','es','elasticsearch','solr','search','logs','log','monitor','grafana','nagios','zabbix',
'prometheus','kibana','jenkins','gitlab','sonar','nexus','docker','k8s','k8','rancher','weblogic',
'jboss','tomcat','nginx','apache','iis','web','game','chat','bbs','forum','blog','news','sso',
'openapi','gw','gateway','proxy','waf','ns1','ns2','ns3','dns','mx','mx1','mx2','relay','webmail',
'owa','exchange','owa','lync','skype','meet','remote','rdp','vnc','im','iot','iot2','cloud','oss',
'files','media','pic','images','image','video','download','mp3','player','live','stream','push')

def enum_subdomains(domain):
    names = set()
    # 1) crt.sh 证书透明度 (免费, 不稳定, 失败时走备用)
    got_crtsh = False
    try:
        j = get_json(CRTSH_URL.format(d=domain), timeout=35)
        if j:
            got_crtsh = True
            for it in j:
                for n in (it.get('name_value') or '').split('\n'):
                    n = n.strip().lower()
                    if n.endswith(domain) and '*' not in n and n:
                        names.add(n)
        POK(f"crt.sh 证书透明度: 发现 {len(names)} 个域名")
    except Exception as e:
        PWARN(f'crt.sh 失败: {e}')
    # 2) hackertarget hostsearch 兜底 (免费, 无需 key)
    if not got_crtsh:
        try:
            r = requests.get(f'https://api.hackertarget.com/hostsearch/?q={domain}',
                             headers={'User-Agent': UA}, timeout=20, verify=False)
            if r.ok and r.text.strip() and 'error' not in r.text.lower():
                n0 = len(names)
                for line in r.text.strip().splitlines():
                    sub = line.split(',')[0].strip().lower()
                    if sub.endswith(domain) and sub:
                        names.add(sub)
                POK(f"hackertarget 备用接口: 额外发现 {len(names)-n0} 个域名")
            else:
                PWARN(f'hackertarget 备用接口无结果: {r.text.strip()[:60]}')
        except Exception as e:
            PWARN(f'hackertarget 备用接口失败: {e}')
    # 3) 内置字典 DNS 爆破 (原生 DNS)
    found = []
    def check(pre):
        cand = pre + '.' + domain
        if dns_resolve(cand): found.append(cand)
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        list(ex.map(check, SUB_DICT))
    names.update(found)
    if found: POK(f"字典爆破: 额外发现 {len(found)} 个")
    return sorted(names)

# ---------- 2. WHOIS (RDAP + 多源兜底) ----------
WHOIS_SERVERS = {
    'com': 'whois.verisign-grs.com', 'net': 'whois.verisign-grs.com',
    'org': 'whois.pir.org', 'cn': 'whois.cnnic.cn', 'io': 'whois.nic.io',
    'cc': 'whois.cc', 'tv': 'whois.nic.tv', 'xyz': 'whois.nic.xyz',
    'top': 'whois.nic.top', 'vip': 'whois.nic.vip', 'info': 'whois.afilias.net',
    'me': 'whois.nic.me', 'co': 'whois.nic.co', 'ai': 'whois.nic.ai',
}

def whois_web(domain, timeout=15):
    """who.is 网页解析兜底 (TCP 43 也被拦时的最后手段)。返回 dict 或 None。"""
    try:
        r = requests.get(f'https://who.is/whois/{domain}',
                         headers={'User-Agent': UA}, timeout=timeout, verify=False)
        if not r.ok: return None
        t = r.text
        out = {}
        # 注册人 / 注册商 / 时间 / NS
        pairs = [
            (r'<dt class="text-gray-600">Name</dt><dd class="font-medium">([^<]+)</dd>', 'registrant'),
            (r'<dt class="text-gray-600">Registrar</dt><dd class="font-medium">([^<]+)</dd>', 'registrar'),
        ]
        for pat, label in pairs:
            m = re.search(pat, t, re.S)
            if m: out[label] = m.group(1).strip()
        # 时间字段在 Registration/Expiration
        for label in ('Registration', 'Expiration'):
            m = re.search(rf'<dt class="text-gray-600">{label}</dt><dd class="font-medium">([^<]+)</dd>', t, re.S)
            if m: out[label.lower()] = m.group(1).strip()
        # nameserver
        ns = re.findall(r'<dt class="text-gray-600">Name Server</dt><dd class="font-medium">([^<]+)</dd>', t, re.S)
        if ns: out['nameservers'] = ns[:5]
        if not out: return None
        out['raw'] = out
        return out
    except Exception:
        return None

def text_whois(domain, timeout=15):
    """TCP 43 端口纯文本 WHOIS 查询, 对 rdap 查不到的 TLD (如 .cn) 兜底。
    自动兼容 utf-8 / GBK 编码 (cnnic 用 GBK)。"""
    tld = domain.split('.')[-1].lower()
    server = WHOIS_SERVERS.get(tld, 'whois.iana.org')
    try:
        s = socket.socket(); s.settimeout(timeout)
        s.connect((server, 43))
        s.sendall((domain + '\r\n').encode())
        data = b''
        while True:
            try: chunk = s.recv(4096)
            except socket.timeout: break
            if not chunk: break
            data += chunk
        s.close()
    except Exception:
        return None
    # 优先 utf-8, 失败/乱码回退 GBK (cnnic 中文)
    text = data.decode('utf-8', 'replace')
    if '�' in text or not text.strip():
        try: text = data.decode('gbk', 'ignore')
        except Exception: pass
    if not text.strip() or 'No match' in text or 'NOT FOUND' in text.upper():
        return None
    out = {}
    def grab(keys, label, fn=lambda v: v):
        for k in keys:
            m = re.search(rf'^\s*{k}\s*:\s*(.+)$', text, re.I | re.M)
            if m: out[label] = fn(m.group(1).strip()); return
    grab(['Sponsoring Registrar', 'Registrar:'], 'registrar')
    grab(['Registrant Name', 'Registrant'], 'registrant', lambda v: v[:40])
    grab(['Registration Time', 'Registration Date', 'Creation Date', 'Created Date'], 'registration')
    grab(['Expiration Time', 'Registry Expiry Date', 'Expiration Date'], 'expiration')
    nameservers = re.findall(r'^\s*Name Server\s*:\s*(\S+)', text, re.I | re.M)
    if nameservers: out['nameservers'] = nameservers
    statuses = re.findall(r'^\s*(?:Domain )?Status\s*:\s*(.+)$', text, re.I | re.M)
    if statuses: out['status'] = statuses[:3]
    return out

def rdap_info(url, domain=None):
    j = get_json(url, timeout=25)
    if not j:
        # RDAP 查不到 (常见于 .cn 等 TLD 引导失败), 级联兜底: TCP 43 纯文本 → who.is 网页
        if domain:
            w = text_whois(domain)
            if not w:
                w = whois_web(domain)
            if w:
                w['raw'] = w
                return w
        return None
    def role_entities(roles):
        out = []
        for e in j.get('entities', []):
            if roles & set(e.get('roles', [])):
                v = (e.get('vcardArray', [None, []])[1] if isinstance(e.get('vcardArray'), list) else [])
                fn = ''
                for item in v:
                    if item and item[0] == 'fn' and len(item) >= 3: fn = item[3]
                if fn: out.append(fn)
        return out
    info = {'status': j.get('status', [])}
    info['registrar'] = role_entities({'registrar'})
    info['registrant'] = role_entities({'registrant'})
    info['admin'] = role_entities({'administrative'})
    for ev in j.get('events', []):
        info[ev.get('eventAction')] = ev.get('eventDate', '')[:10]
    info['nameservers'] = [n.get('ldhName') for n in j.get('nameservers', [])]
    info['handle'] = j.get('handle', '')
    if 'cidr0_cidrs' in j:  # IP 网络
        info['cidr'] = ','.join(f"{c.get('v4prefix')}/{c.get('length')}" for c in j.get('cidr0_cidrs', []))
        info['ip_range'] = f"{j.get('startAddress','')} - {j.get('endAddress','')}"
    info['raw'] = j
    return info

# ---------- 3. IP 归属地 ----------
def ip_geo(ip):
    for tmpl in GEO_URLS:
        url = tmpl.format(ip=ip)
        j = get_json(url, timeout=8)
        if not j: continue
        if 'country' in j and j.get('country'):
            return {'country': j.get('country'), 'region': j.get('regionName') or j.get('region'),
                    'city': j.get('city'), 'isp': j.get('isp'), 'org': j.get('org'),
                    'as': j.get('as') or j.get('asname') or j.get('connection', {}).get('asn'),
                    'lat': j.get('lat'), 'lon': j.get('lon'),
                    'timezone': j.get('timezone') or j.get('timezone', {}).get('id')}
    return None

# ---------- 4. 端口扫描 ----------
def python_portscan(ip, ports, timeout, workers, prog_cb=None):
    """纯 Python 并发 TCP connect 快扫 (无 nmap 时的 fallback)。"""
    open_ports = []; lock = threading.Lock(); done = [0]; last = [0]; total = len(ports)
    def check(p):
        if tcp_probe(ip, p, timeout):
            with lock: open_ports.append(p)
        with lock:
            done[0] += 1
            if prog_cb:
                pct = done[0] * 100 // total
                if pct >= last[0] + 10:
                    last[0] = pct; prog_cb(ip, pct, done[0], total)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(check, ports))
    return sorted(open_ports)

def compress_ports(ports):
    """端口列表压缩为 nmap 紧凑范围串: [1..100,200,300..400] -> '1-100,200,300-400'。"""
    if not ports: return ''
    ranges, start, prev = [], ports[0], ports[0]
    for p in ports[1:]:
        if p == prev + 1:
            prev = p; continue
        ranges.append(f'{start}-{prev}' if start != prev else str(start))
        start = prev = p
    ranges.append(f'{start}-{prev}' if start != prev else str(start))
    return ','.join(ranges)

def chunk_ports(ports, maxlen=26000):
    """按压缩串预估长度分批, 避免 Windows 命令行超长 (WinError 206)。"""
    batches, cur, cur_len = [], [], 0
    for p in ports:
        if cur and cur_len + 6 > maxlen:
            batches.append(cur); cur, cur_len = [], 0
        cur.append(p); cur_len += 6
    if cur: batches.append(cur)
    return batches

def _parse_grepable(out):
    res = []
    for line in out.splitlines():
        if 'Ports:' in line:  # 兼容新旧 nmap -oG 格式 (新版 Host/Ports 分两行)
            for entry in line.split('Ports: ', 1)[1].split(', '):
                p = entry.split('/')
                if len(p) >= 3 and p[1] == 'open':
                    res.append((int(p[0]), p[4] if len(p) > 4 else ''))
    return res

def nmap_scan(ip, ports, admin, nmap_path, timeout=300):
    """nmap -sS SYN 半连接快扫 (需管理员+Npcap), 否则 -sT。
    端口自动压缩为范围串, 超长时分批执行, 规避 Windows WinError 206。"""
    nmap = nmap_path
    if not nmap: return None, None
    mode = '-sS' if admin else '-sT'
    all_res, err, ran = [], '', False
    for batch in chunk_ports(ports):
        ps = compress_ports(batch)
        cmd = [nmap, mode, '-Pn', '-n', '-p', ps, '-T4', '--min-rate', '1500',
               '--open', '-oG', '-', ip]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, creationflags=0)
        except subprocess.TimeoutExpired:
            PWARN(f'{ip} nmap 扫描超时'); continue
        except Exception as e:
            return None, f'nmap 启动失败: {e}'
        out = (r.stdout or '') + (r.stderr or '')
        if r.returncode == 0 or 'Ports:' in out:
            ran = True; all_res.extend(_parse_grepable(out))
        else:
            return None, out
    if not ran:
        return None, err or 'nmap 未能正常执行'
    return all_res, err

def parse_ports(spec):
    """'1-65535' / '22,80,443' / 混合"""
    ports = set()
    for part in str(spec).replace(' ', '').split(','):
        if '-' in part:
            a, b = part.split('-'); ports.update(range(int(a), int(b) + 1))
        elif part.isdigit(): ports.add(int(part))
    return sorted(ports)

def scan_ports(ip, ports, timeout, workers, nmap_path):
    """存活探测 → nmap SYN 优先 → Python fallback。返回 (open_ports, 扫描方式)"""
    alive = any(tcp_probe(ip, p, timeout + 0.3) for p in ALIVE_PORTS)
    P(f"  {C.S}存活探测(绕过ICMP禁用, TCP): {'存活' if alive else '未检测到存活'} (探测端口: {','.join(map(str,ALIVE_PORTS))}){C.R}", C.A if alive else C.S)
    method = 'TCP connect'
    if ports and nmap_path:
        mode = 'SYN(-sS)' if is_admin() else 'connect(-sT)'
        method = f'nmap {mode} 半连接'
        res, err = nmap_scan(ip, ports, is_admin(), nmap_path)
        if res is not None:
            POK(f"nmap 扫描完成, 开放 {len(res)} 端口")
            return [p for p, _ in res], method
        PWARN(f'nmap 执行失败({err or "管理员权限/Npcap 缺失?"}) , 改用纯 Python 扫描')
        method = 'TCP connect'
    prog = lambda i, pct, d, t: P(f"\r  {C.S}端口扫描 {ip}: {pct}% ({d}/{t}){C.R}", rec=False)
    opened = python_portscan(ip, ports, timeout, workers, prog)
    if ports: P('', rec=False)
    return opened, method

# ---------- 5. 服务 / 协议识别 ----------
def clean_banner(b):
    b = b.decode('utf-8', 'ignore')
    return re.sub(r'[\x00-\x1f\x7f]', ' ', b).strip()[:120]

def grab_banner(ip, port, timeout=4):
    try:
        s = socket.socket(); s.settimeout(timeout); s.connect((ip, port))
        b = b''
        try:  # 先等服务器主动 banner (SSH/SMTP/FTP 等)
            s.settimeout(1.0); b = s.recv(1024)
        except socket.timeout:
            b = b''
        if not b:
            try:
                s.settimeout(timeout)
                s.sendall(b'PING\r\n' if port == 6379 else b'\r\n')
                b = s.recv(1024)
            except Exception:
                b = b''
        s.close()
        if b: return clean_banner(b)
    except Exception:
        return None
    return None

def http_fp(ip, port, timeout=6, retries=3):
    """HTTP 指纹识别, 失败重试 retries 次 (规避目标瞬时 RST/抖动)。"""
    def one(scheme):
        for i in range(retries):
            try:
                r = requests.get(f'{scheme}://{ip}:{port}/', headers={'User-Agent': UA, 'Accept': 'text/html'},
                                 timeout=timeout, verify=False, allow_redirects=False)
                return r
            except Exception:
                if i < retries - 1: time.sleep(0.3)
        return None
    try:
        r = one('https' if port in (443, 8443, 4443, 9443) else 'http')
        if r is None and port in (443, 8443, 4443, 9443):
            r = one('http')
        if r is None: return None
        out = f'HTTP/{r.status_code}'
        sv = r.headers.get('Server');  loc = r.headers.get('Location'); tech = r.headers.get('X-Powered-By')
        m = re.search(rb'<title[^>]*>(.*?)</title>', r.content, re.I | re.S)
        title = m.group(1).decode('utf-8', 'ignore')[:60] if m else ''
        if sv: out += f' Server:{sv}'
        if loc: out += f' Redirect:{loc[:50]}'
        if tech: out += f' PoweredBy:{tech}'
        if title: out += f' Title:{title}'
        return out
    except Exception:
        return None

def service_identify(ip, port, timeout=6):
    if port in HTTP_PORTS:
        r = http_fp(ip, port, timeout)
        if r: return r
        return grab_banner(ip, port)
    if port not in SVC:  # 未知服务端口先试 HTTP, 再回退 banner
        r = http_fp(ip, port, min(timeout, 4))
        if r: return r
    return grab_banner(ip, port)

# ---------- 6.  LLM 建议 ----------
def build_context(data):
    L = [f'# 目标: {data["target"]} (类型: {data["kind"]})', '']
    if data['kind'] == 'domain':
        L.append(f'## 主域名解析 IP: {", ".join(data["ips"])}')
        if data.get('subdomains'):
            L.append(f'## 子域名 ({len(data["subdomains"])}):\n' + '\n'.join('- ' + s for s in data['subdomains']))
    for ip, a in sorted(data['assets'].items()):
        L.append(f'\n## 资产 {ip}')
        if a.get('ptr'): L.append(f'- 反查域名: {a["ptr"]}')
        if a.get('geo'):
            g = a['geo']
            L.append(f"- 归属地: {g.get('country')} {g.get('region') or ''} {g.get('city') or ''} | ISP:{g.get('isp') or g.get('org') or ''} | AS:{g.get('as') or ''}")
        if a.get('rdap'):
            rd = a['rdap']
            if rd.get('cidr'): L.append(f"- IP网段: {rd.get('cidr')} ({rd.get('ip_range') or ''})")
            if rd.get('netname'): L.append(f"- 网络名: {rd['netname']}")
        for p, svc, info in a.get('services', []):
            L.append(f"- 端口 {p}/tcp {svc} {f'| {info}' if info else ''}")
    return '\n'.join(L)

def deepseek_advice(api_key, context, model=DEEPSEEK_MODEL):
    sys_p = ('你是一名资深安全分析/红队专家。你的唯一职责是根据给出的攻击面信息，'
             '输出系统化、可落地的安全评估【建议】：测试思路、重点排查的漏洞方向、推荐工具。'
             '严格要求：只输出建议与思路，绝不给出任何实际攻击步骤，'
             '并注明每项建议的风险边界。使用中文，结构清晰。')
    usr_p = (f'以下是通过被动/轻量侦察收集到的目标攻击面信息：\n\n{context}\n\n'
             '请输出：\n1) 攻击面总览与优先级排序\n2) 每个攻击面(Web服务/开放端口服务/子域名等)的测试思路与关注点\n'
             '3) 各服务常见漏洞与验证方向(仅思路)\n4) 推荐使用的测试工具\n5) 风险提示与边界注意事项')
    headers = {'Authorization': f'Bearer {api_key}', 'Content-Type': 'application/json'}
    payload = {'model': model, 'messages': [{'role': 'system', 'content': sys_p},
                                             {'role': 'user', 'content': usr_p}], 'stream': True}
    try:
        P(f'  {C.S}正在请求 LLM ({model})，流式输出分析建议...{C.R}')
        collected = []
        with requests.post(DEEPSEEK_URL, headers=headers, json=payload, stream=True, timeout=180) as r:
            r.raise_for_status()
            for line in r.iter_lines(decode_unicode=True):
                if not line or not line.startswith('data:'): continue
                d = line[5:].strip()
                if d == '[DONE]': break
                try:
                    c = json.loads(d)['choices'][0].get('delta', {}).get('content')
                except Exception: continue
                if c: print(c, end='', flush=True); collected.append(c)
        print(); return ''.join(collected)
    except Exception as e:
        PERR(f'LLM 调用失败: {e}'); return None

# ---------- 7. 渲染 ----------
def render_markdown(data):
    md = [f'# 攻击面收集报告 — {data["target"]}', '', f'- 时间: {time.strftime("%Y-%m-%d %H:%M:%S")}'
          f'\n- 目标类型: {data["kind"]}\n- 结果保存在本文件', '']
    if data['kind'] == 'domain':
        md += ['## 1. 主域名解析', '', f'- IP: {", ".join(data["ips"])}', '']
        if data.get('domain_whois'):
            w = data['domain_whois']; md += ['## 2. 域名 WHOIS (RDAP)', '']
            for k, v in w.items():
                if k in ('raw',): continue
                if v: md.append(f'- {k}: {", ".join(v) if isinstance(v, list) else v}')
            md.append('')
        if data.get('subdomains'):
            md += [f'## 3. 子域名 ({len(data["subdomains"])})', '']
            md += [f'- {s}' for s in data['subdomains']]; md.append('')
    md += [f'## {"4" if data["kind"]=="domain" else "2"}. IP 资产详情', '']
    for ip, a in data['assets'].items():
        md += [f'### {ip}', '']
        if a.get('ptr'): md.append(f'- 反查域名: `{a["ptr"]}`')
        if a.get('geo'):
            g = a['geo']; md.append(f'- 归属地: {g.get("country","")} {g.get("region","")} {g.get("city","")}'
                                     f' | ISP: {g.get("isp") or g.get("org") or ""} | AS: {g.get("as") or ""}')
        if a.get('rdap'):
            rd = a['rdap']
            if rd.get('cidr'): md.append(f'- IP网段: `{rd["cidr"]}`')
            if rd.get('registrar'): md.append(f'- 注册商: {", ".join(rd["registrar"])}')
        if a.get('services'):
            md.append('')
            md.append('| 端口 | 协议 | 服务/指纹 |'); md.append('| --- | --- | --- |')
            for p, svc, info in a['services']:
                md.append(f'| {p} | tcp | {svc} {f"· {info}" if info else ""} |')
        md.append('')
    if data.get('llm'):
        md += ['## 5. LLM 安全评估建议', '', '```', '', data['llm'], '', '```', '']
    md.append('---')
    md.append('> 免责声明: 本报告仅用于安全评估与研究目的。请遵守当地法律法规。')
    return '\n'.join(md)

# ---------- Main ----------
def main():
    ap = argparse.ArgumentParser(prog='attack.py', description='攻击面收集 + DeepSeek 分析建议')
    ap.add_argument('target', help='目标 IP 或域名')
    ap.add_argument('--ports', default='1-65535', help='端口范围, 默认全端口 1-65535')
    ap.add_argument('--timeout', type=float, default=0.9, help='单端口连接超时秒, 默认0.9')
    ap.add_argument('--threads', type=int, default=600, help='Python扫描并发线程数, 默认600')
    ap.add_argument('--apikey', help='DeepSeek API Key (或环境变量 DEEPSEEK_API_KEY)')
    ap.add_argument('--model', default=DEEPSEEK_MODEL, help='DeepSeek 模型, 默认 deepseek-chat')
    ap.add_argument('--no-llm', action='store_true', help='跳过 DeepSeek 建议')
    ap.add_argument('--no-subs', action='store_true', help='跳过子域名枚举')
    ap.add_argument('--nmap', help='指定 nmap 可执行文件路径, 默认自动探测')
    ap.add_argument('--report', help='报告保存路径, 默认 attack_report_<target>.md')
    args = ap.parse_args()

    target = args.target.strip().lower()
    nmap_path = args.nmap or find_nmap()
    if nmap_path and not os.path.isfile(nmap_path):
        PWARN(f'nmap 路径不存在: {nmap_path}'); nmap_path = None
    P(f'{C.A}╔{'═'*58}╗{C.R}')
    P(f'{C.A}║  ATTACK SURFACE COLLECTOR v1.0 — 攻击面收集 / 安全评估辅助{C.R}')
    P(f'{C.A}╚{'═'*58}╝{C.R}')
    P(f'  目标: {C.A}{target}{C.R} | 端口: {args.ports} | nmap: {os.path.basename(nmap_path) if nmap_path else "未找到(用Python快扫)"}', C.S)
    P('  ' + C.S + '本工具仅用于安全评估与研究目的。' + C.R, C.S)
    print()

    data = {'target': target, 'kind': 'domain' if not is_ip(target) else 'ip', 'ips': [], 'assets': {}, 'llm': ''}
    admin = is_admin()
    ports = parse_ports(args.ports)

    # ---- 步骤1: 目标解析 ----
    box('目标解析 (DNS / 反查)', 6, 1)
    if data['kind'] == 'domain':
        data['ips'] = dns_resolve(target)
        if not data['ips']:
            PERR(f'域名 {target} 无法解析'); return 1
        POK(f'域名 → IP: {C.A}{", ".join(data["ips"])}{C.R}')
    else:
        data['ips'] = [target]
        ptr = dns_ptr(target)
        if ptr: POK(f'IP 反查域名(PTR): {C.A}{ptr}{C.R}')
        else: P('  [-] 无 PTR 记录', C.S)
        POK('IP 归属地: ' + str(ip_geo(target) or '查询失败'))

    # ---- 步骤2: 域名资产 (WHOIS + 子域名) ----
    if data['kind'] == 'domain':
        box('域名 WHOIS (RDAP 接口)', 6, 2)
        w = rdap_info(RDAP_DOMAIN.format(d=target), domain=target)
        if w:
            for k in ('registrar', 'registrant', 'registration', 'expiration', 'status', 'nameservers'):
                if w.get(k):
                    v = w[k]; v = v if isinstance(v, str) else ', '.join(map(str, v))
                    P(f'  {k:12s}: {v}')
            data['domain_whois'] = w
        else: PWARN('RDAP 查询失败(网络或被限)')

        box('子域名枚举 (crt.sh + 字典)', 6, 3)
        subs = [] if args.no_subs else enum_subdomains(target)
        if subs:
            POK(f'子域名 {len(subs)} 个:')
            for i in range(0, len(subs), 6):
                P('    ' + '  '.join(subs[i:i+6]), C.S)
            extra = set()
            for s in subs:
                for ip in dns_resolve(s):
                    if ip not in data['ips']: extra.add(ip)
            if extra:
                POK(f'子域名解析出额外 IP {len(extra)} 个: {C.A}{", ".join(sorted(extra))}{C.R}')
                data['ips'] = sorted(set(data['ips']) | extra)
        else: PWARN('未发现子域名')
        data['subdomains'] = subs

    # ---- 步骤3: 各 IP 资产详情 ----
    box(f'IP 资产: 归属地 / 反查 / 端口 / 服务 ({len(data["ips"])} 个 IP)', 6, 4)
    for ip in data['ips']:
        P(f'\n{C.A}════════ IP: {ip} ════════{C.R}')
        a = {'ptr': None, 'geo': None, 'rdap': None, 'services': []}
        a['ptr'] = dns_ptr(ip)
        if a['ptr']: POK(f'PTR 反查: {a["ptr"]}')
        a['geo'] = ip_geo(ip)
        if a['geo']:
            g = a['geo']
            POK(f"归属地: {g.get('country')} {g.get('region') or ''} {g.get('city') or ''}"
                f" | ISP: {g.get('isp') or g.get('org') or '-'} | AS: {g.get('as') or '-'}")
        else: PWARN('归属地查询失败')
        a['rdap'] = rdap_info(RDAP_IP.format(ip=ip)) if is_ip(ip) else None
        if a['rdap'] and a['rdap'].get('cidr'):
            POK(f"网段: {a['rdap']['cidr']}  ({a['rdap'].get('ip_range') or ''})")
        a['services'] = []
        data['assets'][ip] = a

        # ---- 步骤4: 端口扫描 ----
        P(f'\n  {C.A}[端口扫描] {ip} — 范围 {args.ports}...{C.R}')
        opened, method = scan_ports(ip, ports, args.timeout, args.threads, nmap_path)
        P(f'  {C.A}开放端口({len(opened)}): {C.A}{", ".join(map(str, opened)) or "(无)"}{C.R} [方式: {method}]')

        # ---- 步骤5: 服务识别 ----
        if opened:
            P(f'\n  {C.S}服务/协议识别中...{C.R}')
            def work(p):
                svc = SVC.get(p, 'unknown')
                info = service_identify(ip, p)
                return p, svc, info
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                res = list(ex.map(work, opened))
            for p, svc, info in res:
                mark = C.A if info else C.S
                tip = '(无指纹)' if p not in HTTP_PORTS else '(无指纹, 可能被目标 WAF/封禁拦截)'
                P(f'  {mark}{p:>6}/tcp  {svc:<16} {info or tip}{C.R}')
            data['assets'][ip]['services'] = [(p, svc, info or '') for p, svc, info in res]

    # ---- 步骤6: LLM 建议 ----
    box('LLM 安全评估建议', 6, 6)
    api_key = args.apikey or os.environ.get('DEEPSEEK_API_KEY')
    if args.no_llm:
        P('  (已跳过 --no-llm)', C.S)
    elif not api_key:
        PWARN('未提供 LLM API Key, 跳过 LLM 建议。')
        P('  ' + C.S + '设置方式: set DEEPSEEK_API_KEY=sk-xxx  或  加参数 --apikey sk-xxx' + C.R, C.S)
    else:
        P(f'\n{C.A}── LLM 建议 ──────────────────────────────{C.R}')
        data['llm'] = deepseek_advice(api_key, build_context(data), args.model) or ''
        P(f'\n{C.A}──────────────────────────────────────────────{C.R}')

    # ---- 保存报告 ----
    fname = args.report or f'attack_report_{target.replace("/", "_")}.md'
    try:
        with open(fname, 'w', encoding='utf-8') as f:
            f.write(render_markdown(data))
        POK(f'报告已保存: {C.A}{os.path.abspath(fname)}{C.R}')
    except Exception as e:
        PERR(f'报告写入失败: {e}')
    P(f'\n{C.A}完成。请遵守当地法律法规。{C.R}')
    return 0

if __name__ == '__main__':
    sys.exit(main())
