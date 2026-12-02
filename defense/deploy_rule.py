#!/usr/bin/env python3
"""Local lab deployment API; automatic deployment of validated literal rules."""
import os, sys, json, re, hmac, hashlib, fcntl, subprocess, ssl, time, uuid
from pathlib import Path
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, Request
from urllib.error import HTTPError

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(os.getenv('DEPLOYMENT_OUTPUT', str(ROOT / 'defense/output')))
CONTROL = Path(os.getenv('WAF_CONTROL_DIR', '/control'))
RULES = ROOT / 'waf/rules/zzz-ai-rules.conf'
if '--waf-handler' not in sys.argv:
    for name in ('candidates', 'approved', 'rejected', 'backups'):
        (OUT / name).mkdir(parents=True, exist_ok=True)

def result(status, **kw):
    return dict(status=status, **kw)

def atomic_json(path, data):
    tmp = path.with_name('.' + path.name + '.' + uuid.uuid4().hex)
    tmp.write_text(json.dumps(data))
    os.replace(tmp, path)


def waf(*args):
    commands = {('nginx','-t'): 'test', ('nginx','-s','reload'): 'reload'}
    action = commands.get(args)
    if action is None and args[:2] == ('sh','-c'):
        action = 'ids'
    if action is None:
        raise RuntimeError('Unsupported WAF operation')
    job = uuid.uuid4().hex
    request = CONTROL / (job + '.request.json')
    response = CONTROL / (job + '.response.json')
    atomic_json(request, {'action': action})
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        if response.exists():
            data = json.loads(response.read_text())
            response.unlink()
            if not data.get('ok'):
                raise RuntimeError(data.get('output', 'WAF operation failed'))
            return data.get('output', '')
        time.sleep(.2)
    request.unlink(missing_ok=True)
    raise RuntimeError('WAF handler timeout; inspect WAF before retrying')


def waf_handler():
    # Only fixed operations; never execute commands supplied in a request.
    while True:
        for path in sorted(CONTROL.glob('*.request.json')):
            if not re.fullmatch(r'[a-f0-9]{32}\.request\.json', path.name):
                continue
            job = path.name.split('.')[0]
            try:
                data = json.loads(path.read_text())
                action = data.get('action')
                if action == 'ids':
                    ids = set()
                    for root in ('/etc/modsecurity.d', '/etc/nginx/modsecurity.d'):
                        for conf in Path(root).rglob('*.conf'):
                            ids.update(re.findall(r'\bid\s*:\s*[\'\"]?(\d+)', conf.read_text(errors='replace')))
                    output = '\n'.join('id:'+i for i in sorted(ids))
                elif action in ('test','reload'):
                    cmd = ['nginx','-t'] if action == 'test' else ['nginx','-s','reload']
                    # Reload always rechecks syntax locally.
                    if action == 'reload':
                        subprocess.run(['nginx','-t'], check=True, capture_output=True, timeout=10)
                    p = subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=10)
                    output = p.stdout + p.stderr
                else:
                    raise ValueError('Unsupported operation')
                reply = {'ok': True, 'output': output}
            except subprocess.CalledProcessError as e:
                # Preserve diagnostics from nginx -t and nginx reload.
                stdout = e.stdout or ''
                stderr = e.stderr or ''
                if isinstance(stdout, bytes):
                    stdout = stdout.decode(errors='replace')
                if isinstance(stderr, bytes):
                    stderr = stderr.decode(errors='replace')
                detail = (
                    f'Command: {e.cmd}\n'
                    f'Exit code: {e.returncode}\n'
                    f'STDOUT: {stdout}\n'
                    f'STDERR: {stderr}'
                )
                print(detail, flush=True)
                reply = {'ok': False, 'output': detail}
            except Exception as e:
                reply = {'ok': False, 'output': str(e)}
            atomic_json(CONTROL / (job + '.response.json'), reply)
            path.unlink(missing_ok=True)
        time.sleep(.25)

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

def probe(headers=None):
    opener = build_opener(HTTPSHandler(context=ssl._create_unverified_context()), NoRedirect())
    try:
        with opener.open(Request(os.getenv('WAF_URL','https://waf:8443/'), headers=headers or {}), timeout=5) as r:
            return r.status
    except HTTPError as e:
        return e.code

def parse_rule(rule):
    if not isinstance(rule,str) or len(rule)>2048 or any(ord(c)<32 or ord(c)>126 for c in rule):
        raise ValueError('Invalid rule text')
    m = re.fullmatch(r'SecRule\s+(?:"([A-Za-z0-9_:.-]+)"|([A-Za-z0-9_:.-]+))\s+"(@contains|@streq) ([^"\\]+)"\s+"[^"\\]+"',rule.strip())
    if not m:
        raise ValueError('Only literal @contains or @streq rules accepted')
    t1,t2,op,pattern=m.groups(); target=t1 or t2
    if not re.fullmatch(r'REQUEST_URI|REQUEST_BODY|ARGS:[A-Za-z0-9_.-]+|REQUEST_HEADERS:X-AI-Test',target):
        raise ValueError('Target not allowed')
    # No request evidence is available to this API for distinguishing an
    # attack-specific URI fragment from a legitimate application route.
    # Fail closed for URI rules rather than block an entire endpoint.
    if target == 'REQUEST_URI':
        raise ValueError('REQUEST_URI rules are disabled for automatic deployment to protect legitimate endpoints')
    if not 6<=len(pattern)<=256 or '%' in pattern or pattern.strip()!=pattern:
        raise ValueError('Pattern not allowed')
    if target != 'REQUEST_HEADERS:X-AI-Test':
        if len(pattern)<12 or not any(ch in pattern for ch in "<>'();=/"):
            raise ValueError('Pattern too broad for automatic deployment')
    return target,op,pattern

def deploy(filename):
    if not isinstance(filename,str) or not re.fullmatch(r'candidate-[A-Za-z0-9_.-]{1,150}\.json',filename):
        return result('REJECTED',reason='Invalid filename')
    candidate=OUT/'candidates'/filename
    if candidate.is_symlink() or not candidate.is_file():
        return result('REJECTED',reason='Candidate missing or symlink')
    # Read a single bounded snapshot; no manual approval required.
    with os.fdopen(os.open(candidate, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        import stat
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            return result('REJECTED',reason='Candidate is not a regular file')
        raw=f.read(16385)
    if len(raw)>16384:
        return result('REJECTED',reason='Candidate oversized')
    try:
        c=json.loads(raw)
        if c.get('action') not in ('CREATE_RULE','ENHANCE_RULE'):
            raise ValueError('Invalid action')
        target,op,pattern=parse_rule(c.get('rule'))
    except (ValueError,AttributeError) as e:
        r=result('REJECTED',reason=str(e)); atomic_json(OUT/'rejected'/filename,r); return r
    fingerprint=hashlib.sha256(json.dumps([target,op,pattern]).encode()).hexdigest()
    marker='# AI-RULE-SHA256: '+fingerprint
    original=RULES.read_bytes()
    if marker.encode() in original:
        return result('DUPLICATE',event_id=c.get('event_id'))
    waf('nginx','-t')
    baseline=probe()
    if not 200<=baseline<400:
        return result('REJECTED',reason='Baseline health failed',health_check=baseline)
    config=waf('sh','-c',"find /etc/modsecurity.d /etc/nginx/modsecurity.d -type f -name '*.conf' -exec cat {} +")
    used={int(x) for x in re.findall(r'\bid\s*:\s*[\'\"]?(\d+)',config)}
    # Include IDs from the actual rule file being updated, even if the WAF scan missed it.
    used.update({int(x) for x in re.findall(r'\bid\s*:\s*[\'\"]?(\d+)',original.decode('utf-8', errors='replace'))})
    rid=next((i for i in range(1000000,1100000) if i not in used),None)
    if rid is None: raise RuntimeError('No free rule ID')
    phase=1 if target.startswith('REQUEST_HEADERS:') else 2
    rule=f'SecRule {target} "{op} {pattern}" "id:{rid},phase:{phase},deny,status:403,log,t:none,msg:\'AI Defense Rule {rid}\'"'
    backup=OUT/'backups'/('rules-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')+'.conf')
    backup.write_bytes(original)
    attempted=False
    try:
        # Preserve inode for existing single-file bind mount.
        RULES.write_bytes(original.rstrip()+b'\n\n'+(marker+'\n'+rule+'\n').encode())
        waf('nginx','-t'); attempted=True; waf('nginx','-s','reload'); time.sleep(2)
        if probe()!=baseline: raise RuntimeError('Health check changed')
        if target=='REQUEST_HEADERS:X-AI-Test' and probe({'X-AI-Test':pattern})!=403:
            raise RuntimeError('Test header was not blocked')
        return result('DEPLOYED',event_id=c.get('event_id'),rule_id=rid,rule=rule,backup=backup.name,health_check=baseline,rollback=False,approval='AUTOMATIC',blocking_test='PASSED' if target=='REQUEST_HEADERS:X-AI-Test' else 'NOT_TESTED')
    except Exception as e:
        try:
            RULES.write_bytes(original); waf('nginx','-t')
            if attempted: waf('nginx','-s','reload'); time.sleep(2)
            if probe()!=baseline: raise RuntimeError('Rollback health failed')
        except Exception as rb:
            return result('ROLLBACK_FAILED',reason=str(e),rollback_error=str(rb),backup=backup.name)
        return result('ROLLED_BACK',reason=str(e),backup=backup.name,rollback=True)

def locked_deploy(filename):
    try:
        with (OUT/'deployment.lock').open('a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            return deploy(filename)
    except Exception as e:
        return result('ERROR',reason=str(e))

class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup(); self.connection.settimeout(10)
    def reply(self,code,data):
        raw=json.dumps(data).encode(); self.send_response(code)
        self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_POST(self):
        if self.path!='/deploy': return self.reply(404,result('NOT_FOUND'))
        supplied=self.headers.get('X-Deployment-Token','').encode()
        if not hmac.compare_digest(supplied,self.server.token): return self.reply(401,result('UNAUTHORIZED'))
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=4096: raise ValueError('Invalid body length')
            data=json.loads(self.rfile.read(n))
            if not isinstance(data,dict) or set(data)!={'filename'}: raise ValueError('Expected filename only')
        except (ValueError,OSError) as e:
            return self.reply(400,result('BAD_REQUEST',reason=str(e)))
        self.reply(200,locked_deploy(data['filename']))

if __name__=='__main__':
    if sys.argv[1:]==['--waf-handler']:
        waf_handler()
    elif len(sys.argv)==2 and sys.argv[1]!='--serve':
        print(json.dumps(locked_deploy(sys.argv[1]),indent=2))
    elif sys.argv[1:]==['--serve']:
        token=os.environ.get('DEPLOYMENT_TOKEN','')
        bind=os.environ.get('DEPLOYMENT_BIND','127.0.0.1')
        if len(token)<32: sys.exit('DEPLOYMENT_TOKEN must contain at least 32 characters')
        # Bind all container interfaces only on a private, unpublished network.
        server=HTTPServer((bind,8090),Handler); server.token=token.encode()
        print(f'Deployment API listening on {bind}:8090',flush=True); server.serve_forever()
    else:
        sys.exit('Usage: deploy_rule.py --serve | candidate-ID.json')
