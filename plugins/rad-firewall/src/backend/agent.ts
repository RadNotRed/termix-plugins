// Sent over an authenticated Termix SSH channel. Never interpolate rule text into shell syntax.
export const agent = String.raw`
import base64,sys,os,re,json,time,hashlib,subprocess,fcntl,tempfile,secrets
from pathlib import Path
os.environ['PATH']='/usr/sbin:/usr/bin:/sbin:/bin'
os.environ['LC_ALL']='C'
os.umask(0o077)
def require(ok,msg):
    if not ok: raise ValueError(msg)

def run(*cmd,data=None):
    p=subprocess.run(cmd,input=data,text=True,capture_output=True,timeout=12)
    require(p.returncode==0,p.stderr[:1500] or cmd[0]+' failed')
    return p.stdout

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

def protected(f,t):
    return f not in ('inet','ip','ip6','bridge','netdev','arp') or t.lower() in (
        'filter','nat','raw','mangle','security','firewalld','broute') or bool(
        re.search('docker|kube|firewalld|^ufw|^libvirt|^tailscale|^podman|^netavark',t,re.I))

def validate(s,f,t):
    require(isinstance(s,str) and len(s.encode())<=49152,'Use one table up to 48 KiB.')
    require(not protected(f,t) and re.fullmatch('[a-zA-Z_][a-zA-Z0-9_]{0,62}',t),'Reserved or unsupported table')
    require(not re.search(r'[\x00-\x08\x0b-\x1f\x7f]|\\\n',s),'Unexpected control character or continuation')
    # Only one declarative block. No includes, external commands or global changes.
    code=re.sub(r'"(?:[^"\\]|\\.)*"|#[^\n]*',lambda m:'""' if m[0][0]=='"' else '',s).strip()
    require(not re.search(r'["\\]',code.replace('""','')),'Invalid quoting')
    require(not re.search(r'\b(include|flush|destroy|delete|rename|insert|replace|import|export|monitor|reset)\b',code),'Only declarative table content is supported.')
    head=re.match(r'table\s+'+f+r'\s+'+t+r'\s*\{',code)
    require(head and code.endswith('}'),'Expected a single table '+f+' '+t+' { … } block.')
    depth=1
    for char in code[head.end():-1]:
        depth+=(char=='{')-(char=='}')
        require(depth>0,'Extra commands outside table')
    require(depth==1,'Unbalanced table braces')

def config(f,t):
    # Only recognize a dedicated policy in a local nft service. Never rewrite a shared ruleset.
    for service in Path('/etc/systemd/system').glob('*.service'):
        if service.is_symlink() or not service.is_file():continue
        match=re.search(r'^ExecStart=/(?:usr/)?sbin/nft -f (/etc/(?:[\w-]+/)?[\w.-]+\.nft)$',service.read_text(errors='replace'),re.M)
        if not match: continue
        p=Path(match[1])
        if not p.is_file() or p.resolve()!=p or p.stat().st_uid or p.stat().st_mode & 0o022: continue
        contents=p.read_text()
        clean=re.sub(r'(?m)^\s*#.*$','',contents).strip()
        prefix='table '+f+' '+t+'\ndelete table '+f+' '+t+'\n'
        try:validate(clean.removeprefix(prefix),f,t)
        except ValueError:continue
        return str(p),digest(contents)
    return '', ''

def write(path,s):
    with tempfile.NamedTemporaryFile(mode='w',dir=path.parent,delete=False) as tmp:
        tmp.write(s)
        tmp.flush()
        os.fsync(tmp.fileno())
    if path.exists():
        st=path.stat()
        os.chmod(tmp.name,st.st_mode & 0o777)
        os.chown(tmp.name,st.st_uid,st.st_gid)
    os.replace(tmp.name,path)

def tables():
    return [row.split()[1:3] for row in run('nft','list','tables').splitlines() if row.startswith('table ')]

def read(f,t):
    if [f,t] not in tables():return ''
    return run('nft','-s','-n','list','table',f,t)

def batch(f,t,body):
    return 'table '+f+' '+t+'\ndelete table '+f+' '+t+'\n'+body+'\n'

base=Path('/run/termix-firewall')
history=Path('/var/lib/termix-firewall')
pending=base/'pending.json'
# The timer runs independently of SSH, including when the candidate cuts off management access.
undo="""
import json,fcntl,subprocess,sys,shutil
from pathlib import Path
root=Path('/run/termix-firewall')
lock=open(root/'lock','a')
fcntl.flock(lock,fcntl.LOCK_EX)
p=root/'pending.json'
if p.exists():
    state=json.loads(p.read_text())
    if state['id']==sys.argv[1]:
        subprocess.run([shutil.which('nft',path='/usr/sbin:/usr/bin:/sbin:/bin'),'-f','-'],input=state['undo'],text=True,check=True)
        p.unlink()
"""

def snapshot(f,t,s):
    files=history/f/t
    return dict(text=s,revision=digest(s),live=run('nft','-a','-n','list','table',f,t) if s else '',
        backups=sorted([p.name for p in files.glob('*.nft')],reverse=True),path=config(f,t)[0] if not protected(f,t) else '')

def listing():
    items=[]
    snapshots={}
    # Keep prefetch below the SSH response limit. Uncached tables still support read.
    remaining=2*1024*1024
    deadline=time.monotonic()+1.0
    for i,(f,t) in enumerate(tables()):
        items.append(dict(family=f,name=t,locked=protected(f,t) or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_]{0,62}',t)))
        if i>=24 or remaining<=0 or time.monotonic()>=deadline:continue
        if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,126}',t):continue
        try:
            text=run('nft','-s','-n','list','table',f,t)
            if len(text)>remaining:continue
            value=snapshot(f,t,text)
            size=len(json.dumps(value))
            if size<=remaining:
                snapshots[f+' '+t]=value
                remaining-=size
        except (ValueError,OSError,subprocess.TimeoutExpired):
            # A single disappearing or unreadable table must not hide the others.
            continue
    return dict(host=os.uname().nodename,version=run('nft','--version').strip(),
        tables=items,snapshots=snapshots,
        pending=json.loads(pending.read_text())['key'] if pending.exists() else None)

def main(q):
    op=q['op']
    if op=='list':return listing()
    if op=='export':return dict(raw=run('nft','-n','list','ruleset'))
    f,t=q['family'],q['name']
    require(f in ('inet','ip','ip6','bridge','netdev','arp') and re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,126}',t),'Unsupported identifier')
    key=f+' '+t
    files=history/f/t
    if op=='read':return snapshot(f,t,read(f,t))
    if op=='backup':
        require(re.fullmatch(r'[0-9TZ-]+-[a-f0-9]+(?:-feed)?\.nft',q['file']),'Invalid backup')
        return dict(text=(files/q['file']).read_text())
    base.mkdir(mode=0o700,exist_ok=True)
    with open(base/'lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        return modify(q,op,f,t,key,files)

def modify(q,op,f,t,key,files):
    if op in ('keep','undo'):
        require(pending.exists(),'Trial ended. Refresh the rules.')
        state=json.loads(pending.read_text())
        require(state['key']==key and state['id']==q['id'],'Wrong trial')
        if op=='undo':
            run('nft','-f','-',data=state['undo'])
        else:
            require(time.time()<state['until'],'Trial expired')
            require(digest(read(f,t))==state['revision'],'Live policy changed during trial')
            if state['persist']:
                path,original=config(f,t)
                require(path and original==state['original'] and path==state['path'],'Startup file changed')
                files.mkdir(parents=True,exist_ok=True,mode=0o700)
                write(files/(state['stamp']+'-feed.nft'),Path(path).read_text())
                write(Path(path),state['new'])
        pending.unlink()
        return dict(ok=True)
    require(op in ('validate','apply'),'Unknown operation')
    require(not pending.exists(),'A trial is already running. Wait for rollback or resolve it first.')
    validate(q['text'],f,t)
    old=read(f,t)
    require(digest(old)==q['revision'],'Live rules changed. Refresh before editing.')
    if old:validate(old,f,t)
    new=batch(f,t,q['text'])
    restore=batch(f,t,old)
    run('nft','-c','-f','-',data=restore)
    run('nft','-c','-f','-',data=new)
    path,original=config(f,t)
    require(not q.get('persist') or path,'No supported dedicated startup file')
    if op=='validate':return dict(ok=True,path=path)
    token=secrets.token_hex(12)
    stamp=time.strftime('%Y-%m-%dT%H%M%SZ',time.gmtime())+'-'+token
    if old:
        files.mkdir(parents=True,exist_ok=True,mode=0o700)
        write(files/(stamp+'.nft'),old)
    state=dict(id=token,key=key,undo=restore,until=int(time.time())+90,path=path,original=original,
        new=new,stamp=stamp,persist=bool(q.get('persist')))
    run('systemd-run','--quiet','--unit=termix-fw-'+token,'--on-active=90s','--timer-property=AccuracySec=1s',
        '/usr/bin/python3','-I','-c',undo,token)
    write(pending,json.dumps(state))
    try:run('nft','-f','-',data=new)
    except ValueError:
        pending.unlink()
        raise
    state['revision']=digest(read(f,t))
    write(pending,json.dumps(state))
    return dict(id=token,seconds=max(0,state['until']-int(time.time())))

if __name__=='__main__':
    try:print(json.dumps(main(json.loads(base64.b64decode(sys.argv[1])))))
    except Exception as e:print(json.dumps(dict(error=str(e)[:1700])))
`;
