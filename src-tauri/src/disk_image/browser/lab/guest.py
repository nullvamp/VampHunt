"""Runs as the trusted guest supervisor, started by /init over virtio-serial.
The analyst process has no control port, capabilities or host file descriptors.
"""
import ctypes, errno, json, re, resource, selectors, socket, struct, subprocess, time
from pathlib import Path
from struct import pack, unpack_from

def rpc(*args):
    send(b'GET '+json.dumps(args,ensure_ascii=False).encode())
    response=json.loads(recv())
    if 'error' in response:
        raise OSError(errno.EIO,response['error'])
    return response['ok']

send(b'NEXT')
request=json.loads(recv())
libc=ctypes.CDLL(None,use_errno=True)
fd=os.open('/dev/fuse',os.O_RDWR)
opts=('fd=%d,rootmode=40000,user_id=0,group_id=0,allow_other,default_permissions,max_read=131072'%fd).encode()
# MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_NOATIME
if libc.mount(b'VampHunt',b'/evidence',b'fuse',1039,opts):
    raise OSError(ctypes.get_errno(),'Cannot mount read-only evidence')
nodes={1:('', True,0,0,0)}
folders={}
links={}
locations={1:()}
def link_target(ino,raw):
    # Return an absolute path inside the read-only evidence mount. Resolve
    # parent references lexically and never allow traversal above this root.
    prefix=tuple(filter(None,mount['root'].split('/')))
    parent=locations[ino]
    if parent[:len(prefix)]!=prefix:return None
    pieces=[] if raw.startswith('/') else list(parent[len(prefix):])
    for part in raw.split('/'):
        if part in ('','.'):continue
        if part=='..':
            if not pieces:return None
            pieces.pop()
        else:pieces.append(part)
    dest=('/evidence/'+'/'.join((*prefix,*pieces))).encode()
    return dest if len(dest)<4096 else None
mount=request.get('mount') or {}
windows=request['language']=='powershell' and bool(mount)
folded={}
def lookup(ino,key):
    entries=listing(ino)
    if key in entries or not windows:return entries.get(key)
    if ino not in folded:
        index={}
        for name,n in entries.items():
            lower=name.decode().casefold()
            index[lower]=None if lower in index else n
        folded[ino]=index
    return folded[ino].get(key.decode(errors='replace').casefold())

def listing(ino):
    if ino not in folders:
        entries={}
        cursor=0
        while cursor is not None:
            batch,cursor=rpc('list',ino,cursor)
            for number,name,folder,size,mtime,atime,target in batch:
                if folder:locations[number]=locations[ino]+(name,)
                if target:
                    dest=link_target(ino,target)
                    if not dest:
                        rpc('exclude_link',number)
                        continue
                    links[number]=dest
                    size=len(dest)
                nodes[number]=(name,folder,size,mtime,atime)
                entries[name.encode()]=number
        folders[ino]=entries
    return folders[ino]

def attr(ino):
    name,d,size,m,a=nodes[ino]
    # Linux ctime is an inode change, never substitute Windows creation time.
    c=0
    return pack('<6Q10I',ino,size,(size+511)//512,a//10**9,m//10**9,c//10**9,
                a%10**9,m%10**9,c%10**9,0o120777 if ino in links else 0o40555 if d else 0o100444,1,0,0,0,4096,0)

def handle(op,ino,body):
    if op==26: # INIT, Linux FUSE 7.31
        major,minor,readahead,flags=unpack_from('<4I',body)
        return pack('<4I2H2I9I',7,min(31,minor),min(readahead,131072),flags & 33,16,12,131072,1,*([0]*9))
    if op in (2,42):return None
    if op in (1,5,14,15,27,28):
        # The shell may try to read /etc/zsh/zshenv even with -f.
        # Do not expose any evidence to startup code. The trusted script in
        # /run signals readiness before reading the first analyst command.
        if posix and not started.is_set():
            if not os.path.exists('/work/.vh-started'):
                raise OSError(errno.ENOENT,'starting shell')
            started.set()
    if op==1: # LOOKUP
        n=lookup(ino,body.split(b'\0')[0])
        if n is None:raise OSError(errno.ENOENT,'missing')
        return pack('<4Q2I',n,0,3600,3600,0,0)+attr(n)
    if op==5 and ino in links:return links[ino]
    if op==3:return pack('<QII',3600,0,0)+attr(ino)
    if op in (14,27):return pack('<QII',ino,2,0)
    if op in (18,20,25,29,30,34,38):return b''
    if op==17:return pack('<5Q10I',0,0,0,len(nodes),0,4096,255,4096,*([0]*7))
    if op in (15,28):
        _,offset,size=unpack_from('<QQI',body)
        if op==15:
            return base64.b64decode(rpc('read',ino,offset,min(131072,size)))
        items=listing(ino)
        if not isinstance(items,dict):raise OSError(errno.ENOTDIR,'folder expected')
        rows=bytearray()
        keys=folders.get(-ino)
        if keys is None:
            keys=[(b'.',ino),(b'..',1)]+list(items.items())
            folders[-ino]=keys
        for i in range(offset,len(keys)):
            name,n=keys[i]
            entry=pack('<QQII',n,i+1,len(name),10 if n in links else 4 if nodes[n][1] else 8)+name+b'\0'*(-len(name)%8)
            if len(entry)+len(rows)>size:break
            rows+=entry
        return rows
    raise OSError(errno.ENOSYS,'unsupported')

def fuse():
    payload=os.read(fd,262144)
    _,op,unique,ino=unpack_from('<IIQQ',payload)
    error=0
    try:
        response=handle(op,ino,payload[40:])
        if response is None:return
    except OSError as ex:
        error=-ex.errno
        response=b''
    try:os.write(fd,pack('<IiQ',len(response)+16,error,unique)+response)
    except FileNotFoundError:pass

# Supply only the selected case views over a local, guest-only socket.
api=socket.socket(socket.AF_UNIX)
api.bind('/run/lab')
os.chmod('/run/lab',0o666)
api.listen(8)
def helper():
    conn,_=api.accept()
    with conn:
        conn.settimeout(1)
        try:
            query=conn.recv(1024).decode().split()
            if len(query)!=2 or len(query[1])>18 or not query[1].isascii() or not query[1].isdecimal():return
            if query[0] not in ('events','mft','registry','matches','connections'):return
            data=rpc('case',query[0],int(query[1]))
            conn.sendall(json.dumps(data).encode())
        except (OSError, ValueError) as ex:
            try:conn.sendall(json.dumps({'error':str(ex)}).encode())
            except OSError:pass

lang=request['language']
script={'bash':'/run/search.sh','zsh':'/run/search.zsh','powershell':'/run/search.ps1','python':'/run/search.py'}[lang]
Path(script).write_text(request['code'] if not request['terminal'] else '')
os.chmod(script,0o444)
Path('/run/vh.py').write_text(request['helpers'])
Path('/usr/bin/vh').symlink_to('/run/vh.py')
os.chmod('/run/vh.py',0o755)
Path('/run/lab.ps1').write_text(request['powershell'])
cmd={'bash':['/bin/bash','--noprofile','--norc','-e','-o','pipefail',script],
     'zsh':['/bin/zsh','-f','-e','-o','PIPE_FAIL',script],
     'python':['/usr/bin/python3','-B',script],
     'powershell':['/usr/bin/pwsh','-NoLogo','-NoProfile','-NonInteractive','-File','/run/lab.ps1']}[lang]
os.environ.update(Evidence='/evidence',EVIDENCE='/evidence',OUTPUT='/work',PYTHONPATH='/run',
                  PYTHONDONTWRITEBYTECODE='1',NO_COLOR='1',TERM='dumb')
def isolate():
    os.setsid()
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_NPROC,(128,128))
    resource.setrlimit(resource.RLIMIT_NOFILE,(1024,1024))
    if posix:
        os.chroot(ROOT)
        os.chdir('/')
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
    if libc.prctl(38,1,0,0,0):os._exit(120)
    os.umask(0o077)

os.chmod('/',0o755)
# Resolve only guest directory handles obtained from the read-only reader.
def resolve_root(path):
    current=1
    for component in path.split('/') if path else []:
        current=listing(current).get(component.encode())
        if current is None or not nodes[current][1]:raise ValueError('Evidence root changed. Select the source again.')
    return current

posix=bool(mount) and lang in ('bash','zsh')
terminal=request['terminal']
# Treat the analyst's selection as path components, never shell source.
start=mount.get('start',[]) if terminal and mount else []
if start:
    resolve_root('/'.join(filter(None,[mount['root'],*start])))
if windows:
    os.environ['VH_START']='/'.join(start)
    roots={mount['drive']:mount['root'],**mount['siblings']}
    for path in roots.values():resolve_root(path)
    os.environ.update(VH_DRIVE=mount['drive'],VH_ROOTS=json.dumps({k:'/evidence'+('/'+v if v else '') for k,v in roots.items()}))
if posix:
    mapped=resolve_root(mount['root'])
    # Create a second, read-only view. Only trusted utilities from the runtime
    # are executable. Neither /etc nor any profile file is taken from the VM.
    ROOT='/view'
    os.mkdir(ROOT)
    def bind(src,dest):
        if libc.mount(os.fsencode(src),os.fsencode(dest),None,4096,None):
            raise OSError(ctypes.get_errno(),'Cannot map '+src)
    # Keep binaries and the loader pinned to the verified guest. A trusted
    # directory holds the helper socket and script. Top-level evidence paths
    # are read-only bind mounts, not symlinks back to /evidence.
    reserved={'bin','sbin','usr','lib','lib64','dev','proc','sys','run','work','evidence'}
    os.environ['VH_START']='/'+('/'.join(start))
    if start and start[0] in reserved:
        os.environ['VH_START']='/'.join(filter(None,['/evidence',mount['root'],*start]))
    for part in reserved-{'sys','proc','evidence'}:
        if part=='dev':
            os.mkdir(ROOT+'/dev')
            for item in ('null','zero','urandom','random'):
                Path(ROOT+'/dev/'+item).touch()
                bind('/dev/'+item,ROOT+'/dev/'+item)
        elif os.path.isdir('/'+part):
            os.mkdir(ROOT+'/'+part)
            bind('/'+part,ROOT+'/'+part)
    os.environ.update(PATH='/usr/bin:/bin:/usr/sbin:/sbin',TMPDIR='/work',PWD='/',ZDOTDIR='/work')
    # Serve requests raised by mount(2) in a separate thread during setup.
    import threading,select
    started=threading.Event()
    started.set()
    top=listing(mapped)
    if sum(1 for key in top.values() if nodes[key][1])>8192:
        raise ValueError("Too many top-level entries for root mapping. Select a subfolder or use original paths.")
    stop=threading.Event()
    def pump():
        while not stop.is_set():
            if select.select([fd],[],[],.05)[0]:fuse()
    service=threading.Thread(target=pump)
    service.start()
    try:
        os.mkdir(ROOT+'/evidence')
        bind('/evidence',ROOT+'/evidence')
        for raw,number in top.items():
            part=raw.decode()
            if part in reserved:continue
            src='/evidence/'+(mount['root']+'/' if mount['root'] else '')+part
            dest=ROOT+'/'+part
            if number in links:
                os.symlink(links[number],dest)
                continue
            if nodes[number][1]:os.mkdir(dest)
            elif len(top)>8192:
                os.symlink(src,dest)
                continue
            else:Path(dest).touch()
            bind(src,dest)
    finally:
        stop.set()
        service.join()
    # /private/var and /private/etc are the canonical macOS locations.
    for part in ('etc','var','tmp'):
        if mount['system']=='macOS' and not os.path.lexists(ROOT+'/'+part) and b'private' in listing(mapped):
            os.symlink('private/'+part,ROOT+'/'+part)
    # The runtime always owns /run and /work. Keep the script separate
    # from startup so line numbers and error messages stay accurate.
    started.clear()
    bootstrap = """: > /work/.vh-started
cd -- "$VH_START" || exit 1
ps() {
    printf '%s\\n' 'This is offline evidence. Use vh events for recorded process activity.' >&2
    return 1
}
. "$0"
"""
    cmd[-1:]=['-c',bootstrap,script]
os.chdir('/work')
if terminal:
    exec(compile(request['console'],'console.py','exec'))
    console()
else:
    p=subprocess.Popen(cmd,preexec_fn=isolate,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE,close_fds=True)
    sel=selectors.DefaultSelector()
    for file,task in ((fd,fuse),(api,helper),(p.stdout,'stdout'),(p.stderr,'stderr')):
        sel.register(file,selectors.EVENT_READ,task)
    streams={'stdout':bytearray(),'stderr':bytearray()}
    limits={'stdout':3000000,'stderr':16000}
    partial=False
    finished=None
    while True:
        for key,_ in sel.select(.1):
            if callable(key.data):
                key.data()
                continue
            data=os.read(key.fd,65536)
            if not data:sel.unregister(key.fileobj);continue
            dest=streams[key.data]
            allowed=limits[key.data]-len(dest)
            if len(data)>allowed:partial=True
            dest.extend(data[:allowed])
        if p.poll() is not None:
            if finished is None:finished=time.monotonic()
            if len(sel.get_map())<=2:break
            if time.monotonic()-finished>1:
                partial=True
                break
    status=p.returncode
    errors=streams['stderr'].decode(errors='replace')
    # Preserve the shell's own diagnostic, including line number, even if a later
    # command returned success. No user text is ever evaluated by the supervisor.
    if lang in ('bash','zsh'):
        pattern=(r'^/run/search\.sh: line \d+: (.+?): command not found$' if lang=='bash'
                 else r'^/run/search\.zsh:\d+: command not found: (.+)$')
        missing=re.search(pattern,errors,re.M)
        if missing:
            status=status or 127
            command=missing.group(1)
            hint=request['hints'].get(command.lower(),'Check the command name or use a tool listed in Script help.')
            errors=f'{command} is unavailable in this VM. {hint}\n'+errors
    if status and lang=='powershell':
        missing=re.search(r"The term '([^'\n]+)' is not recognized",errors)
        if missing:
            command=missing.group(1)
            hint=request['hints'].get(command.lower(),'Check the command name or open Script help for offline tools.')
            errors=f'{command} is unavailable in this VM. {hint}\n'+errors
    if status:
        label={'bash':'Bash','zsh':'Zsh','powershell':'PowerShell','python':'Python'}[lang]
        detail=errors.strip() or 'A command or pipeline failed.'
        streams['stderr']=(label+' · '+detail).encode()[:16000]
    send(b'DONE '+str(status).encode()+b' '+str(int(partial)).encode()+b' '+
         base64.b64encode(streams['stdout'])+b' '+base64.b64encode(streams['stderr']))

