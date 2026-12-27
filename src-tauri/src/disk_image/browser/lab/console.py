"""Persistent command session inside the guest. Each line of control input
wakes the unprivileged shell. It never receives the VM transport descriptor."""
def console():
    mark=os.urandom(16).hex()
    prefix=b'\x1e'+mark.encode()+b' '
    os.environ.update(VH_MARK=mark,VH_TERMINAL='1')
    if lang in ('bash','zsh'):
        # Commands are sourced once by the selected shell, with stdin closed.
        # A new shell is never rebuilt by replaying analyst history.
        Path(script).write_text(r'''
exec 3<&0 </dev/null
while IFS= read -r vh_next <&3; do
    . /run/command 3<&-
    vh_rc=$?
    printf '\036%s %s %s\037' "$VH_MARK" "$vh_rc" "$PWD"
done
''')
        cmd.remove('-e')
    proc=subprocess.Popen(cmd,preexec_fn=isolate,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE,close_fds=True)
    poll=selectors.DefaultSelector()
    for file,task in ((fd,fuse),(api,helper),(proc.stdout,'out'),(proc.stderr,'err')):
        poll.register(file,selectors.EVENT_READ,task)
    code=request['code']
    while True:
        if lang=='powershell':
            payload=base64.b64encode(code.encode())
        else:
            Path('/run/command').write_text(code+'\n')
            payload=b'next'
        # Drain stdout while sending even a large PowerShell command.
        packet=memoryview(payload+b'\n')
        if proc.poll() is None:poll.register(proc.stdin,selectors.EVENT_WRITE,'in')
        streams={'out':bytearray(),'err':bytearray()}
        limits={'out':2400000,'err':16000}
        tail=b''
        partial=False
        ended=False
        cwd=b'/'
        status=None
        while status is None:
            for key,_ in poll.select(.1):
                if callable(key.data):
                    key.data()
                    continue
                if key.data=='in':
                    try:packet=packet[os.write(key.fd,packet[:4096]):]
                    except BrokenPipeError:packet=b''
                    if not packet:poll.unregister(key.fileobj)
                    continue
                data=os.read(key.fd,65536)
                if not data:
                    poll.unregister(key.fileobj)
                    continue
                if key.data=='out':
                    tail=(tail+data)[-16384:]
                    start=tail.rfind(prefix)
                    if start>=0 and tail.endswith(b'\x1f'):
                        raw=tail[start+len(prefix):-1].split(b' ',1)
                        if len(raw)==2 and re.fullmatch(rb'-?\d{1,10}',raw[0]):
                            status=int(raw[0])
                            cwd=raw[1][:8192]
                            cut=len(tail)-start
                            if cut>len(data) and not partial:del streams['out'][len(data)-cut:]
                            data=data[:-cut]
                dest=streams[key.data]
                room=limits[key.data]-len(dest)
                if room<len(data):partial=True
                dest.extend(data[:room])
            if proc.poll() is not None and status is None:
                ended=True
                status=proc.returncode
        if proc.stdin.fileno() in poll.get_map():poll.unregister(proc.stdin)
        # Stderr may become readable in the same tick as the completion marker.
        if not ended:
            import select
            while len(streams['err'])<16000 and select.select([proc.stderr],[],[],0)[0]:
                data=os.read(proc.stderr.fileno(),16000-len(streams['err']))
                if not data:break
                streams['err'].extend(data)
        send(b'DONE '+str(int(ended)).encode()+b' '+base64.b64encode(cwd)+b' '+
             str(status).encode()+b' '+str(int(partial)).encode()+b' '+
             base64.b64encode(streams['out'])+b' '+base64.b64encode(streams['err']))
        if ended:return
        code=json.loads(recv())
