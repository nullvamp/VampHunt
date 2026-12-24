"""Build the Windows x64 Script Lab runtime. Requires Python 3.12 and 7-Zip."""
import argparse,subprocess,shutil,zipfile
import gzip,hashlib,json,os,tarfile
from pathlib import Path
F={}
def add(name,data=b'',mode=0o100755):
 parent=name.rpartition('/')[0]
 if parent and parent not in F:add(parent,b'',0o40755)
 F[name]=(data,mode)
def archive(src,prefix=''):
 with tarfile.open(src,'r:gz') as f:
  for x in f:
   n=x.name.removeprefix('./')
   if not n or n.startswith('.') or '..' in n.split('/'):continue
   if n.startswith('boot/vmlinuz-virt'):
    Path('kernel').write_bytes(f.extractfile(x).read())
   if 'linux-virt-' in src:
    if n.endswith('/fuse.ko.gz'):add("fuse.ko",gzip.decompress(f.extractfile(x).read()))
    continue
   if n.startswith(('usr/share/doc/','usr/share/man/','usr/share/locale/','var/cache/','usr/share/info/','usr/share/apk/','etc/apk/','usr/share/terminfo/')):continue
   n=prefix+n
   if x.issym():add(n,x.linkname.encode(),0o120777)
   elif x.islnk():
    target=prefix+x.linkname.removeprefix('./')
    add(n,('/'+target).encode(),0o120777)
   elif x.isfile():add(n,f.extractfile(x).read(),0o100000|(x.mode&0o755))
   elif x.isdir():add(n,b'',0o40755)
def cpio(path):
 with Path(path).open('wb') as raw:
  with gzip.GzipFile(fileobj=raw,mode='wb',mtime=0,compresslevel=1,filename='') as f:
   for idx,(n,(data,mode)) in enumerate([*sorted(F.items()),('TRAILER!!!',(b'',0))],1):
    nb=n.encode()+b'\0'
    h=b'070701'+(''.join('%08x'%v for v in (idx,mode,0,0,1,1700000000,len(data),0,0,0,0,len(nb),0))).encode()+nb
    f.write(h+b'\0'*(-len(h)%4)+data+b'\0'*(-len(data)%4))
here=Path(__file__).resolve().parent
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('cache',nargs='?',type=Path,default=here.parents[1]/'src-tauri/target/script-lab')
parser.add_argument('--pin',action='store_true',help='Update runtime.json after reviewing new inputs')
args=parser.parse_args()
cache=args.cache.resolve()
cache.mkdir(parents=True,exist_ok=True)
os.chdir(cache)
def get(url,file,sha):
 dst=Path(file)
 dst.parent.mkdir(parents=True,exist_ok=True)
 if not dst.exists():
  subprocess.run(['curl.exe','-fsSL','--retry','3',url,'-o',file],check=True)
 if hashlib.sha256(dst.read_bytes()).hexdigest()!=sha:raise ValueError(f'Checksum mismatch for {file}')
get('https://qemu.weilnetz.de/w64/qemu-w64-setup-20261218.exe','qemu.exe','43314f79211c787b33cbee2647fd7dadeb95d805643c34613279663177a1e64a')
get('https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/x86_64/alpine-minirootfs-3.25.1-x86_64.tar.gz','mini.tgz','b1382140c8e6c1b83d2aa7a1e2f1ea96d049110e9e75f79ea64af63ec0fa5a53')
get('https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/powershell-7.7.1-linux-musl-x64.tar.gz','ps.tgz','988e778e989dd1e78dee7e10915392cf1e29041cc11af848ed215064bd5d0126')
inputs=json.loads((here/'apk.json').read_text())
for entry in inputs:get(*entry)
subprocess.run([shutil.which('7z') or r'C:\Program Files\7-Zip\7z.exe','x','qemu.exe','-oqemu','-y'],check=True)
archive('mini.tgz')
for url,src,sha in inputs:
 if src.split('/')[1].startswith(('mkinitfs-','apk-tools-','lddtree-','mdev-conf-','kmod-','libapk-','scanelf-','device-mapper-','cryptsetup-')):continue
 archive(src)
archive('ps.tgz','opt/pwsh/')
add('usr/bin/pwsh',b'/opt/pwsh/pwsh',0o120777)
add('init',(here/'init').read_bytes().replace(b'\r\n',b'\n'))
for d in ('evidence','work','run','dev','tmp','sys','proc','dev/shm'):add(d,b'',0o40755)
print(len(F),sum(len(v[0]) for v in F.values()))
cpio('runtime.gz')


files={n:Path(n) for n in ['kernel','runtime.gz']}
for n in [*(here/'dll.txt').read_text().strip().splitlines(),'share/bios-256k.bin','share/kvmvapic.bin','share/linuxboot_dma.bin','COPYING','COPYING.LIB']:
 files[n]=Path('qemu')/n
manifest={}
with zipfile.ZipFile('ScriptLab-x64.zip','w',compression=zipfile.ZIP_DEFLATED,compresslevel=2) as z:
 for name,path in sorted(files.items()):
  manifest[name]=hashlib.sha256(path.read_bytes()).hexdigest()
  # Avoid leaking build-machine timestamps into the embedded archive.
  z.writestr(zipfile.ZipInfo(name),path.read_bytes(),compress_type=zipfile.ZIP_DEFLATED,compresslevel=2)
pin=here/'runtime.json'
if args.pin:
 pin.write_text(json.dumps(manifest,indent=2)+'\n')
elif manifest!=json.loads(pin.read_text()):
 raise ValueError('Runtime differs from the pinned manifest. Review the inputs before updating the pin.')

