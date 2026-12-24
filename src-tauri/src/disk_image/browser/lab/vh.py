#!/usr/bin/python3
"""Guest API. Results are streamed as dictionaries, or JSON lines for the shell."""
import base64, json, socket, sys, hashlib
from pathlib import Path
evidence=Path('/evidence')

def rows(kind):
    offset=0
    while True:
        with socket.socket(socket.AF_UNIX) as s:
            s.connect('/run/lab')
            s.sendall(f'{kind} {offset}'.encode())
            s.shutdown(socket.SHUT_WR)
            page=json.load(s.makefile('rb'))
        if isinstance(page,dict):raise RuntimeError(page['error'])
        if not page:return
        yield from page
        offset+=len(page)

def events():return rows('events')
def registry():return rows('registry')
def mft():return rows('mft')
def connections():return rows('connections')
def matches():return rows('matches')
def file_hash(path):
    with open(path,'rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def plist(path):
    import plistlib
    with open(path,'rb') as f:
        return plistlib.load(f,aware_datetime=True)

def evtx(path):
    from Evtx.Evtx import Evtx
    from xml.etree import ElementTree
    with Evtx(str(path)) as log:
        if not log.get_file_header().check_magic():
            raise ValueError('Invalid EVTX header')
        for event in log.records():
            xml=event.xml()
            root=ElementTree.fromstring(xml)
            system=root.find('{*}System')
            def attr(name, key):
                node=system.find('{*}'+name)
                return node.get(key) if node is not None else None
            yield dict(Record=event.record_num(),EventID=system.findtext('{*}EventID'),
                       Provider=attr('Provider','Name'),TimeUTC=attr('TimeCreated','SystemTime'),
                       Computer=system.findtext('{*}Computer'),Xml=xml)

def hive(path,key=''):
    import hivex
    h=hivex.Hivex(str(path),write=False)
    node=h.root()
    for name in key.strip('\\').split('\\') if key.strip('\\') else ():
        node=h.node_get_child(node,name)
        if not node:raise KeyError('Registry key not found: '+key)
    for child in h.node_children(node):
        yield dict(Key=key,Subkey=h.node_name(child))
    for value in h.node_values(node):
        kind,raw=h.value_value(value)
        data=raw
        if kind in (1,2,7):
            data=raw.decode('utf-16-le',errors='replace').rstrip('\0')
            if kind==7:data=data.split('\0')
        elif kind in (4,5,11):
            data=int.from_bytes(raw,'big' if kind==5 else 'little')
        yield dict(Key=key,Name=h.value_key(value),Type=kind,Data=data,Raw=raw)

def encode(obj):
    if isinstance(obj,bytes):return {'base64':base64.b64encode(obj).decode()}
    return str(obj)

def emit(row):
    print(json.dumps(row,ensure_ascii=False,default=encode))

if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='hash':
        emit(dict(Path=sys.argv[2],SHA256=file_hash(sys.argv[2])))
    elif len(sys.argv)==3 and sys.argv[1]=='plist':
        emit(dict(Path=sys.argv[2],Value=plist(sys.argv[2])))
    elif len(sys.argv)==3 and sys.argv[1]=='evtx':
        for r in evtx(sys.argv[2]):emit(r)
    elif len(sys.argv) in (3,4) and sys.argv[1]=='hive':
        for r in hive(*sys.argv[2:]):emit(r)
    elif len(sys.argv)==2 and sys.argv[1] in ('events','registry','mft','connections','matches'):
        for r in rows(sys.argv[1]):emit(r)
    else:
        sys.exit('Use vh events, registry, mft, connections, matches, hash FILE, evtx FILE, hive FILE [KEY] or plist FILE')

