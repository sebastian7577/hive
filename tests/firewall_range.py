"""Linux integration test. Requires a disposable root network & mount namespace
and an empty temporary directory supplied by the caller. Never runs on host networking.
"""
from pathlib import Path
import os,subprocess as sp,shutil,tempfile,sys
P=Path
def cmd(*args):
 r=sp.run(args,text=True,capture_output=True,timeout=40)
 if r.returncode: raise RuntimeError((args[:2],r.returncode,r.stderr[-220:]))
 return r.stdout.strip()
def isolate(folder):
 if any(os.stat('/proc/self/ns/'+ns).st_ino==os.stat('/proc/1/ns/'+ns).st_ino for ns in ['net','mnt']):
  raise RuntimeError('requires private net & mount namespaces')
 if cmd('ip','-o','link','show').count('\n')!=0: raise RuntimeError('non-empty namespace')
 cmd('mount','--make-rprivate','/')
 for name in ('/etc/ufw','/etc/default'):
  tmp=folder/Path(name).name
  shutil.copytree(name, tmp,symlinks=True)
  cmd('mount','--bind',tmp,name)
 cmd('ip','link','set','lo','up')
 cmd('ufw','--force','enable')

from unittest.mock import patch
from contextlib import contextmanager
import time, runpy, json, socket

CLIENT = """
import sys, socket, subprocess
print('ready', flush=True)
for row in sys.stdin:
    if row.strip() == 'up':
        for args in [['link','set','test-client','up'], ['addr','add','192.0.2.13/24','dev','test-client'], ['addr','add','192.0.2.14/24','dev','test-client']]:
            subprocess.run(['ip']+args,check=True)
        print('up',flush=True)
        continue
    addr,proto,p = row.split()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM) as s:
        s.settimeout(.4)
        s.bind((addr,0))
        target=('192.0.2.1',int(p))
        if proto=='tcp':
            ok=s.connect_ex(target)==0
        else:
            ok=s.sendto(b'probe',target)==5
        print(int(ok),flush=True)
"""
@contextmanager
def peer():
    with sp.Popen(['unshare','--net','--',sys.executable,'-IBu','-c',CLIENT],
                  stdin=sp.PIPE,stdout=sp.PIPE,text=True) as p:
        try:
            assert p.stdout.readline().strip()=='ready'
            cmd('ip','link','add','test-server','type','veth','peer','name','test-client','netns',str(p.pid))
            cmd('ip','addr','add','192.0.2.1/24','dev','test-server')
            cmd('ip','link','set','test-server','up')
            def call(line):
                print(line,file=p.stdin,flush=True)
                return p.stdout.readline().strip()
            assert call('up')=='up'
            def check(src,expected):
                for proto in ('tcp','udp'):
                    for port in (1,32768,65535):
                        with socket.socket(socket.AF_INET, socket.SOCK_STREAM if proto=='tcp' else socket.SOCK_DGRAM) as s:
                            s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
                            s.settimeout(.25)
                            s.bind(('192.0.2.1',port))
                            if proto=='tcp':
                                s.listen()
                            sent=call('%s %s %d'%(src,proto,port))
                            assert sent in ('0','1')
                            if proto=='tcp':
                                ok=sent=='1'
                                if ok:
                                    c,addr=s.accept()
                                    assert addr[0]==src
                                    c.close()
                            else:
                                try: ok=s.recvfrom(10)[1][0]==src
                                except socket.timeout: ok=False
                            assert ok==(proto in expected), (src,proto,port,ok)
                print(src, 'TCP/UDP ports 1,32768,65535 passed; allowed:',expected or 'none',flush=True)
            yield check
        finally:
            p.terminate()

def test(tmp):
    isolate(tmp)
    root=P(__file__).resolve().parent.parent
    config=tmp/'panel'
    config.mkdir()
    cmd('mount','--bind',config,'/opt/xray-viewer')
    with patch('threading.Thread.start'):
        m=runpy.run_path(str(root/'app.py'),run_name="hive_test")
    g=m['_ufw_run'].__globals__
    saves=[]
    g['_request_firewall_save']=lambda: saves.append(1)
    g['_def_panel_port']['v']=16439
    client=g['app'].test_client()
    path=g['PANEL_PREFIX']+'/firewall/'
    assert client.post(path+'list').status_code==302
    with client.session_transaction() as session:
        session['logged_in']=True
        session['last_activity']=time.time()
    def post(name,ok=True,**data):
        r=client.post(path+name,data=data)
        assert r.status_code==200 and r.is_json,(name,r.status_code)
        v=r.get_json()
        assert v['ok']==ok,(name,ok,v.get('msg','')[:150])
        return v
    def rules(ip=None):
        return [r for r in post('list')['rules'] if ip is None or r['from']==ip]
    def ref(r):
        return dict(num=r['num'],rule_id=r['rule_id'])
    def allow(ip,proto='both',ok=True):
        post('allow',ip=ip,port='',all_ports='1',proto=proto,ok=ok)
    def remove(ip):
        for r in reversed(rules(ip)):
            post('delete',**ref(r))
    a,b='192.0.2.13','2001:db8::13'
    before=rules()
    assert before and not rules(a) and not rules(b)
    for ip in ('', 'any','*','0.0.0.0','::','::/0','192.0.2.13/32','192.0.2.13/0','fe80::1%eth0','999.2.3.4','::ffff:192.0.2.1','224.1.2.3','255.255.255.255'):
        allow(ip,ok=False)
    for x in ('',' ','-1','1e2','65536','0','80,99','1:65535','443.5'):
        post('allow',ip=a,port=x,ok=False)
    for d in [dict(port=''),dict(ip=a,all_ports=1),dict(ip=a,port='443',all_ports=1),dict(ip=a,port='',all_ports=1,proto='icmp')]:
        post('allow',ok=False,**d)
    assert rules()==before and not saves
    print('auth + 26 invalid requests rejected. baseline rules:',len(before),flush=True)
    with peer() as probe:
        probe(a,())
        post('allow',ip=a,port='',all_ports='1')
        pair=rules(a)
        assert len(rules())==len(before)+2 and [r['to'] for r in pair]==['1:65535/tcp','1:65535/udp']
        assert len(saves)==1
        probe(a,('tcp','udp'))
        probe('192.0.2.14',())
        post('comment',comment='test-13',**ref(pair[0]))
        post('delete',ok=False,**ref(pair[0]))
        allow(a)
        assert len(saves)==2 and rules(a)[0]['comment']=='test-13'
        cmd('ufw','reload')
        assert rules(a)[0]['comment']=='test-13' and len(rules(a))==2
        print('IPv4 + remarks + duplicate + stale delete + ufw reload OK',flush=True)
        probe(a,('tcp','udp'))
        post('delete',**ref(rules(a)[1]))
        probe(a,('tcp',))
        remove(a)
        probe(a,())
    assert rules()==before
    allow(b,'udp')
    assert len(rules(b))==1 and rules(b)[0]['to']=='1:65535/udp'
    post('comment',comment='test6',**ref(rules(b)[0]))
    allow('2001:0db8:0:0:0:0:0:13')
    assert len(rules(b))==2 and rules(b)[0]['comment']=='test6'
    kernel=cmd('ip6tables','-S','ufw6-user-input')
    assert len([x for x in kernel.splitlines() if b+'/128' in x and '--dports 1:65535' in x])==2
    remove(b)
    print('IPv6 creation + canonical IP + remarks + kernel + delete OK',flush=True)
    real=g['_ufw_run']
    def fail(args,**kw):
        result=real(args,**kw)
        if args[0]=='allow' and args[-1]=='udp':
            raise RuntimeError('after commit')
        return result
    with patch.dict(g,{'_ufw_run':fail}):
        allow(a,ok=False)
    assert rules()==before
    allow(a,'tcp')
    original=rules(a)
    with patch.dict(g,{'_ufw_run':fail}):
        allow(a,ok=False)
    assert rules(a)==original and len(original)==1
    remove(a)
    post('allow',ip=a,port='16439',proto='tcp')
    assert [r['to'] for r in rules(a)]==['16439/tcp']
    remove(a)
    assert not any('61743/' in r['to'] for r in before)
    post('allow',port='61743',proto='both')
    for r in reversed([x for x in rules() if x['to'].startswith('61743/')]):
        post('delete',**ref(r))
    assert rules()==before
    def permits(extra):
        target=dict(action='ALLOW',num=1,to='1:65535/tcp',direction='IN',**{'from':a})
        return g['_panel_access_after_delete'](a,16439,[target]+[dict(target,num=i+2,**row) for i,row in enumerate(extra)],1)
    assert not permits([]) and not permits([{'to':'1:65535/udp'}])
    assert not permits([{'direction':'OUT'}]) and not permits([{'from':'Anywhere (v6)'}])
    assert not permits([{'action':'DENY'},{'to':'16439/tcp'}])
    assert permits([{'to':'16439/tcp'}]) and permits([{'to':'16000:17000/tcp'}])
    assert not permits([{'to':'16440:65535/tcp'}])
    print('rollback + existing rules + single port + panel lockout checks OK',flush=True)
    print('PASS; original rules restored:',len(before),flush=True)

if __name__=='__main__':
    if not __debug__: raise RuntimeError('requires asserts')
    test(P(sys.argv[1]).resolve())
