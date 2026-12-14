"""Run from the repository root in a disposable Linux network namespace."""
import re, http.client, os, sys, subprocess, time, json, socket, runpy, threading, ast, tempfile
from pathlib import Path as P
from unittest.mock import patch

assert os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino
sys.path[:0] = [str(P('recovery').resolve()), str(P('limit').resolve())]
import firewall as fw

def cmd(*args):
    return subprocess.check_output(args, text=True, timeout=10)


def test(tmp):
    fw.STORE = tmp/'store'
    fw.BOOT = tmp/'ready'
    rules = json.loads(P('fixture.json').read_text())
    fw.apply(rules)
    fw.verify(rules)
    fw.main('arm')
    fw.main('save')
    assert len(fw.history()) == 1
    for k in fw.FAMILIES:
        cmd(k, '-F')
        cmd(k, '-P', 'INPUT', 'ACCEPT')
    fw.restore()
    assert fw.capture() == rules
    print('PASS production fixture restore IPv4/IPv6')
    for k in fw.FAMILIES:
        cmd(k, '-I', 'INPUT', '-i','lo','-j','ACCEPT')
        cmd(k, '-P','FORWARD','ACCEPT')
        cmd(k, '-I','INPUT','-p','udp','--dport','31234','-j','DROP')
    cmd('iptables','-t','nat','-N','KEEP')
    cmd('iptables','-t','nat','-A','POSTROUTING','-j','KEEP')
    for port in range(15001,15007):
        cmd('iptables','-A','INPUT','-p','tcp','--dport',str(port),'-j','DROP')
        fw.main('save')
    assert len(fw.history()) == 5
    saved = fw.capture()
    cmd('iptables','-t','nat','-F')
    cmd('ip6tables','-F')
    fw.BOOT.unlink()
    with patch.object(fw,'run_state',return_value='initializing'):
        fw.main('boot')
    assert saved == fw.capture()
    newest = fw.history()[0]
    original = newest.read_bytes()
    newest.write_bytes(b'broken')
    try:
        fw.restore()
        raise AssertionError('damaged snapshot used')
    except ValueError:
        assert saved == fw.capture()
    newest.write_bytes(original)
    cmd('iptables','-I','INPUT','-p','tcp','--dport','31001','-j','DROP')
    before=fw.capture()
    with patch.object(fw,'verify',side_effect=RuntimeError('injected readback failure')):
        try:
            fw.restore()
            raise AssertionError('rollback did not run')
        except RuntimeError as err:
            assert 'injected' in str(err)
    assert fw.capture()==before
    fw.restore()
    assert fw.capture()==saved
    print('PASS injected recovery failure rolled back')
    print('PASS manual TCP/UDP, NAT, policy, five snapshots, corrupt rejection')
    cmd('ip','link','set','lo','up')
    base = tmp/'limit'
    (base/'data').mkdir(parents=True)
    (base/'panel_port').write_text('51100')
    (base/'server_ip').write_text('127.0.0.1')
    tenants = [dict(id='demo'+str(p),panel_port=p,path='test'+str(p),retired_up=24,retired_down=91)
               for p in (41101,41102)]
    (base/'data/tenants.json').write_text(json.dumps({'tenants':tenants}))
    def module(name):
        path = P('limit')/name
        ns = dict(__file__=str(path.resolve()), __name__=name.split('.')[0])
        code = path.read_text().replace('/opt/limit', str(base))
        with patch.object(threading.Thread,'start'):
            exec(compile(code, str(path), 'exec'), ns)
        return ns
    helper = module('limit-helper.py')
    app = module('app.py')
    def call(**req):
        assert req['op']=='iptables_redir'
        rc,out,err=helper['handle'](req)
        return dict(ok=not rc, out=out, err=err)
    app['_priv_reply'] = call
    (base/'xray').mkdir()
    (base/'xray/.applied.sig').write_text(app['_sig'](app['load_tenants']()))
    app['_recover_runtime']()
    def check():
        with socket.socket() as server:
            server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            server.bind(('127.0.0.1',51100))
            server.listen()
            server.settimeout(2)
            for port in (41101,41102):
                with socket.create_connection(('127.0.0.1',port),timeout=2) as c:
                    conn,_=server.accept()
                    conn.sendall(b'hive')
                    assert c.recv(4)==b'hive'
                    conn.close()
    check()
    assert fw.capture()==saved
    cmd('iptables','-t','nat','-F','LIMITREDIR')
    cmd('iptables','-t','nat','-F','LIMITREDIROUT')
    app['_next_check']=1
    app['_recover_runtime']()
    check()
    app['_next_check']=1
    app['_recover_runtime']()
    nat=cmd('iptables-save','-t','nat')
    assert nat.count('-j REDIRECT')==4 and nat.count('-j LIMITREDIR\n')==1
    (base/'.paused').write_text('1')
    helper['_iptables_redir'](0, [])
    app['_next_check']=0
    app['_recover_runtime']()
    assert '-j LIMITREDIR' not in cmd('iptables-save','-t','nat')
    assert fw.capture()==saved
    assert json.loads((base/'data/tenants.json').read_text())['tenants']==tenants
    # Exercise the real main-panel switch functions with an isolated service manager.
    code = P('app.py').read_text().replace('/opt/limit',str(base)).replace(
        '/run/hive-limit-switch.lock', str(tmp/'switch.lock'))
    methods = ast.parse(code)
    methods.body = [m for m in methods.body if isinstance(m,ast.FunctionDef)
                    and m.name in ('_switch_limit','_pause_limit')]
    enabled={'limit-xray@alpha.service','limit-hysteria@beta.service'}
    live={'limit-viewer.service','limit-hysteria@beta.service'}
    fail=False
    def ctl(action,*args):
        if action=='list-unit-files':
            return '\n'.join(enabled)
        if action=='list-units':
            return '\n'.join(live)
        if action=='show':
            if 'ActiveState' in args:
                return 'active' if args[-1] in live else 'inactive'
            return 'enabled' if args[-1] in enabled else 'disabled'
        if action=='disable':
            live.difference_update(args)
            enabled.difference_update(args)
        if action=='enable':
            enabled.add(args[-1]+'.service')
        if action=='restart':
            if fail:
                raise RuntimeError('injected restart failure')
            live.add(args[-1]+'.service')
            app['_next_check']=0
            app['_recover_runtime']()
        if action in ('is-active','is-enabled'):
            assert args[-1]+'.service' in (live if action=='is-active' else enabled)
    class Clear:
        def run(self,argv,**kwargs):
            assert argv[-1]=='clear'
            helper['_iptables_redir'](0, [])
    env=dict(os=os, re=re, time=time, subprocess=Clear(), _limit_ctl=ctl,
             _limit_on=lambda: 'limit-viewer.service' in live,
             LIMIT_PAUSED_FILE=str(base/'.paused'))
    exec(compile(methods,'app.py','exec'),env)
    switch=env['_switch_limit']
    switch(False)
    assert not enabled and not live and (base/'.paused').exists()
    switch(True)
    check()
    from werkzeug.serving import make_server
    web=make_server('127.0.0.1',51100,app['app'])
    thread=threading.Thread(target=web.serve_forever,daemon=True)
    thread.start()
    try:
        for port in (41101,41102):
            for path,status in [('test'+str(port),200), ('wrong',404)]:
                client=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
                client.request('GET','/'+path+'/login')
                response=client.getresponse()
                assert response.status==status,response.status
                response.read()
                client.close()
    finally:
        web.shutdown()
        web.server_close()
    switch(False)
    fail=True
    try:
        switch(True)
        raise AssertionError('failed start accepted')
    except RuntimeError as err:
        assert 'injected' in str(err)
    assert not enabled and not live and (base/'.paused').exists()
    assert saved == fw.capture()
    print('PASS mocked service manager: pause/resume, failed start fallback, real HTTP 200/404 x2')
    print('PASS cold Limit with matching signature, TCP x2, repair, idempotence, pause, quotas, unrelated NAT')


with tempfile.TemporaryDirectory() as d:
    test(P(d))
