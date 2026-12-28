import os,sys
isolated=False
if os.environ.get("ISOLATED_NFT")=="1":
    previous=os.readlink("/proc/self/ns/net")
    uid,gid=os.getuid(),os.getgid()
    os.unshare(os.CLONE_NEWUSER|os.CLONE_NEWNET)
    from pathlib import Path
    Path('/proc/self/setgroups').write_text('deny')
    Path('/proc/self/uid_map').write_text(f'0 {uid} 1')
    Path('/proc/self/gid_map').write_text(f'0 {gid} 1')
    isolated=previous!=os.readlink("/proc/self/ns/net")

import unittest,json,os,tempfile,sys,subprocess
from pathlib import Path
src=Path('src/backend/agent.ts').read_text().split('String.raw`')[1].rsplit('`;',1)[0]
ns={'__name__':'test'}
exec(src,ns)
class AgentTest(unittest.TestCase):
 def test_isolation(self):
    for s in ['table inet demo {}\nflush ruleset','table inet demo { } ; table ip test { }','table inet demo { include "/tmp/file" }','table inet demo { }\n#test\ntable inet demo {}','table inet demo { " }','table inet demo { \\\n }','table inet demo { } ; include "/tmp/*" # }']:
        with self.assertRaises(ValueError):ns['validate'](s,'inet','demo')
    self.assertTrue(ns['protected']('ip','nat'))
    self.assertTrue(ns['protected']('inet','docker-bridges'))
 @unittest.skipUnless(isolated,'requires private network namespace')
 def test_real_nft(self):
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)
        ns.update(base=path,history=path/'history',pending=path/'pending.json')
        original=ns['run']
        timers=[]
        def run(*cmd,**kw):
            if cmd[0]=='systemd-run':
                timers.append(cmd[-2:]);return
            return original(*cmd,**kw)
        ns['run']=run
        main=ns['main']
        q=dict(name='demo',family='inet')
        run('nft','-f','-',data='table inet demo {\nchain input {\ntype filter hook input priority 0; policy accept;\ntcp dport 80 counter accept\n}\n}\ntable inet unrelated {}\n')
        before=main(dict(q,op='read'))
        self.assertEqual(main(dict(op='list'))['snapshots']['inet demo'],before)
        change=dict(q,op='apply',revision=before['revision'],text=before['text'].replace('80','443'))
        with self.assertRaises(ValueError):main(dict(change,text='table inet demo { invalid }'))
        with self.assertRaises(ValueError):main(dict(change,revision='old'))
        self.assertFalse(timers)
        def timeout():
            code,token=timers[-1]
            subprocess.run([sys.executable,'-I','-c',code.replace('/run/termix-firewall',d),token],check=True)
        for action in ('timeout','undo','keep'):
            result=main(change)
            self.assertIn('443',ns['read']('inet','demo'))
            if action!='timeout':main(dict(q,op=action,id=result['id']))
            timeout()
            self.assertIn('443' if action=='keep' else '80',ns['read']('inet','demo'))
            self.assertIn(['inet','unrelated'],ns['tables']())
        self.assertEqual(len(main(dict(q,op='read'))['backups']),3)
        config=path/'example.nft'
        config.write_text(ns['read']('inet','demo'))
        ns['config']=lambda f,t:(str(config),ns['digest'](config.read_text()))
        revision=main(dict(q,op='read'))['revision']
        trial=main(dict(change,persist=True,text=before['text'],revision=revision))
        self.assertIn('443',config.read_text())
        main(dict(q,op='keep',id=trial['id']))
        self.assertIn('80',config.read_text())
        run('nft','-c','-f',str(config))
        timeout()
        self.assertIn('80',ns['read']('inet','demo'))
if __name__=='__main__':unittest.main()
