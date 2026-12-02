#!/usr/bin/env python3
"""Offline tests: no SSH, network requests, service starts, or DNS changes."""
import argparse
import copy
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

ROOT=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('maildeploy', ROOT/'deploy-mail.py')
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)
        self.raw=json.loads((ROOT/'inventory.example.json').read_text())
        for n in range(2,7):
            self.raw['teams'][str(n)]={r:{'hostname':m.PREFIX[r]+str(n),
                'mail':f'192.168.50.{10*n+i}/24',
                'management':f'192.168.60.{10*n+i}/24'}
                for r,i in [('relay',1),('corp',2),('ext',3)]}
        self.load(self.raw)
        m.REFERENCE=m.snapshot(1)
    def load(self,raw):
        m.INVENTORY=m.normalize_inventory(raw)
        m.ZONE=m.INVENTORY['zone']; m.DNS=m.INVENTORY['dns']['address']
    def deploy(self):
        return m.Deploy(argparse.Namespace(state=str(self.path/'state'/'credentials.json'),ssh_key=True,pdns_dir='/opt/powerdns'))
    def test_current_inventory(self):
        self.assertEqual(m.mgmt('relay',1),'192.168.60.11')
        self.assertEqual(m.mailip('corp',6),'192.168.50.62')
        self.assertEqual(m.mgmt('ext',6),'192.168.60.63')
        self.assertEqual(m.domain('ext',2),'external.team2.mail-lab.test')
    def test_render_all_teams(self):
        template='192.168.50.11 192.168.50.12 192.168.50.13 192.168.60.11 192.168.60.12 192.168.60.13 corp-mail1.mail-lab.test corp.team1.mail-lab.test external.team1.mail-lab.test webmail1.mail-lab.test 192.168.50.10 192.168.50.100 10.0.0.0/8'
        for n in range(1,7):
            expected=' '.join([*[m.mailip(r,n) for r in m.ROLES],*[m.mgmt(r,n) for r in m.ROLES],m.fqdn('corp',n),m.domain('corp',n),m.domain('ext',n),f'webmail{n}.{m.ZONE}',m.DNS,'192.168.50.100','10.0.0.0/8'])
            self.assertEqual(m.render(template,n),expected)
    def test_custom_zone_ips_and_names(self):
        raw={'schema':1,'zone':'exercise.test','dns':{'address':'192.168.8.2','reverse_dns':True},'teams':{'9':{'corp':{'hostname':'corporate9','mail':'192.168.8.3/24','management':'172.20.4.3/24'},'relay':{'mail':'192.168.8.4/24','management':'172.20.4.4/24'},'ext':{'mail':'192.168.8.5/24','management':'172.20.4.5/24'}}}}
        self.load(raw)
        self.assertEqual(m.render('corp-mail1.mail-lab.test /etc/ssl/private/corp-mail1.key 192.168.50.12 192.168.50.10 corp.team1.mail-lab.test webmail1.mail-lab.test 192.168.50.11/32',9),'corporate9.exercise.test /etc/ssl/private/corporate9.key 192.168.8.3 192.168.8.2 corp.team9.exercise.test webmail9.exercise.test 192.168.8.4/32')
    def test_bad_inventory(self):
        raw=copy.deepcopy(self.raw); raw['teams']['2']['corp']['mail']=raw['teams']['1']['corp']['mail']
        with self.assertRaisesRegex(ValueError,'Duplicate IP'): m.normalize_inventory(raw)
        raw=copy.deepcopy(self.raw); raw['teams']['1']['corp']['mail']='8.8.8.8/24'
        with self.assertRaisesRegex(ValueError,'RFC1918'): m.normalize_inventory(raw)
        raw=copy.deepcopy(self.raw); raw['teams']['1']['corp']['mail']='192.168.50.12/23'
        with self.assertRaisesRegex(ValueError,'/24'): m.normalize_inventory(raw)
    def fake_templates(self,d):
        d.templates={(r,p):'test corp-mail1.mail-lab.test\n' for r in m.ROLES for p in m.FILES[r]}
        d.templates['corp','/etc/roundcube/config.inc.php']="<?php\ninclude '/etc/roundcube/debian-db-roundcube.php';\n$config['des_key'] = '__GENERATE_AT_DEPLOY__';\n"
        d.snappy_domain='{"imap":{"host":"ext-mail1.mail-lab.test"}}'
        buf=io.BytesIO()
        with tarfile.open(fileobj=buf,mode='w:gz') as t:
            f=tarfile.TarInfo('./index.php'); f.size=5; t.addfile(f,io.BytesIO(b'<?php'))
        d.app=buf.getvalue()
    def test_template_roundtrip(self):
        d=self.deploy(); self.fake_templates(d); d.validate_templates(); path=self.path/'templates'
        d.export_templates(path)
        target=self.deploy(); target.load_templates(path)
        self.assertEqual(d.templates,target.templates); self.assertEqual(d.app,target.app)
        self.assertEqual(m.render(target.templates['corp','/etc/postfix/main.cf'],3),'test corp-mail3.mail-lab.test\n')
        with self.assertRaisesRegex(RuntimeError,'exists'): d.export_templates(path)
    def test_reject_reference_secrets(self):
        d=self.deploy(); self.fake_templates(d); d.snappy_domain='{"password":"test"}'
        with self.assertRaisesRegex(RuntimeError,'secret-like'): d.validate_templates()
        self.fake_templates(d); d.templates['corp','/etc/roundcube/config.inc.php']+="$config['db_dsnw'] = 'mysql://example';\n"
        with self.assertRaisesRegex(RuntimeError,'DB config'): d.validate_templates()
    def test_dns_provision_mock(self):
        d=self.deploy(); calls=[]
        def pdns(*args,capture=False):
            calls.append(args)
            return '' if capture else None
        d.pdns=pdns; d.provision_dns([2])
        self.assertIn(('pdnsutil','zone','create','mail-lab.test'),calls)
        self.assertIn(('pdnsutil','zone','create','50.168.192.in-addr.arpa'),calls)
        self.assertIn(('pdnsutil','rrset','replace','mail-lab.test','corp.team2.mail-lab.test','MX','300','10 mail-relay2.mail-lab.test.'),calls)
        self.assertIn(('pdnsutil','rrset','replace','mail-lab.test','ext-mail2.mail-lab.test','A','300','192.168.50.23'),calls)
        self.assertIn(('pdnsutil','rrset','replace','50.168.192.in-addr.arpa','23.50.168.192.in-addr.arpa','PTR','300','ext-mail2.mail-lab.test.'),calls)
        self.assertFalse(any('corp.team1.mail-lab.test' in ' '.join(c) for c in calls))
        self.assertFalse(any('_domainkey' in ' '.join(c) for c in calls))
        self.assertEqual(calls[-1],('pdns_control','purge'))
    def test_state_bound_to_inventory(self):
        d=self.deploy(); d.shared='example'; s=d.creds(2); self.assertEqual(s['corp_alice'],'example')
        raw=copy.deepcopy(self.raw); raw['teams']['2']['corp']['mail']='192.168.50.99/24'; self.load(raw)
        with self.assertRaisesRegex(ValueError,'different inventory'): d.state_identity(2)

if __name__=='__main__': unittest.main()
