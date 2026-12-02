#!/usr/bin/env python3
"""Export and deploy a reusable CCDC mail range from the DNS controller."""
import argparse
import getpass
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

ZONE = None
DNS = None
INVENTORY = None
REFERENCE = None
ROLES = ('relay', 'corp', 'ext')
PREFIX = {'relay':'mail-relay', 'corp':'corp-mail', 'ext':'ext-mail'}
SNAPPY = '/var/www/snappymail'
SNAPPY_DATA = SNAPPY + '/data/_data_/_default_'
DOVECOT = ['/etc/dovecot/dovecot.conf'] + [f'/etc/dovecot/conf.d/{f}' for f in (
    '10-mail.conf','10-auth.conf','auth-system.conf.ext','10-master.conf',
    '10-ssl.conf','15-mailboxes.conf')]
EXIM = ['/etc/mailname','/etc/exim4/update-exim4.conf.conf','/etc/exim4/conf.d/main/000_localmacros']
FILES = {
    'corp': DOVECOT + ['/etc/mailname','/etc/postfix/main.cf','/etc/postfix/master.cf',
        '/etc/opendkim.conf','/etc/opendkim-unbound.conf','/etc/roundcube/config.inc.php',
        '/etc/roundcube/apache.conf','/etc/apache2/sites-available/webmail.conf'],
    'relay': EXIM + ['/etc/exim4/hubbed_hosts','/etc/exim4/rspamd-acl'] +
        [f'/etc/rspamd/local.d/{f}' for f in ('redis.conf','options.inc','spf.conf','dkim.conf','dmarc.conf','dkim_signing.conf')],
    'ext': EXIM + DOVECOT + ['/etc/exim4/conf.d/auth/40_local_dovecot',
        '/etc/exim4/submission-acl','/etc/exim4/spamassassin-acl','/etc/default/spamd',
        '/etc/spamassassin/local.cf','/etc/apache2/sites-available/snappymail.conf'],
}
COMMON = 'swaks dnsutils openssl libnet-ssleay-perl rsyslog curl python3 ca-certificates'
PACKAGES = {
    'relay':'exim4-daemon-heavy rspamd redis-server',
    'corp':'postfix dovecot-core dovecot-imapd dovecot-pop3d opendkim opendkim-tools apache2 libapache2-mod-php mariadb-server',
    'ext':'exim4-daemon-heavy dovecot-core dovecot-imapd dovecot-pop3d opendkim-tools spamassassin spamd spamc apache2 libapache2-mod-php php-cli php-mbstring php-xml php-curl php-zip php-intl php-gd',
}

def label(value):
    if not isinstance(value,str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',value):
        raise ValueError(f'Invalid DNS label: {value!r}')
    return value

def zone_name(value):
    if not isinstance(value,str) or len(value)>220 or len(value.split('.'))<2:
        raise ValueError(f'Invalid zone name: {value!r}')
    return '.'.join(label(x) for x in value.split('.'))

def private_ip(value):
    ip=ipaddress.IPv4Address(value)
    if not any(ip in ipaddress.IPv4Network(net) for net in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
        raise ValueError(f'Expected RFC1918 lab address: {ip}')
    return str(ip)

def interface(value):
    if not isinstance(value,str) or '/' not in value: raise ValueError('Interface address needs a CIDR prefix')
    obj=ipaddress.IPv4Interface(value)
    private_ip(obj.ip)
    if obj.network.prefixlen<31 and obj.ip in (obj.network.network_address,obj.network.broadcast_address):
        raise ValueError(f'Not a host address: {value}')
    return str(obj)

def normalize_inventory(raw):
    if not isinstance(raw,dict) or raw.get('schema')!=1: raise ValueError('Expected inventory schema 1')
    zone=zone_name(raw['zone'])
    cfg=raw['dns']
    dns={'address':private_ip(cfg['address']), 'compose_dir':str(cfg.get('compose_dir','/opt/powerdns')),
         'service':str(cfg.get('service','pdns')), 'reverse_dns':cfg.get('reverse_dns',True)}
    if not isinstance(dns['reverse_dns'],bool): raise ValueError('dns.reverse_dns must be boolean')
    if not dns['compose_dir'] or not re.fullmatch(r'[A-Za-z0-9_.-]+',dns['service']): raise ValueError('Invalid DNS Compose settings')
    teams={}; addresses={dns['address']}; names={'ns1'}
    if not isinstance(raw['teams'],dict) or not raw['teams']: raise ValueError('Inventory has no teams')
    for number,entry in raw['teams'].items():
        n=int(number)
        if n<1 or str(n)!=number: raise ValueError(f'Invalid team number {number}')
        if set(entry)!=set(ROLES): raise ValueError(f'Team {n} needs relay, corp and ext roles')
        if f'webmail{n}' in names: raise ValueError(f'Duplicate DNS name webmail{n}')
        names.add(f'webmail{n}'); teams[number]={}
        for r in ROLES:
            v=entry[r]
            name=label(v.get('hostname',PREFIX[r]+str(n)))
            if name in names: raise ValueError(f'Duplicate DNS name: {name}')
            names.add(name)
            mail=interface(v['mail']); management=interface(v['management'])
            if dns['reverse_dns'] and ipaddress.IPv4Interface(mail).network.prefixlen!=24:
                raise ValueError('Automatic reverse DNS supports /24 mail networks; set dns.reverse_dns=false for other prefixes')
            for addr in (mail,management):
                ip=addr.split('/')[0]
                if ip in addresses: raise ValueError(f'Duplicate IP: {ip}')
                addresses.add(ip)
            if ipaddress.IPv4Interface(mail).network.overlaps(ipaddress.IPv4Interface(management).network):
                raise ValueError(f'{name}: management and mail subnets overlap')
            teams[number][r]={'hostname':name,'mail':mail,'management':management}
    return {'schema':1,'zone':zone,'dns':dns,'teams':teams}

def role_data(role,n): return INVENTORY['teams'][str(n)][role]
def host(role,n): return role_data(role,n)['hostname']
def fqdn(role,n): return f'{host(role,n)}.{ZONE}'
def mailip(role,n): return role_data(role,n)['mail'].split('/')[0]
def mgmt(role,n): return role_data(role,n)['management'].split('/')[0]
def domain(role,n): return f'{"corp" if role=="corp" else "external"}.team{n}.{ZONE}'
def q(s): return shlex.quote(str(s))
def info(s): print(s,flush=True)

def snapshot(n):
    return {'schema':1,'zone':ZONE,'dns':dict(INVENTORY['dns']),
            'teams':{str(n):INVENTORY['teams'][str(n)]},'reference_team':n}

def render(s,n):
    # The manifest describes the literal values inside the exported reference.
    ref=REFERENCE
    t=ref['reference_team']; z=ref['zone']; roles=ref['teams'][str(t)]
    replacements={f'team{t}.{z}':f'team{n}.{ZONE}',
                  f'CCDC Team {t}':f'CCDC Team {n}',f'webmail{t}':f'webmail{n}',
                  f'webmail{t}.{z}':f'webmail{n}.{ZONE}',
                  z:ZONE, ref['dns']['address']:DNS}
    for r in ROLES:
        old=roles[r]['hostname']
        replacements.update({old:host(r,n),f'{old}.{z}':fqdn(r,n),
                             roles[r]['mail'].split('/')[0]:mailip(r,n),
                             roles[r]['management'].split('/')[0]:mgmt(r,n)})
    # A single pass avoids cascading IP/hostname substitutions.
    def token(k):
        if re.fullmatch(r'\d+\.\d+\.\d+\.\d+',k):
            return r'(?<![0-9.])'+re.escape(k)+r'(?![0-9])'
        return re.escape(k)+(r'(?![0-9])' if k[-1].isdigit() else '')
    pattern='|'.join(token(k) for k in sorted(replacements,key=len,reverse=True))
    return re.sub(pattern,lambda m:replacements[m.group(0)],s)

class Deploy:
    def __init__(self,args):
        self.args=args
        self.state_path=Path(args.state).expanduser().resolve()
        os.umask(0o077)
        self.state_path.parent.mkdir(parents=True,exist_ok=True)
        self.state=json.loads(self.state_path.read_text()) if self.state_path.exists() else {}
        self.env=os.environ.copy()
        self.env['SSHPASS']=os.environ.get('SSH_ROOT_PASSWORD','')
        self.use_ssh_key=args.ssh_key
        self.known=self.state_path.parent/'known_hosts'
        self.ssh=['ssh','-T','-o','StrictHostKeyChecking=accept-new','-o',f'UserKnownHostsFile={self.known}',
                  '-o','ConnectTimeout=8','-o','ServerAliveInterval=20','-o','ServerAliveCountMax=3',
                  '-o','NumberOfPasswordPrompts=1','-o','LogLevel=ERROR']
        if self.use_ssh_key:
            self.ssh+=['-o','BatchMode=yes']
        else:
            self.ssh=['sshpass','-e']+self.ssh+['-o','PreferredAuthentications=password,keyboard-interactive','-o','PubkeyAuthentication=no']
        self.shared=os.environ.get('MAIL_PASSWORD')
        self.templates={}
        self.app=None
    def save(self):
        tmp=self.state_path.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.state,indent=2)+'\n'); tmp.chmod(0o600); tmp.replace(self.state_path)
    def state_identity(self,n):
        identity={'zone':ZONE,'roles':INVENTORY['teams'][str(n)]}
        previous=self.state.get(str(n),{}).get('inventory_identity')
        if previous is not None and previous!=identity:
            raise ValueError(f'Team {n}: state belongs to a different inventory; use a new --state file')
        return identity
    def creds(self,n):
        identity=self.state_identity(n)
        s=self.state.setdefault(str(n),{})
        s['inventory_identity']=identity
        for r in ('corp','ext'):
            for u in ('alice','bob'):
                s.setdefault(f'{r}_{u}',self.shared or secrets.token_urlsafe(12))
        s.setdefault('rspamd',secrets.token_urlsafe(18)); s.setdefault('roundcube_des',secrets.token_hex(12))
        # Reject characters unsafe for chpasswd's line format.
        for key,value in s.items():
            if key in ('corp_alice','corp_bob','ext_alice','ext_bob') and any(c in value for c in ':\r\n'):
                raise ValueError(f'Invalid character in {key} password')
        self.save(); return s
    def remote(self,role,n,cmd,data=None,capture=False):
        if not self.use_ssh_key and not self.env['SSHPASS']:
            self.env['SSHPASS']=getpass.getpass('SSH root password: ')
            if not self.env['SSHPASS']: raise RuntimeError('SSH password required; use --ssh-key for key authentication')
        p=subprocess.run(self.ssh+[f'root@{mgmt(role,n)}',cmd],input=data,env=self.env,
                         stdout=subprocess.PIPE if capture else None,check=False)
        if p.returncode: raise RuntimeError(f'{host(role,n)}: remote command failed (exit {p.returncode})')
        return p.stdout if capture else None
    def shell(self,r,n,script,capture=False):
        return self.remote(r,n,'bash -se',('set -euo pipefail\n'+script+'\n').encode(),capture)
    def read(self,r,n,path): return self.remote(r,n,'cat -- '+q(path),capture=True).decode()
    def put(self,r,n,path,content,owner='root',group='root',mode='0644'):
        # Install via a temporary file, preserving other package configs.
        cmd=f'set -eu; f=$(mktemp); trap \'rm -f "$f"\' EXIT; cat > "$f"; install -D -o {q(owner)} -g {q(group)} -m {q(mode)} "$f" {q(path)}'
        self.remote(r,n,'bash -c '+q(cmd),content.encode() if isinstance(content,str) else content)
    def pdns(self,*args,capture=False):
        p=subprocess.run(['docker','compose','exec','-T',INVENTORY['dns']['service'],*args],cwd=self.args.pdns_dir,
                         stdout=subprocess.PIPE if capture else None,check=True)
        return p.stdout.decode() if capture else None
    def check_hosts(self,teams):
        info('== Preflight: host identity and interface CIDRs ==')
        for n in teams:
            for r in ROLES:
                v=role_data(r,n)
                script=f'''test "$(hostname -s)" = {q(host(r,n))}
. /etc/os-release
[ "$ID" = debian ] && [ "$VERSION_ID" = 13 ]
command -v resolvectl >/dev/null
ip -o -4 addr show | grep -Fq ' {v['mail']} '
ip -o -4 addr show | grep -Fq ' {v['management']} '
printf '%s OK\\n' "$(hostname -s)"'''
                self.shell(r,n,script)
    def check_dns(self,teams):
        info('== Preflight: authoritative DNS ==')
        if not shutil.which('dig'): raise RuntimeError('Install dig (bind-tools on Alpine)')
        self.pdns('pdnsutil','zone','check',ZONE)
        def query(owner,rr):
            return subprocess.check_output(['dig','@'+DNS,owner,rr,'+short','+time=3','+tries=1'],text=True).strip()
        for n in teams:
            for r in ROLES:
                out=query(fqdn(r,n),'A').split()
                if out!=[mailip(r,n)]: raise RuntimeError(f'Unexpected DNS A record: {fqdn(r,n)} {out}')
            for r,target in [('corp','relay'),('ext','ext')]:
                out=query(domain(r,n),'MX').split()
                if out!=['10',fqdn(target,n)+'.']: raise RuntimeError(f'Unexpected MX: {domain(r,n)} {out}')
                if query(domain(r,n),'TXT')!='"v=spf1 mx -all"': raise RuntimeError(f'Unexpected SPF for {domain(r,n)}')
                if query('_dmarc.'+domain(r,n),'TXT')!='"v=DMARC1; p=none"': raise RuntimeError(f'Unexpected DMARC for {domain(r,n)}')
            if query(f'webmail{n}.{ZONE}','A').split()!=[mgmt('corp',n)]: raise RuntimeError(f'Unexpected webmail A for Team {n}')
    def provision_dns(self,teams):
        info('== Provision PowerDNS forward and optional reverse records ==')
        serial=time.strftime('%Y%m%d')+'01'
        existing=set(line.strip().rstrip('.') for line in self.pdns('pdnsutil','zone','list-all',capture=True).splitlines())
        ns=f'ns1.{ZONE}.'
        def replace(zone,owner,rr,value):
            self.pdns('pdnsutil','rrset','replace',zone,owner,rr,'300',value)
        def ensure(zone):
            if zone not in existing:
                self.pdns('pdnsutil','zone','create',zone)
                replace(zone,zone,'SOA',f'{ns} hostmaster.{ZONE}. {serial} 3600 900 604800 300')
                existing.add(zone)
            replace(zone,zone,'NS',ns)
            self.pdns('pdnsutil','metadata','set',zone,'SOA-EDIT-API','DEFAULT')
        def reverse_zone(ip): return '.'.join(reversed(ip.split('.')[:3]))+'.in-addr.arpa'
        touched={ZONE}
        ensure(ZONE)
        replace(ZONE,'ns1.'+ZONE,'A',DNS)
        def ptr(ip,name):
            z=reverse_zone(ip)
            if z not in touched:
                ensure(z); touched.add(z)
            replace(z,ipaddress.IPv4Address(ip).reverse_pointer,'PTR',name+'.')
        for n in teams:
            for r in ROLES:
                replace(ZONE,fqdn(r,n),'A',mailip(r,n))
                if INVENTORY['dns']['reverse_dns']: ptr(mailip(r,n),fqdn(r,n))
            replace(ZONE,f'webmail{n}.{ZONE}','A',mgmt('corp',n))
            for r,target in [('corp','relay'),('ext','ext')]:
                dom=domain(r,n)
                replace(ZONE,dom,'MX','10 '+fqdn(target,n)+'.')
                replace(ZONE,dom,'TXT','"v=spf1 mx -all"')
                replace(ZONE,'_dmarc.'+dom,'TXT','"v=DMARC1; p=none"')
        if INVENTORY['dns']['reverse_dns'] and reverse_zone(DNS) in touched:
            ptr(DNS,'ns1.'+ZONE)
        for z in sorted(touched):
            self.pdns('pdnsutil','zone','increase-serial',z)
            self.pdns('pdnsutil','zone','check',z)
        self.pdns('pdns_control','rediscover')
        self.pdns('pdns_control','purge')

    def capture(self,n):
        global REFERENCE
        REFERENCE=snapshot(n)
        info(f'== Read only: capture Team {n} configuration files ==')
        for r in ROLES:
            for path in FILES[r]:
                self.templates[r,path]=self.read(r,n,path)
        # Do not carry database credentials or session keys from Team 1.
        rc=self.templates['corp','/etc/roundcube/config.inc.php']
        if 'debian-db-roundcube.php' not in rc or re.search(r'^\s*\$config\s*\[\s*[\'"]db_dsnw[\'"]\s*\]\s*=',rc,re.M):
            raise RuntimeError('Unexpected Roundcube DB config: refusing to copy reference credentials')
        rc,count=re.subn(r"(?m)^(\s*\$config\[['\"]des_key['\"]\]\s*=\s*).*?;",lambda m:m.group(1)+"'__GENERATE_AT_DEPLOY__';",rc)
        if count!=1: raise RuntimeError('Expected exactly one Roundcube des_key in reference')
        self.templates['corp','/etc/roundcube/config.inc.php']=rc
        # Capture only one domain definition, never the SnappyMail application data tree.
        self.snappy_domain=self.read('ext',n,SNAPPY_DATA+'/domains/'+domain('ext',n)+'.json')
        self.app=self.remote('ext',n,f'tar -C {q(SNAPPY)} --exclude=./data -czf - .',capture=True)
        self.validate_templates()
        info(f'Captured {len(self.templates)} configuration files and SnappyMail code ({len(self.app)//1024} KiB).')
    def validate_templates(self):
        # Source short hostnames are literal substitution tokens; require the known naming convention.
        t=REFERENCE['reference_team']
        for r in ROLES:
            if REFERENCE['teams'][str(t)][r]['hostname']!=PREFIX[r]+str(t):
                raise RuntimeError('Reference template export requires conventional role-based hostnames')
        # Reject known secret-bearing fields and data/session files on capture AND load.
        rc=self.templates['corp','/etc/roundcube/config.inc.php']
        if 'debian-db-roundcube.php' not in rc or re.search(r'^\s*\$config\s*\[\s*[\'"]db_dsnw[\'"]\s*\]\s*=',rc,re.M):
            raise RuntimeError('Unexpected Roundcube DB config: refusing to copy credentials')
        if '__GENERATE_AT_DEPLOY__' not in rc: raise RuntimeError('Roundcube template must use the generated-key placeholder')
        def guard(x):
            if isinstance(x,dict):
                for k,v in x.items():
                    if re.search(r'password|passphrase|secret|token',k,re.I) and isinstance(v,str) and v:
                        raise RuntimeError('Nonempty secret-like value in SnappyMail domain definition: '+k)
                    guard(v)
            elif isinstance(x,list):
                for v in x: guard(v)
        guard(json.loads(self.snappy_domain))
        with tarfile.open(fileobj=io.BytesIO(self.app),mode='r:gz') as t:
            names=[]
            for member in t.getmembers():
                name=member.name.removeprefix('./')
                if name.startswith('/') or '..' in Path(name).parts or name=='data' or name.startswith('data/'):
                    raise RuntimeError('Invalid SnappyMail archive path: '+name)
                if member.isdev(): raise RuntimeError('Unexpected device in SnappyMail archive')
                if member.issym() or member.islnk():
                    if member.linkname.startswith('/') or '..' in Path(member.linkname).parts:
                        raise RuntimeError('Unsafe SnappyMail archive link: '+name)
                names.append(name)
            if 'index.php' not in names: raise RuntimeError('SnappyMail archive is missing index.php')
    def export_templates(self,path):
        dest=Path(path).expanduser().resolve()
        if dest.exists(): raise RuntimeError(f'Template destination exists: {dest}; choose a new directory')
        dest.parent.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='.mail-export-',dir=dest.parent) as staging:
            root=Path(staging)/'templates'; root.mkdir(mode=0o700)
            (root/'manifest.json').write_text(json.dumps(REFERENCE,indent=2)+'\n')
            for (r,file),content in self.templates.items():
                target=root/r/file.lstrip('/'); target.parent.mkdir(parents=True,exist_ok=True); target.write_text(content)
            (root/'snappymail-domain.json').write_text(self.snappy_domain)
            (root/'snappymail-code.tar.gz').write_bytes(self.app)
            root.rename(dest)
        info(f'Exported reusable configuration bundle: {dest}')
    def load_templates(self,path):
        global REFERENCE
        root=Path(path).expanduser().resolve()
        raw=json.loads((root/'manifest.json').read_text())
        refnum=int(raw['reference_team']); REFERENCE=normalize_inventory(raw)
        if str(refnum) not in REFERENCE['teams']: raise ValueError('Reference team missing in manifest')
        REFERENCE['reference_team']=refnum
        for r in ROLES:
            for file in FILES[r]: self.templates[r,file]=(root/r/file.lstrip('/')).read_text()
        self.snappy_domain=(root/'snappymail-domain.json').read_text()
        archive=root/'snappymail-code.tar.gz'
        if not archive.is_file():
            raise RuntimeError(f'Missing {archive}; run python3 fetch-snappymail.py --templates {root}')
        self.app=archive.read_bytes()
        self.validate_templates()
        info(f'Loaded {len(self.templates)} local template files from {root}; no source VM needed.')
    def expect_resolver(self,r,n,owner,rr,expected):
        # systemd-resolved throttles /etc/hosts re-reads to once per two seconds.
        # Wait for convergence instead of treating a stale self-lookup as a DNS failure.
        for attempt in range(5):
            actual=self.shell(r,n,f'dig {q(owner)} {q(rr)} +short +time=3 +tries=1',capture=True).decode().strip()
            if actual==expected: return
            if attempt<4:
                info(f'{host(r,n)}: waiting for {owner} {rr} to resolve to {expected} (got {actual!r})')
                time.sleep(2.1)
                self.shell(r,n,'resolvectl flush-caches')
        raise RuntimeError(f'{host(r,n)}: resolver returned {actual!r} for {owner} {rr}; expected {expected}. Check /etc/hosts and resolvectl status.')
    def install(self,r,n):
        info(f'== {host(r,n)}: packages, hostname and users ==')
        # /etc/hosts: only replace entries for this host, keep unrelated mappings.
        hscript=f'''python3 - <<'PYHOST'
from pathlib import Path
p=Path('/etc/hosts')
short={host(r,n)!r}
fq={fqdn(r,n)!r}
lines=[]
for line in p.read_text().splitlines():
    fields=line.split('#',1)[0].split()
    if len(fields)>1 and (short in fields[1:] or fq in fields[1:]):
        aliases=[a for a in fields[1:] if a not in (short,fq)]
        if aliases: lines.append(fields[0]+' '+ ' '.join(aliases))
    else: lines.append(line)
lines.append({(mailip(r,n)+' '+fqdn(r,n)+' '+host(r,n))!r})
updated='\\n'.join(lines)+'\\n'
if p.read_text()!=updated:
    p.write_text(updated)
PYHOST
resolvectl flush-caches
'''
        # Python installed before rewriting hosts; network config remains untouched.
        preseed=''
        if r=='corp':
            preseed=f'''printf '%s\\n' 'postfix postfix/main_mailer_type select Internet Site' 'postfix postfix/mailname string {domain(r,n)}' | debconf-set-selections
'''
        self.shell(r,n,f'''export DEBIAN_FRONTEND=noninteractive
apt-get update
{preseed}apt-get -y -o Dpkg::Options::=--force-confold install {COMMON} {PACKAGES[r]}
{hscript}
getent ahostsv4 {fqdn(r,n)} | grep -Fq {mailip(r,n)}
''')
        for target in ROLES:
            self.expect_resolver(r,n,fqdn(target,n),'A',mailip(target,n))
        for org,target in [('corp','relay'),('ext','ext')]:
            self.expect_resolver(r,n,domain(org,n),'MX','10 '+fqdn(target,n)+'.')
        if r=='corp':
            # Fresh dbconfig-common installation, never clone the database.
            self.shell(r,n,'''export DEBIAN_FRONTEND=noninteractive
systemctl enable --now mariadb apache2
printf '%s\\n' 'roundcube-core roundcube/dbconfig-install boolean true' 'roundcube-core roundcube/database-type select mysql' 'roundcube-core roundcube/mysql/method select Unix socket' 'roundcube-core roundcube/reconfigure-webserver multiselect apache2' | debconf-set-selections
apt-get -y -o Dpkg::Options::=--force-confold install roundcube-mysql roundcube roundcube-plugins
mariadb roundcube -N -e 'SHOW TABLES' | grep -Fxq users
''')
        if r!='relay':
            s=self.creds(n)
            self.shell(r,n,'\n'.join(f'id {u} >/dev/null 2>&1 || adduser --disabled-password --gecos "" {u}' for u in ('alice','bob'))+'\n'+
                       'printf "%s\\n" '+q('alice:'+s[f'{r}_alice'])+' '+q('bob:'+s[f'{r}_bob'])+' | chpasswd\n')
    def configure(self,r,n):
        info(f'== {host(r,n)}: render configuration ==')
        s=self.creds(n)
        for path in FILES[r]:
            val=self.templates[r,path]
            if r=='corp' and path.endswith('/15-mailboxes.conf'):
                val=self.templates['ext',path] # auto-subscribe standard folders on both servers
            val=render(val,n)
            if path=='/etc/roundcube/config.inc.php':
                val,count=re.subn(r"(?m)^(\s*\$config\[['\"]des_key['\"]\]\s*=\s*).*?;",lambda m:m.group(1)+"'"+s['roundcube_des']+"';",val)
                if count!=1: raise RuntimeError('Expected exactly one Roundcube des_key')
                self.put(r,n,path,val,group='www-data',mode='0640')
            elif path=='/etc/opendkim.conf': self.put(r,n,path,val,group='opendkim',mode='0640')
            else: self.put(r,n,path,val)
        if r=='relay':
            hashout=self.shell(r,n,'rspamadm pw -q -p '+q(s['rspamd']),capture=True).decode().strip().splitlines()
            hashed=next((x.strip() for x in reversed(hashout) if x.strip().startswith('$')),None)
            if not hashed: raise RuntimeError('rspamadm did not return a password hash')
            self.put(r,n,'/etc/rspamd/local.d/worker-controller.inc',
                     f'bind_socket = "127.0.0.1:11334";\nbind_socket = "{mgmt(r,n)}:11334";\npassword = "{hashed}";\n',group='_rspamd',mode='0640')
            self.put(r,n,'/etc/rspamd/local.d/dkim_signing.conf','enabled = false;\n')
            self.shell(r,n,'''redis-cli ping | grep -Fxq PONG
rspamadm configtest
systemctl enable --now redis-server rspamd
systemctl restart rspamd
update-exim4.conf --check
update-exim4.conf
systemctl restart exim4
for svc in exim4 rspamd redis-server; do systemctl is-active "$svc"; done
exim4 -bt bob@'''+domain('corp',n)+'\nexim4 -bt bob@'+domain('ext',n))
            return
        name=host(r,n); cert=f'/etc/ssl/certs/{name}.crt'; key=f'/etc/ssl/private/{name}.key'
        san=f'DNS:{fqdn(r,n)},IP:{mailip(r,n)},IP:{mgmt(r,n)}'+(f',DNS:webmail{n}.{ZONE}' if r=='corp' else '')
        self.shell(r,n,f'''if [ ! -s {q(cert)} ] || [ ! -s {q(key)} ]; then
    openssl req -x509 -newkey rsa:2048 -noenc -days 365 -keyout {q(key)} -out {q(cert)} -subj {q('/CN='+fqdn(r,n))} -addext {q('subjectAltName='+san)}
fi
chmod 600 {q(key)}
openssl x509 -in {q(cert)} -noout -checkhost {q(fqdn(r,n))} | grep -q 'does match'
openssl x509 -in {q(cert)} -noout -checkip {q(mailip(r,n))} | grep -q 'does match'
openssl x509 -in {q(cert)} -noout -checkip {q(mgmt(r,n))} | grep -q 'does match'
openssl x509 -in {q(cert)} -noout -checkend 0
install -m 0644 {q(cert)} /usr/local/share/ca-certificates/ccdc-{name}.crt
update-ca-certificates
''')
        if r=='corp':
            self.shell(r,n,f'''install -d -o opendkim -g opendkim -m 0700 /etc/dkimkeys
if [ ! -s /etc/dkimkeys/mail.private ]; then
    runuser -u opendkim -- opendkim-genkey -b 2048 -D /etc/dkimkeys -d {domain(r,n)} -s mail
fi
chown opendkim:opendkim /etc/dkimkeys/mail.private
chmod 600 /etc/dkimkeys/mail.private
test -s /etc/dkimkeys/mail.txt
''')
        else:
            self.shell(r,n,f'''install -o root -g Debian-exim -m 0640 {q(key)} /etc/exim4/exim.key
install -o root -g Debian-exim -m 0644 {q(cert)} /etc/exim4/exim.crt
install -d -o root -g Debian-exim -m 0750 /etc/exim4/dkim
if [ ! -s /etc/exim4/dkim/mail.private ]; then
    opendkim-genkey -b 2048 -D /etc/exim4/dkim -d {domain(r,n)} -s mail
fi
chown root:Debian-exim /etc/exim4/dkim/mail.private
chmod 640 /etc/exim4/dkim/mail.private
test -s /etc/exim4/dkim/mail.txt
''')
        self.publish(r,n)
        self.shell(r,n,'''doveconf -n >/dev/null
systemctl enable --now dovecot
systemctl restart dovecot
''')
        if r=='corp':
            self.shell(r,n,f'''opendkim -n
systemctl enable --now opendkim
systemctl restart opendkim
opendkim-testkey -d {domain(r,n)} -s mail -k /etc/dkimkeys/mail.private -vvv
if [ -f /var/spool/postfix/etc/resolv.conf ] && [ ! -L /var/spool/postfix/etc/resolv.conf ]; then
    chown root:root /var/spool/postfix/etc/resolv.conf
    chmod 644 /var/spool/postfix/etc/resolv.conf
fi
postfix check
systemctl restart postfix
if [ -f /var/spool/postfix/etc/resolv.conf ] && [ ! -L /var/spool/postfix/etc/resolv.conf ]; then
    chown root:root /var/spool/postfix/etc/resolv.conf
    chmod 644 /var/spool/postfix/etc/resolv.conf
fi
php -l /etc/roundcube/config.inc.php
a2enmod ssl rewrite
a2enconf roundcube
a2ensite webmail.conf
a2dissite 000-default.conf
apache2ctl configtest
systemctl restart apache2
for svc in postfix dovecot opendkim apache2 mariadb; do systemctl is-active "$svc"; done
curl -fsS --max-time 20 --cacert {q(cert)} https://{mgmt(r,n)}/ >/dev/null
''')
        else:
            self.shell(r,n,'''spamassassin --lint
systemctl enable --now spamd
systemctl restart spamd
update-exim4.conf --check
update-exim4.conf
systemctl restart exim4
for svc in exim4 dovecot spamd; do systemctl is-active "$svc"; done
''')
            self.snappy(n)
    def publish(self,r,n):
        path='/etc/dkimkeys/mail.txt' if r=='corp' else '/etc/exim4/dkim/mail.txt'
        raw=self.read(r,n,path)
        val=''.join(re.findall(r'"([^"\n]*)"',raw))
        if not val.startswith('v=DKIM1;') or not re.search(r'p=[A-Za-z0-9+/=]{200,}',val):
            raise RuntimeError('Invalid DKIM public key text')
        txt=' '.join('"'+val[i:i+200]+'"' for i in range(0,len(val),200))
        owner=f'mail._domainkey.{domain(r,n)}'
        self.pdns('pdnsutil','rrset','replace',ZONE,owner,'TXT','300',txt)
        self.pdns('pdnsutil','zone','increase-serial',ZONE)
        self.pdns('pdns_control','purge',owner+'$')
        # Clear local caches; verify content as a single concatenated TXT RR.
        self.shell(r,n,'resolvectl flush-caches')
        actual=self.shell(r,n,f'dig @{DNS} {owner} TXT +short',capture=True).decode()
        if ''.join(re.findall(r'"([^"\n]*)"',actual))!=val:
            raise RuntimeError(f'Published DKIM record mismatch: {owner}')
        info(f'Published {owner}')
    def snappy(self,n):
        r='ext'; s=self.creds(n)
        info(f'== {host(r,n)}: SnappyMail ==')
        self.shell(r,n,f'install -d -m 0755 {SNAPPY}')
        # Only app code from reference, no session/data directory contents.
        self.remote(r,n,f'tar -xzf - --no-same-owner -C {q(SNAPPY)}',self.app)
        self.shell(r,n,f'''install -d -o www-data -g www-data -m 0750 {SNAPPY}/data
install -d -o www-data -g www-data -m 0750 {SNAPPY_DATA}/domains
''')
        self.put(r,n,SNAPPY_DATA+'/domains/'+domain(r,n)+'.json',render(self.snappy_domain,n),owner='www-data',group='www-data',mode='0640')
        self.shell(r,n,f'''chown -R www-data:www-data {SNAPPY}/data
a2enmod ssl rewrite
a2ensite snappymail.conf
a2dissite 000-default.conf
apache2ctl configtest
systemctl restart apache2
curl -fsSL --max-time 30 --cacert /etc/ssl/certs/{host(r,n)}.crt 'https://{mgmt(r,n)}/?admin' >/dev/null
''')
        admin=self.remote(r,n,f'test ! -f {SNAPPY_DATA}/admin_password.txt || cat {SNAPPY_DATA}/admin_password.txt',capture=True).decode().strip()
        if admin: s['snappymail_initial_admin']=admin; self.save()
        else: info(f'SnappyMail admin password: open /?admin and read {SNAPPY_DATA}/admin_password.txt if not yet initialized; existing changed password is retained.')
    def test(self,n):
        info(f'== Team {n}: authenticated SMTP, IMAP mailbox delivery, DKIM and filters ==')
        s=self.creds(n); s['verified']=False; self.save(); stamp=secrets.token_hex(6)
        for r in ('corp','ext'):
            # Python's IMAP/POP clients use the local system CA store and verify the host.
            self.shell(r,n,f'''python3 - <<'PYMAIL'
import imaplib, poplib, ssl
ctx=ssl.create_default_context()
with imaplib.IMAP4_SSL({fqdn(r,n)!r}, 993, ssl_context=ctx, timeout=15) as conn:
    conn.login('bob', {s[f'{r}_bob']!r})
    status, _ = conn.select('INBOX', readonly=True)
    assert status == 'OK'
pop=poplib.POP3_SSL({fqdn(r,n)!r}, 995, timeout=15, context=ctx)
pop.user('bob'); pop.pass_({s[f'{r}_bob']!r}); pop.stat(); pop.quit()
PYMAIL
''')
            other='ext' if r=='corp' else 'corp'
            sender=f'alice@{domain(r,n)}'; recipient=f'bob@{domain(other,n)}'
            subject=f'CCDC-DEPLOY-{n}-{r}-{stamp}'
            gtube='XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X'
            body=gtube if r=='corp' else 'Automated normal email delivery and authentication test.'
            cmd=['swaks','--server',fqdn(r,n),'--port','587','--tls','--tls-verify','--auth','LOGIN',
                 '--auth-user','alice','--auth-password',s[f'{r}_alice'],'--auth-hide-password','--from',sender,'--to',recipient,'--header','Subject: '+subject,'--body',body,'--timeout','60']
            result=self.shell(r,n,' '.join(q(x) for x in cmd),capture=True).decode()
            if '235 ' not in result or not re.search(r'250 .*?(queued as|id=)',result,re.I):
                raise RuntimeError(f'Submission failed on {r} (check mail log)')
            for _ in range(30):
                out=self.shell(other,n,f'doveadm search -u bob mailbox INBOX HEADER Subject {q(subject)}',capture=True).decode().strip()
                if out: break
                time.sleep(3)
            else: raise RuntimeError(f'{subject}: not delivered in 90 seconds; inspect MTA queues/logs')
            hdr=self.shell(other,n,f'doveadm fetch -u bob hdr mailbox INBOX HEADER Subject {q(subject)}',capture=True).decode()
            checks=['DKIM-Signature:', 'X-Rspamd-Score:', 'X-SpamAssassin-Score:']
            checks += ['GTUBE','DKIM_VALID','X-SpamAssassin-Status: Yes','X-Rspamd-Action: reject'] if r=='corp' else ['R_SPF_ALLOW','R_DKIM_ALLOW','DMARC_POLICY_ALLOW']
            missing=[x for x in checks if x not in hdr]
            if missing: raise RuntimeError(f'{subject}: delivered but missing {missing}; inspect received headers')
            info(f'PASS {sender} -> {recipient}: delivered, DKIM header and filtering evidence present')
        self.state[str(n)]['verified']=True; self.save()

def main():
    global INVENTORY,ZONE,DNS
    p=argparse.ArgumentParser(description=__doc__)
    here=Path(__file__).resolve().parent
    p.add_argument('--inventory',default=str(here/'inventory.json'))
    p.add_argument('--templates',default=str(here/'templates'))
    p.add_argument('--teams',nargs='+',type=int,help='Target teams listed in inventory')
    p.add_argument('--reference-team',type=int,default=1,help='Source for --export-templates only')
    p.add_argument('--pdns-dir',help='Override inventory dns.compose_dir')
    p.add_argument('--state',help='Root-only state file (default: .state/credentials.json next to inventory)')
    p.add_argument('--ssh-key',action='store_true',help='Use existing SSH key/agent instead of password authentication')
    modes=p.add_mutually_exclusive_group()
    modes.add_argument('--export-templates',action='store_true',help='Read a working reference and persist the template directory; no remote writes')
    modes.add_argument('--check-only',action='store_true',help='Check target identities, DNS and local templates; no remote writes')
    modes.add_argument('--verify-only',action='store_true',help='Run delivery tests using saved credentials, no reconfiguration')
    modes.add_argument('--dns-only',action='store_true',help='Provision DNS for selected teams without contacting mail VMs')
    p.add_argument('--provision-dns',action='store_true',help='Create/update managed DNS records before deployment (except DKIM, generated per host)')
    a=p.parse_args()
    if a.provision_dns and (a.export_templates or a.check_only or a.verify_only or a.dns_only): p.error('--provision-dns is only for deployment; use --dns-only separately')
    if not a.export_templates and not a.teams: p.error('--teams is required except with --export-templates')
    if a.export_templates and a.teams: p.error('use --reference-team with --export-templates, not --teams')
    try:
        INVENTORY=normalize_inventory(json.loads(Path(a.inventory).read_text()))
        ZONE=INVENTORY['zone']; DNS=INVENTORY['dns']['address']
        a.pdns_dir=a.pdns_dir or INVENTORY['dns']['compose_dir']
        a.state=a.state or str(Path(a.inventory).expanduser().resolve().parent/'.state'/'credentials.json')
        teams=list(dict.fromkeys(a.teams or []))
        for n in ([a.reference_team] if a.export_templates else teams):
            if str(n) not in INVENTORY['teams']: raise ValueError(f'Team {n} not in inventory')
        d=Deploy(a)
        if a.export_templates:
            if Path(a.templates).exists(): raise RuntimeError('Template destination exists; choose a new directory')
            d.check_hosts([a.reference_team]); d.capture(a.reference_team); d.export_templates(a.templates)
            return
        if a.dns_only:
            d.provision_dns(teams); d.check_dns(teams); return
        if not a.verify_only: d.load_templates(a.templates)
        for n in teams: d.state_identity(n)
        d.check_hosts(teams)
        if a.provision_dns: d.provision_dns(teams)
        d.check_dns(teams)
        if a.verify_only:
            for n in teams:
                required={'corp_alice','corp_bob','ext_alice','ext_bob'}
                if not required.issubset(d.state.get(str(n),{})): raise RuntimeError(f'No complete saved credentials for Team {n}')
                d.test(n)
            return
        if a.check_only:
            info('Preflight successful; no remote changes made.'); return
        for n in teams:
            d.creds(n)
            # Install all three first so package failures cannot leave a partially rewritten stack.
            for r in ROLES: d.install(r,n)
            for r in ROLES: d.configure(r,n)
            for r in ROLES: d.shell(r,n,'resolvectl flush-caches')
            d.test(n)
            info(f'TEAM {n} COMPLETE')
        info(f'Credentials and verification state: {d.state_path}')
    except (RuntimeError, subprocess.CalledProcessError, OSError, ValueError, KeyError, TypeError, tarfile.TarError) as e:
        print(f'FAILED: {e}',file=sys.stderr); print('Stopped. Inspect the indicated host, correct the problem, then rerun the same team. Saved credentials and keys are retained.',file=sys.stderr); sys.exit(1)

if __name__=='__main__': main()
