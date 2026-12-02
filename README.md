# CCDC Mail Range

A reusable four-host Linux lab for learning email infrastructure and DNS. It deploys two mail organizations connected by an SMTP gateway, with webmail, authenticated submission, DNS-based sender authentication, and spam filtering. The original configuration was deployed and passed automated mail-flow tests across six independent environments.

## Architecture

| Host | OS | Services | Mail/DNS IP (example) | Management IP (example) |
| --- | --- | --- | --- | --- |
| DNS / deployment controller | Alpine Linux | PowerDNS Authoritative, PowerDNS-Admin, MySQL | 192.168.50.10 | 192.168.60.10 |
| `corp-mail1` | Debian 13 | Postfix, Dovecot, OpenDKIM, Roundcube, Apache, MariaDB | 192.168.50.12 | 192.168.60.12 |
| `mail-relay1` | Debian 13 | Exim4, Rspamd, Redis | 192.168.50.11 | 192.168.60.11 |
| `ext-mail1` | Debian 13 | Exim4, Dovecot, SnappyMail, Apache, SpamAssassin | 192.168.50.13 | 192.168.60.13 |

```mermaid
flowchart LR
    C[Corporate: Postfix + Roundcube] <-->|SMTP 25| R[Gateway: Exim4 + Rspamd]
    R <-->|SMTP 25| E[External: Exim4 + SnappyMail]
    D[PowerDNS] -. DNS .-> C
    D -. DNS .-> R
    D -. DNS .-> E
```

Users send mail through authenticated SMTP submission (587) and access Maildir mailboxes through Dovecot IMAP/POP3 (993/995). Internal corporate mail stays on Postfix; cross-domain mail travels through the gateway. PowerDNS supplies A, MX, PTR, SPF, DKIM and DMARC records.

## Requirements

- Four running VMs with the addresses and hostnames in your inventory; three additional mail VMs per additional team. VM creation and networking are handled separately.
- Two reachable, non-overlapping IPv4 networks for mail and management. Automatic reverse DNS supports /24 mail networks.
- SSH root access to the Debian guests, systemd-resolved, and package repository access. The controller must reach both networks.
- Conditional DNS forwarding on each guest: route the lab zone (and reverse zone, if used) to the authoritative DNS host while retaining the usual recursive resolver for other domains.

## Deploy

On the Alpine controller, from the repository directory:

```sh
apk add python3 openssh-client sshpass bind-tools git docker docker-cli-compose
rc-update add docker default
rc-service docker start
cp inventory.example.json inventory.json
vi inventory.json
```

Set your actual DNS address, Compose path, zone, hostnames and interface CIDRs in `inventory.json`. The supplied values are examples. Configure the VM hostnames and addresses to match. For a mail NIC named `eth1`, example resolver settings on each Debian guest are:

```sh
resolvectl dns eth1 192.168.50.10
resolvectl domain eth1 '~mail-lab.test' '~50.168.192.in-addr.arpa'
resolvectl default-route eth1 no
```

Replace the interface, DNS address and zones to match your inventory; persist these settings in your network configuration.

### 1. Start DNS

For a new DNS controller (adjust `/opt/powerdns` and the DNS IP to match the inventory):

```sh
mkdir -p /opt/powerdns
cp dns/docker-compose.yml dns/init-env.py /opt/powerdns/
cd /opt/powerdns
python3 init-env.py 192.168.50.10
git clone --branch v0.6.1 --depth 1 https://github.com/PowerDNS-Admin/PowerDNS-Admin.git
docker compose pull mysql pdns
docker compose build app
docker compose up -d
```

PowerDNS-Admin listens on TCP 9191. Configure its API URL as `http://pdns:8081` and use `PDNS_API_KEY` from the generated `.env`. Skip this step if the compatible DNS stack is already running.

### 2. Provision the mail servers

Return to the repository directory and run:

```sh
python3 fetch-snappymail.py
python3 deploy-mail.py --teams 1 --dns-only
python3 deploy-mail.py --teams 1 --check-only
python3 deploy-mail.py --teams 1
```

The fetch command downloads the pinned upstream SnappyMail 3.2.0 release and checks its SHA-256 digest. The installer prompts for the shared SSH root password; use `--ssh-key` for key authentication. Mail user passwords are generated unless `MAIL_PASSWORD` is supplied in the environment. Configuration templates are included and no reference VM is required.

For a single-command DNS and mail deployment, use `python3 deploy-mail.py --teams 1 --provision-dns`. To add teams, extend the inventory and select their numbers with `--teams`.

## Access and credentials

| Interface | Example URL |
| --- | --- |
| Roundcube | `https://192.168.60.12/` |
| SnappyMail | `https://192.168.60.13/` |
| SnappyMail admin | `https://192.168.60.13/?admin` |
| Rspamd | `http://192.168.60.11:11334/` |
| PowerDNS-Admin | `http://192.168.60.10:9191/` |

Each mailbox server has `alice` and `bob` accounts. With the example zone, addresses use `@corp.team1.mail-lab.test` or `@external.team1.mail-lab.test`. Use short usernames in Roundcube and full addresses in SnappyMail.

Generated credentials and verification state are stored in `.state/credentials.json`. Open SnappyMail's admin page to initialize its admin password if necessary; retrieve it on the external host from `/var/www/snappymail/data/_data_/_default_/admin_password.txt`, then change it. TLS certificates and DKIM keys are generated per server. Browser access uses self-signed certificates.

## Verification and reuse

```sh
python3 deploy-mail.py --teams 1 --verify-only
python3 test_deploy.py
```

Deployment checks TLS, IMAP/POP3 login, SMTP AUTH, bidirectional delivery, DKIM, SPF/DMARC and GTUBE detection. It also checks HTTPS availability. Use webmail to inspect the resulting messages and their headers.

`templates/` contains the reference configurations; `manifest.json` identifies their synthetic substitution values. Edit `inventory.json` to change target addressing. To capture updated configurations, run `python3 deploy-mail.py --export-templates --reference-team 1 --templates local-export` and review the export before sharing it. Use `--templates local-export` to deploy from that capture.

Reruns reapply managed configurations, restart services and reset mail user passwords to saved values. Existing mailboxes, database contents and matching certificates/DKIM keys are retained. Use a separate `--state` file for a different environment.

**Lab use only.** Spam filtering and DMARC are non-enforcing, inter-server TLS is opportunistic, and the management network should remain private. Do not commit live inventories, credential state, private keys, raw exports or `.env` files. Upstream application software is obtained from its respective projects.
