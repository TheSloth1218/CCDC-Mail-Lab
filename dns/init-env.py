#!/usr/bin/env python3
"""Create a fresh, root-readable .env for the optional source-build DNS stack."""
import argparse
import ipaddress
import os
from pathlib import Path
import secrets
import string

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('address',type=ipaddress.IPv4Address,help='DNS server private IPv4 address')
args=parser.parse_args()
# bcrypt's final base64 character has only two significant bits.
alphabet='./'+string.ascii_uppercase+string.ascii_lowercase+string.digits
salt='$2b$12$'+''.join(secrets.choice(alphabet) for _ in range(21))+secrets.choice('.Oeu')
values={'PDNS_BIND_IP':str(args.address),'PDA_SECRET_KEY':secrets.token_hex(32),'PDA_SALT':"'"+salt+"'",'PDA_DB_PASSWORD':secrets.token_hex(24),'MYSQL_ROOT_PASSWORD':secrets.token_hex(24),'PDNS_API_KEY':secrets.token_hex(32)}
os.umask(0o077)
path=Path('.env')
with path.open('x') as f:
    f.writelines(f'{key}={value}\n' for key,value in values.items())
print('Created .env with new credentials; keep it private.')
