#!/usr/bin/env python3
"""Fetch the pinned SnappyMail release and prepare a code-only template archive."""
import argparse
import hashlib
import io
from pathlib import Path, PurePosixPath
import tarfile
import tempfile
from urllib.request import urlopen

VERSION = '3.2.0'
URL = f'https://github.com/the-djmaze/snappymail/releases/download/v{VERSION}/snappymail-{VERSION}.tar.gz'
SHA256 = 'c6fd25ca7cab62a69a87537b1fcefb400ce2c47eeee43c7a4518adb2b62958e1'


def code_only(blob):
    """Copy application files, excluding top-level application data and archive metadata."""
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(blob), mode='r:gz') as source:
        members = []
        for member in source.getmembers():
            name = PurePosixPath(member.name)
            if name.is_absolute() or '..' in name.parts:
                raise ValueError(f'Unsafe archive member: {member.name}')
            if not name.parts or name.parts[0] == 'data':
                continue
            if not (member.isfile() or member.isdir()):
                raise ValueError(f'Unexpected archive member type: {member.name}')
            members.append((member, str(name)))
        if 'index.php' not in {name for _, name in members}:
            raise ValueError('Expected index.php at the root of the release archive')
        with tarfile.open(fileobj=out, mode='w:gz') as target:
            for member, name in members:
                entry = tarfile.TarInfo(name)
                entry.type = tarfile.DIRTYPE if member.isdir() else tarfile.REGTYPE
                entry.mode = member.mode & 0o777
                entry.size = member.size if member.isfile() else 0
                entry.uid = entry.gid = entry.mtime = 0
                target.addfile(entry, source.extractfile(member) if member.isfile() else None)
    return out.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--templates', type=Path, default=Path(__file__).resolve().parent / 'templates')
    parser.add_argument('--archive', type=Path, help='Use a local copy of the official release archive')
    args = parser.parse_args()
    dest = args.templates / 'snappymail-code.tar.gz'
    if dest.exists():
        parser.error(f'{dest} already exists; remove it explicitly to fetch a new copy')
    if args.archive:
        blob = args.archive.read_bytes()
    else:
        print(f'Downloading SnappyMail {VERSION} from its upstream release...', flush=True)
        with urlopen(URL, timeout=60) as response:
            blob = response.read()
    if hashlib.sha256(blob).hexdigest() != SHA256:
        raise SystemExit('SnappyMail release SHA-256 mismatch; refusing to use the archive')
    payload = code_only(blob)
    args.templates.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=args.templates, delete=False) as handle:
        temp = Path(handle.name)
        try:
            handle.write(payload)
            handle.flush()
            # Exclusive publication: do not overwrite an existing captured bundle.
            dest.hardlink_to(temp)
        finally:
            temp.unlink(missing_ok=True)
    print(f'Created {dest}')


if __name__ == '__main__':
    main()
