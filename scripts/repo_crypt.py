#!/usr/bin/env python3
"""Transparent repository encryption (git clean/smudge filter).

Everything except the loader (.github/, scripts/repo_crypt.py, .gitattributes, .gitignore, README.md)
is stored in git as ciphertext. Locally and in CI (after `setup`) files are plain.

- AES-SIV (deterministic: same file -> same ciphertext, so git sees no fake changes)
- associated data = file path: a ciphertext can't be moved to another path
- plaintext padded to a size bucket: real file sizes are hidden
- key: env REPO_CRYPT_KEY (base64) or .secrets/repo_crypt.key

Commands: keygen | passgen | export-key | export-pass | setup | clean <path> | smudge <path> | audit | status
"""
import base64, os, struct, subprocess, sys
from cryptography.hazmat.primitives.ciphers.aead import AESSIV

ROOT = subprocess.run(['git', 'rev-parse', '--show-toplevel'], capture_output=True, text=True).stdout.strip() or os.getcwd()
KEYF = os.path.join(ROOT, '.secrets', 'repo_crypt.key')
PASSF = os.path.join(ROOT, '.secrets', 'artifact.pass')
MAGIC = b'RCv1\n'
OPEN = ['.github/', 'scripts/repo_crypt.py', '.gitattributes', '.gitignore', 'README.md']

def key():
    k = os.environ.get('REPO_CRYPT_KEY') or (open(KEYF).read().strip() if os.path.exists(KEYF) else '')
    if not k: sys.exit('repo_crypt: no key')
    return base64.b64decode(k)

def bucket(n):
    """padded size: powers of two from 1 KB to 1 MB, then whole MBs"""
    m, b = n + 8, 1024
    while b < m and b < 1 << 20: b *= 2
    return b if b >= m else ((m + (1 << 20) - 1) >> 20) << 20

def enc(data, path):
    if data.startswith(MAGIC): return data
    body = struct.pack('>Q', len(data)) + data
    body += b'\0' * (bucket(len(data)) - len(body))
    return MAGIC + AESSIV(key()).encrypt(body, [path.encode()])

def dec(data, path):
    if not data.startswith(MAGIC): return data
    body = AESSIV(key()).decrypt(data[len(MAGIC):], [path.encode()])
    n = struct.unpack('>Q', body[:8])[0]
    return body[8:8 + n]

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'status'
    if cmd == 'keygen':
        os.makedirs(os.path.dirname(KEYF), exist_ok=True)
        if os.path.exists(KEYF): sys.exit('key exists')
        open(KEYF, 'w').write(base64.b64encode(AESSIV.generate_key(512)).decode()); os.chmod(KEYF, 0o600); print('key created')
    elif cmd == 'passgen':
        os.makedirs(os.path.dirname(PASSF), exist_ok=True)
        open(PASSF, 'w').write(base64.urlsafe_b64encode(os.urandom(24)).decode()); os.chmod(PASSF, 0o600); print('pass created')
    elif cmd == 'export-key': sys.stdout.write(open(KEYF).read().strip())
    elif cmd == 'export-pass': sys.stdout.write(open(PASSF).read().strip())
    elif cmd == 'clean': sys.stdout.buffer.write(enc(sys.stdin.buffer.read(), sys.argv[2]))
    elif cmd == 'smudge':
        d = sys.stdin.buffer.read()
        try: sys.stdout.buffer.write(dec(d, sys.argv[2]))
        except Exception: sys.stdout.buffer.write(d)  # no/wrong key -> leave ciphertext
    elif cmd == 'setup':
        py = sys.executable
        subprocess.run(['git', 'config', 'filter.crypt.clean', f'"{py}" scripts/repo_crypt.py clean %f'], check=True)
        subprocess.run(['git', 'config', 'filter.crypt.smudge', f'"{py}" scripts/repo_crypt.py smudge %f'], check=True)
        subprocess.run(['git', 'config', 'filter.crypt.required', 'true'], check=True)
        ga = ['* filter=crypt -diff -text'] + [f'{p}{"**" if p.endswith("/") else ""} !filter !diff' for p in OPEN]
        open(os.path.join(ROOT, '.gitattributes'), 'w').write('\n'.join(ga) + '\n'); print('filters set')
    elif cmd == 'decrypt-tree':  # CI: checkout gives ciphertext; decrypt in place
        n = 0
        for f in subprocess.run(['git', 'ls-files'], capture_output=True, text=True, cwd=ROOT).stdout.split('\n'):
            p = os.path.join(ROOT, f)
            if f and os.path.isfile(p):
                d = open(p, 'rb').read()
                if d.startswith(MAGIC): open(p, 'wb').write(dec(d, f)); n += 1
        subprocess.run(['git', 'update-index', '--refresh'], capture_output=True, cwd=ROOT)
        print(f'decrypted files: {n}')
    elif cmd == 'audit':
        import re
        bad = []
        secret = re.compile(rb'(AAAA[A-Za-z0-9%]{30,}|[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}|AIza[0-9A-Za-z_-]{30,}|sk-ant-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,})')
        revs = subprocess.run(['git', 'rev-list', '--all'], capture_output=True, text=True, cwd=ROOT, check=True).stdout.split()
        seen = {}   # (blob, path) -> first commit; same blob at the same path needs one check, whole history is still covered
        for r in revs:
            out = subprocess.run(['git', 'ls-tree', '-r', '-z', r], capture_output=True, cwd=ROOT, check=True).stdout
            for line in out.split(b'\0'):
                if line:
                    meta, f = line.split(b'\t', 1); seen.setdefault((meta.split()[2], f.decode()), r)
        cat = subprocess.Popen(['git', 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=ROOT)
        for (h, f), r in seen.items():
            cat.stdin.write(h + b'\n'); cat.stdin.flush()
            head = cat.stdout.readline().split()
            if len(head) != 3: sys.exit(f'audit: cannot read {f} in {r[:7]}')
            blob = cat.stdout.read(int(head[2])); cat.stdout.read(1)
            is_open = any(f == p or (p.endswith('/') and f.startswith(p)) for p in OPEN)
            if not is_open and not blob.startswith(MAGIC): bad.append(f'{r[:7]} {f}: PLAINTEXT')
            if is_open and secret.search(blob): bad.append(f'{r[:7]} {f}: looks like a secret')
        cat.stdin.close(); cat.wait()
        print('\n'.join(bad) if bad else f'audit ok: {len(revs)} commits clean'); sys.exit(1 if bad else 0)
    else:
        print(__doc__)

if __name__ == '__main__':
    main()
