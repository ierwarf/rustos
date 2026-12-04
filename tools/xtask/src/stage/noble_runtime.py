#!/usr/bin/env python3
"""Provision the locked Noble runtime from authenticated Ubuntu archives; never run package scripts."""
import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
LOCK = json.loads((HERE / 'noble/lock.json').read_text())
BASE = 'https://snapshot.ubuntu.com/ubuntu/20261110T000000Z/'
FINGERPRINT = 'F6ECB3762474EDA9D21B7022871920D1991BC93C'
RELEASES = {'noble': 'cdb2f31d809f589719a53c6ad15f255b27569c4059542ada282aaa21b8e164b0',
            'noble-updates': '376987eebd4dea43d28af8ac80b79a3503f928aec90cc4129d5263e641bb7b78'}
PREFIX = 'usr/lib/x86_64-linux-gnu/'
XKB_PREFIX = 'usr/share/X11/xkb/'
FONT_PREFIX = 'usr/share/fonts/'
GCONV_PREFIX = 'usr/lib/x86_64-linux-gnu/gconv/'
LOCALE_PREFIX = 'usr/lib/locale/'
FONT_PACKAGES = frozenset({
    'fonts-noto-cjk',
    'fonts-noto-core',
    'fonts-noto-mono',
    'fonts-noto-ui-core',
    'fonts-noto-color-emoji',
})
FONT_EXTENSIONS = ('.ttf', '.otf', '.ttc')
MAJOR_UTF8_LOCALES = (
    ('C', 'C.UTF-8'), ('en_US', 'en_US.UTF-8'), ('en_GB', 'en_GB.UTF-8'),
    ('ko_KR', 'ko_KR.UTF-8'), ('ja_JP', 'ja_JP.UTF-8'),
    ('zh_CN', 'zh_CN.UTF-8'), ('zh_TW', 'zh_TW.UTF-8'), ('zh_HK', 'zh_HK.UTF-8'),
    ('fr_FR', 'fr_FR.UTF-8'), ('de_DE', 'de_DE.UTF-8'),
    ('es_ES', 'es_ES.UTF-8'), ('es_MX', 'es_MX.UTF-8'),
    ('pt_BR', 'pt_BR.UTF-8'), ('pt_PT', 'pt_PT.UTF-8'),
    ('it_IT', 'it_IT.UTF-8'), ('nl_NL', 'nl_NL.UTF-8'),
    ('pl_PL', 'pl_PL.UTF-8'), ('ru_RU', 'ru_RU.UTF-8'),
    ('uk_UA', 'uk_UA.UTF-8'), ('tr_TR', 'tr_TR.UTF-8'),
    ('ar_SA', 'ar_SA.UTF-8'), ('he_IL', 'he_IL.UTF-8'),
    ('hi_IN', 'hi_IN.UTF-8'), ('bn_BD', 'bn_BD.UTF-8'), ('ta_IN', 'ta_IN.UTF-8'),
    ('th_TH', 'th_TH.UTF-8'), ('vi_VN', 'vi_VN.UTF-8'),
    ('id_ID', 'id_ID.UTF-8'), ('ms_MY', 'ms_MY.UTF-8'), ('fil_PH', 'fil_PH.UTF-8'),
    ('sv_SE', 'sv_SE.UTF-8'), ('nb_NO', 'nb_NO.UTF-8'),
    ('da_DK', 'da_DK.UTF-8'), ('fi_FI', 'fi_FI.UTF-8'),
    ('cs_CZ', 'cs_CZ.UTF-8'), ('el_GR', 'el_GR.UTF-8'),
    ('ro_RO', 'ro_RO.UTF-8'), ('hu_HU', 'hu_HU.UTF-8'),
)
XKB_ALIASES = {'rules/xorg': 'rules/base', 'rules/xorg.lst': 'rules/base.lst', 'rules/xorg.xml': 'rules/base.xml'}
QT_WAYLAND_PLUGINS = {}
for line in (HERE / 'noble/qt-wayland-plugins.tsv').read_text().splitlines():
    package, path = line.split('\t')
    if not re.fullmatch(r'qt[56]/plugins/(platforms|wayland-shell-integration)/[a-z-]+\.so', path):
        raise ValueError('invalid Qt Wayland plugin path: ' + path)
    QT_WAYLAND_PLUGINS.setdefault(package, set()).add(path)
PACKAGE_MIRRORS = ('https://archive.ubuntu.com/ubuntu/', 'https://security.ubuntu.com/ubuntu/')
UNAVAILABLE_PACKAGE_MIRRORS = set()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fetch(cache, path, digest, size=None):
    require(re.fullmatch('[0-9a-f]{64}', digest) is not None, 'invalid sha256')
    require(not path.startswith('/') and '..' not in path.split('/'), 'unsafe archive path')
    dst = cache / digest
    # Hash exactly the bounded bytes returned to the caller, never validate
    # one read and then use a second, potentially replaced, cache read.
    limit = size if size is not None else 16 * 1024 * 1024
    def valid(data):
        return len(data) <= limit and (size is None or len(data) == size) and hashlib.sha256(data).hexdigest() == digest
    if dst.is_file():
        with dst.open('rb') as f:
            data = f.read(limit + 1)
        if valid(data):
            return data
    # Only package bytes may use mirrors. InRelease/index authority remains
    # the pinned snapshot, and every returned body must match its signed hash.
    package = path.startswith('pool/')
    mirrors = (BASE,) + PACKAGE_MIRRORS if package else (BASE,)
    data = None
    failures = []
    for mirror in mirrors:
        if package and mirror in UNAVAILABLE_PACKAGE_MIRRORS:
            continue
        for attempt in range(3):
            try:
                with urllib.request.urlopen(mirror + path, timeout=15) as response:
                    data = response.read(limit + 1)
                break
            except OSError as error:
                permanent = isinstance(error, urllib.error.HTTPError) and error.code != 429 and error.code < 500
                if attempt == 2 or permanent:
                    failures.append(mirror + path + ': ' + str(error))
                    if package and not permanent:
                        UNAVAILABLE_PACKAGE_MIRRORS.add(mirror)
                    if package:
                        print('Noble package transport failed; trying identical-hash mirror: ' + failures[-1], file=sys.stderr)
                    break
                time.sleep(1 << attempt)
        if data is not None:
            break
    require(data is not None, 'archive download failed: ' + '; '.join(failures))
    require(valid(data), 'archive hash mismatch: ' + path)
    with tempfile.NamedTemporaryFile(dir=cache, delete=False) as f:
        f.write(data)
        tmp = f.name
    os.replace(tmp, dst)
    return data


def signed_indexes(cache, metadata=False):
    indexes = {}
    with tempfile.TemporaryDirectory() as temp:
        key = Path(temp) / 'key.gpg'
        with key.open('wb') as f:
            subprocess.run(['gpg', '--dearmor'], input=(HERE / 'noble/ubuntu-archive-2018.asc').read_bytes(), stdout=f, check=True)
        for suite, digest in RELEASES.items():
            data = fetch(cache, 'dists/' + suite + '/InRelease', digest)
            release = Path(temp) / 'InRelease'
            release.write_bytes(data)
            result = subprocess.run(['gpgv', '--status-fd', '1', '--keyring', str(key), str(release)], capture_output=True, check=True)
            require(('[GNUPG:] VALIDSIG ' + FINGERPRINT + ' ').encode() in result.stdout, 'unexpected archive signing key')
            text = data.decode('utf-8')
            require('\nCodename: noble\n' in text and '\nSuite: ' + suite + '\n' in text, 'unexpected archive suite')
            entries = {}
            for line in text.split('\nSHA256:\n', 1)[1].split('\nSHA512:', 1)[0].splitlines():
                m = re.fullmatch(r' ([0-9a-f]{64})\s+(\d+)\s+(\S+)', line)
                if m: entries[m[3]] = (m[1], int(m[2]))
            for component in ('main', 'universe'):
                name = component + '/binary-amd64/Packages.xz'
                digest, size = entries[name]
                content = lzma.decompress(fetch(cache, 'dists/' + suite + '/' + name, digest, size)).decode('utf-8')
                for block in content.split('\n\n'):
                    fields = dict(line.split(': ', 1) for line in block.splitlines() if ': ' in line and not line.startswith(' '))
                    if all(k in fields for k in ('Package', 'Filename', 'SHA256', 'Size')):
                        indexes[(suite, component, fields['Package'])] = fields if metadata else (fields['Filename'], fields['SHA256'], int(fields['Size']))
    return indexes


def deb_data(deb):
    require(deb[:8] == b'!<arch>\n', 'invalid deb archive')
    pos = 8
    data = None
    while pos < len(deb):
        header = deb[pos:pos + 60]
        require(len(header) == 60 and header[58:60] == b'`\n', 'invalid ar header')
        size = int(header[48:58]); name = header[:16].decode('ascii').strip().rstrip('/')
        require(pos + 60 + size <= len(deb), 'truncated ar member')
        if name.startswith('data.tar'):
            require(data is None, 'multiple data archives')
            data = deb[pos + 60:pos + 60 + size]
        pos += 60 + size + size % 2
    require(data is not None, 'missing data archive')
    return data


def archive_members(tar):
    members = {}
    for member in tar.getmembers():
        name = member.name.removeprefix('./')
        require(name not in members, 'duplicate package member')
        members[name] = member
    return members


def libraries(deb, plugins=()):
    with tarfile.open(fileobj=io.BytesIO(deb_data(deb)), mode='r:*') as tar:
        members = archive_members(tar)
        selected = set()
        for name, member in members.items():
            if not name.startswith(PREFIX): continue
            basename = name[len(PREFIX):]
            plugin = basename in plugins
            if not plugin and (not basename or '/' in basename or '.so' not in basename): continue
            if plugin:
                require(member.isfile(), 'Qt Wayland plugin must be a regular archive member: ' + name)
            seen = set()
            while member.issym() or member.islnk():
                require(member.name not in seen, 'package symlink cycle'); seen.add(member.name)
                target = os.path.normpath(os.path.join(os.path.dirname(member.name), member.linkname) if member.issym() else member.linkname).removeprefix('./')
                require(not target.startswith('/') and not target.startswith('../'), 'package link escapes archive')
                member = members.get(target)
                if member is None: break
            if member is None or not member.isfile(): continue
            require(member.size <= 128 * 1024 * 1024, 'oversized runtime library')
            content = tar.extractfile(member).read()
            if content.startswith(b'\x7fELF'):
                if plugin: selected.add(basename)
                yield basename, content
        require(selected == set(plugins), 'missing Qt Wayland plugins: ' + ', '.join(sorted(set(plugins) - selected)))


def safe_relpath(name, prefix):
    path = name[len(prefix):]
    require(bool(path) and all(re.fullmatch(r'[A-Za-z0-9_.+@,-]+', part) and part not in ('.', '..')
            for part in path.split('/')), 'invalid archive asset path: ' + name)
    return path


def xkb_data(deb):
    with tarfile.open(fileobj=io.BytesIO(deb_data(deb)), mode='r:*') as tar:
        members = archive_members(tar)
        required = {'rules/evdev', 'symbols/us', 'keycodes/evdev', 'types/complete', 'compat/complete'}
        for name, member in members.items():
            if not name.startswith(XKB_PREFIX) or member.isdir():
                continue
            path = safe_relpath(name, XKB_PREFIX)
            if path in XKB_ALIASES:
                alias = XKB_ALIASES[path]
                require(member.issym() and member.linkname == alias.split('/')[-1], 'invalid XKB alias: ' + name)
                member = members[XKB_PREFIX + alias]
            require(member.isfile() and 0 < member.size <= 4 * 1024 * 1024, 'invalid XKB data member: ' + name)
            required.discard(path)
            yield path, tar.extractfile(member).read()
        require(not required, 'missing XKB data: ' + ', '.join(sorted(required)))


def font_files(deb):
    with tarfile.open(fileobj=io.BytesIO(deb_data(deb)), mode='r:*') as tar:
        count = 0
        for name, member in archive_members(tar).items():
            if not name.startswith(FONT_PREFIX) or member.isdir():
                continue
            if not name.endswith(FONT_EXTENSIONS):
                continue
            path = safe_relpath(name, FONT_PREFIX)
            require(member.isfile() and 0 < member.size <= 64 * 1024 * 1024, 'invalid font member: ' + name)
            count += 1
            yield path, tar.extractfile(member).read()
        require(count > 0, 'font package contains no TTF/OTF/TTC files')


def gconv_files(deb):
    with tarfile.open(fileobj=io.BytesIO(deb_data(deb)), mode='r:*') as tar:
        required = {'gconv-modules', 'EUC-KR.so'}
        for name, member in archive_members(tar).items():
            if not name.startswith(GCONV_PREFIX) or member.isdir():
                continue
            path = safe_relpath(name, GCONV_PREFIX)
            require(member.isfile() and 0 < member.size <= 4 * 1024 * 1024, 'invalid gconv member: ' + name)
            required.discard(path)
            yield path, tar.extractfile(member).read()
        require(not required, 'missing gconv members: ' + ', '.join(sorted(required)))


def compile_locales(root, libc_bin_deb, locales_deb, baseline_root):
    loader_src = baseline_root / 'lib64/ld-linux-x86-64.so.2'
    require(loader_src.is_file(), 'missing baseline loader for locale generation: ' + str(loader_src))
    with tarfile.open(fileobj=io.BytesIO(deb_data(libc_bin_deb)), mode='r:*') as tar:
        c_utf8_prefix = 'usr/lib/locale/C.utf8/'
        c_utf8_count = 0
        localedef_bytes = None
        for name, member in archive_members(tar).items():
            if not member.isfile():
                continue
            if name == 'usr/bin/localedef':
                require(0 < member.size <= 4 * 1024 * 1024, 'invalid localedef binary')
                localedef_bytes = tar.extractfile(member).read()
            elif name.startswith(c_utf8_prefix):
                rel = safe_relpath(name, c_utf8_prefix)
                require(0 < member.size <= 4 * 1024 * 1024, 'invalid C.utf8 member: ' + name)
                dst = root / LOCALE_PREFIX / 'C.utf8' / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(tar.extractfile(member).read())
                c_utf8_count += 1
        require(localedef_bytes is not None and c_utf8_count > 0, 'incomplete libc-bin locale tools')

    with tempfile.TemporaryDirectory() as tmp:
        bwrap_root = Path(tmp) / 'root'
        for sub in ('lib', 'lib64', 'usr'):
            if (baseline_root / sub).exists():
                shutil.copytree(baseline_root / sub, bwrap_root / sub, dirs_exist_ok=True)
        localedef_path = bwrap_root / 'usr/bin/localedef'
        localedef_path.parent.mkdir(parents=True, exist_ok=True)
        localedef_path.write_bytes(localedef_bytes)
        localedef_path.chmod(0o755)
        (bwrap_root / 'usr/lib/locale').mkdir(parents=True, exist_ok=True)

        with tarfile.open(fileobj=io.BytesIO(deb_data(locales_deb)), mode='r:*') as tar:
            i18n_prefix = 'usr/share/i18n/'
            for name, member in archive_members(tar).items():
                if not member.isfile() or not name.startswith(i18n_prefix):
                    continue
                rel = safe_relpath(name, i18n_prefix)
                data = tar.extractfile(member).read()
                if rel == 'charmaps/UTF-8.gz':
                    rel = 'charmaps/UTF-8'
                    data = gzip.decompress(data)
                elif not (rel.startswith('locales/') or rel == 'SUPPORTED'):
                    continue
                dst = bwrap_root / i18n_prefix / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)

        loader_exec = Path(tmp) / 'ld-linux-x86-64.so.2'
        shutil.copy2(loader_src, loader_exec)
        loader_exec.chmod(0o755)
        for src, loc in MAJOR_UTF8_LOCALES:
            res = subprocess.run(
                ['bwrap', '--die-with-parent', '--unshare-all',
                 '--bind', str(bwrap_root), '/',
                 '--ro-bind', str(loader_exec), '/lib64/ld-linux-x86-64.so.2',
                 '--', '/usr/bin/localedef', '-i', src, '-f', 'UTF-8', loc],
                capture_output=True, text=True,
            )
            require(res.returncode in (0, 1), f'localedef failed for {loc} ({res.returncode}): {res.stderr}')
        archive = bwrap_root / LOCALE_PREFIX / 'locale-archive'
        require(archive.is_file() and archive.stat().st_size > 0, 'missing compiled locale-archive')
        dst_archive = root / LOCALE_PREFIX / 'locale-archive'
        dst_archive.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(archive, dst_archive)


def provision_input_digest():
    h = hashlib.sha256()
    for rel in ('noble_runtime.py', 'noble/lock.json', 'noble/qt-wayland-plugins.tsv'):
        p = HERE / rel
        h.update(rel.encode() + b'\0' + p.read_bytes() + b'\0')
    overlay = HERE.parents[3] / 'assets/image'
    for sub in ('lib/x86_64-linux-gnu/ld-linux-x86-64.so.2', 'lib64/ld-linux-x86-64.so.2'):
        p = overlay / sub
        if p.exists() or p.is_symlink():
            st = p.lstat()
            h.update(f'{sub}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}\0'.encode())
        else:
            h.update(f'{sub}:missing\0'.encode())
    return h.hexdigest()


def provision_output_stamps(dest):
    out = {}
    for rel in (
        LOCALE_PREFIX + 'locale-archive',
        XKB_PREFIX + 'rules/evdev',
        FONT_PREFIX + 'opentype/noto/NotoSansCJK-Regular.ttc',
    ):
        p = dest / rel
        if not p.is_file():
            return None
        st = p.stat()
        out[rel] = [st.st_size, st.st_mtime_ns]
    return out


def provision(build):
    work = build / 'runtime-libs/noble'
    cache = work / 'cache'; cache.mkdir(parents=True, exist_ok=True)
    dest = work / 'root'
    stamp_path = work / 'root.stamp.json'
    digest = provision_input_digest()
    if dest.is_dir() and stamp_path.is_file():
        try:
            saved = json.loads(stamp_path.read_text())
            if saved.get('digest') == digest and saved.get('outputs') == provision_output_stamps(dest):
                return
        except Exception:
            pass
    if stamp_path.exists():
        stamp_path.unlink()

    indexes = signed_indexes(cache)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = Path(tmp) / 'root'; lib = root / PREFIX; lib.mkdir(parents=True)
        libc_bin_deb = None
        locales_deb = None
        for name, record in sorted(LOCK.items()):
            suite, component, filename, digest_sha, size = record
            require(indexes.get((suite, component, name)) == (filename, digest_sha, size), 'lock differs from signed package index: ' + name)
            deb = fetch(cache, filename, digest_sha, size)
            if name == 'xkb-data':
                for relative, content in xkb_data(deb):
                    path = root / XKB_PREFIX / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
                continue
            if name in FONT_PACKAGES:
                for relative, content in font_files(deb):
                    path = root / FONT_PREFIX / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
                continue
            if name == 'libc-bin':
                libc_bin_deb = deb
                continue
            if name == 'locales':
                locales_deb = deb
                continue
            if name == 'libc6':
                for relative, content in gconv_files(deb):
                    path = root / GCONV_PREFIX / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
            for basename, content in libraries(deb, QT_WAYLAND_PLUGINS.get(name, ())):
                path = lib / basename
                if path.exists(): require(path.read_bytes() == content, 'conflicting package libraries: ' + basename)
                else:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(content)
        require((libc_bin_deb is None) == (locales_deb is None), 'libc-bin and locales must both be locked')
        if libc_bin_deb is not None:
            compile_locales(root, libc_bin_deb, locales_deb, HERE.parents[3] / 'assets/image')
        if dest.exists(): shutil.rmtree(dest)
        os.rename(root, dest)
        outputs = provision_output_stamps(dest)
        if outputs is not None:
            tmp_stamp = work / 'root.stamp.json.tmp'
            tmp_stamp.write_text(json.dumps({'digest': digest, 'outputs': outputs}))
            os.replace(tmp_stamp, stamp_path)

if __name__ == '__main__':
    try:
        require(len(sys.argv) == 3 and sys.argv[1] == 'provision', 'usage: noble_runtime.py provision BUILD_DIR')
        provision(Path(sys.argv[2]))
    except Exception as e:
        print('Noble runtime provisioning failed:', e, file=sys.stderr)
        sys.exit(1)
