#!/usr/bin/env python3
"""Identify files by byte signatures. Python 3.10+, standard library only."""
import argparse
import json
import os
from pathlib import Path
import stat
import sys

# (offset, signature, type, conventional filename suffixes)
RULES = [
    (0, b'\x89PNG\r\n\x1a\n', 'PNG', 'png apng'),
    (0, b'\xff\xd8\xff', 'JPEG', 'jpeg jpg jpe jfif'),
    (0, b'GIF87a', 'GIF', 'gif'),
    (0, b'GIF89a', 'GIF', 'gif'),
    (0, b'BM', 'BMP', 'bmp dib'),
    (0, b'II*\0', 'TIFF', 'tif tiff dng'),
    (0, b'MM\0*', 'TIFF', 'tif tiff dng'),
    (0, b'\x00\x00\x01\x00', 'ICO', 'ico'),
    (0, b'%PDF-', 'PDF', 'pdf'),
    (0, b'{\\rtf', 'RTF', 'rtf'),
    (0, b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1', 'OLE container', 'doc xls ppt msi msg vsd'),
    (0, b'PK\x03\x04', 'ZIP family', 'zip docx xlsx pptx docm xlsm pptm odt ods odp epub jar apk war whl npz'),
    (0, b'PK\x05\x06', 'ZIP family', 'zip'),
    (0, b'\x1f\x8b\x08', 'GZIP', 'gz tgz svgz'),
    (0, b'BZh', 'BZIP2', 'bz2 tbz tbz2'),
    (0, b'\xfd7zXZ\0', 'XZ', 'xz txz'),
    (0, b'7z\xbc\xaf\x27\x1c', '7-Zip', '7z'),
    (0, b'Rar!\x1a\x07\x00', 'RAR', 'rar'),
    (0, b'Rar!\x1a\x07\x01\x00', 'RAR', 'rar'),
    (0, b'\x28\xb5\x2f\xfd', 'Zstandard', 'zst zstd'),
    (0, b'fLaC', 'FLAC', 'flac'),
    (0, b'OggS', 'Ogg', 'ogg oga ogv opus spx'),
    (0, b'ID3', 'ID3-tagged audio', 'mp3 aac'),
    (0, b'MThd', 'MIDI', 'mid midi'),
    (0, b'\x1a\x45\xdf\xa3', 'EBML container', 'mkv webm mka mks'),
    (0, b'SQLite format 3\0', 'SQLite', 'db db3 sqlite sqlite3'),
    (0, b'\x7fELF', 'ELF', 'elf so o axf'),
    (0, b'MZ', 'MZ executable family', 'exe dll sys scr com ocx cpl'),
    (0, b'\0asm', 'WebAssembly', 'wasm'),
    (0, b'wOFF', 'WOFF', 'woff'),
    (0, b'wOF2', 'WOFF2', 'woff2'),
    (0, b'OTTO', 'OpenType', 'otf'),
    (257, b'ustar\0', 'TAR', 'tar'),
    (257, b'ustar ', 'TAR', 'tar'),
]
RIFF = {b'WEBP': ('WebP', 'webp'), b'WAVE': ('WAVE', 'wav wave'),
        b'AVI ': ('AVI', 'avi')}
BRANDS = {b'avif': ('AVIF', 'avif'), b'avis': ('AVIF', 'avif'),
          b'heic': ('HEIC', 'heic heif'), b'heix': ('HEIC', 'heic heif'),
          b'qt  ': ('QuickTime', 'mov qt'), b'M4A ': ('M4A', 'm4a m4b'),
          b'isom': ('MP4 family', 'mp4 m4v m4a mov'),
          b'iso2': ('MP4 family', 'mp4 m4v m4a mov'),
          b'mp41': ('MP4 family', 'mp4 m4v m4a'),
          b'mp42': ('MP4 family', 'mp4 m4v m4a')}


def identify(data):
    """Return a label, suffixes and the exact matching byte ranges."""
    if not data:
        return 'Empty', '', []
    if data.startswith(b'RIFF') and len(data) >= 12:
        tag = data[8:12]
        if tag in RIFF:
            return (*RIFF[tag], [(0, b'RIFF'), (8, tag)])
        return 'RIFF container', '', [(0, b'RIFF')]
    if data[4:8] == b'ftyp' and len(data) >= 12 and int.from_bytes(data[:4], 'big') >= 16:
        brand = data[8:12]
        if brand in BRANDS:
            return (*BRANDS[brand], [(4, b'ftyp' + brand)])
        return 'ISO base media', '', [(4, b'ftyp')]
    for offset, signature, label, extensions in RULES:
        if data.startswith(signature, offset):
            return label, extensions, [(offset, signature)]
    return 'Unknown', '', []


def inspect_file(path):
    if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
        raise OSError('expected a regular file, without symlinks')
    with path.open('rb') as stream:
        label, suffixes, hits = identify(stream.read(512))
    suffix = path.suffix.lower().lstrip('.')
    if not suffixes:
        status = 'unverified'
    elif not suffix:
        status = 'no-extension'
    else:
        status = 'match' if suffix in suffixes.split() else 'mismatch'
    return dict(path=str(path), type=label, extension=suffix, status=status,
                expected=suffixes.split(),
                evidence=[dict(offset=i, hex=b.hex(' ').upper()) for i, b in hits])


def walk(path, recursive):
    if path.is_symlink() or not path.is_dir():
        yield path
        return
    def fail(error):
        raise error
    for root, dirs, files in os.walk(path, onerror=fail, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            item = Path(root) / name
            if not item.is_symlink():
                yield item
        if not recursive:
            break


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths', nargs='+', type=Path, help='files or folders')
    parser.add_argument('-r', '--recursive', action='store_true', help='include subfolders')
    parser.add_argument('--json', action='store_true', help='one JSON object per line')
    parser.add_argument('-v', '--verbose', action='store_true', help='show offsets and bytes')
    args = parser.parse_args(argv)
    code = 0

    def report(row):
        if args.json:
            print(json.dumps(row))
            return
        label = row.get('type', '-')
        print(f"{row['status'].upper():13} {label:22} {ascii(row['path'])}")
        if 'error' in row:
            print('  ' + ascii(row['error']))
        if args.verbose:
            for hit in row.get('evidence', []):
                print(f"  offset {hit['offset']}: {hit['hex']}")
        if row['status'] == 'mismatch':
            print('  Common extensions: ' + ', '.join('.' + s for s in row['expected']))

    for path in args.paths:
        try:
            for item in walk(path, args.recursive):
                try:
                    row = inspect_file(item)
                except OSError as exc:
                    row = dict(path=str(item), status='error', error=str(exc))
                    code = 2
                report(row)
                if row['status'] == 'mismatch':
                    code = max(code, 1)
        except OSError as exc:
            report(dict(path=str(path), status='error', error=str(exc)))
            code = 2
    return code


if __name__ == '__main__':
    sys.exit(main())
