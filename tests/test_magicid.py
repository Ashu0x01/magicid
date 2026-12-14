import gzip
import io
import json
import sqlite3
import tarfile
import unittest
import wave
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

from magicid import identify, main, RULES


class MagicTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def run_tool(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            exit_code = main(['--json', *map(str, args)])
        return exit_code, [json.loads(line) for line in out.getvalue().splitlines()]

    def test_rules(self):
        for offset, signature, label, _ in RULES:
            with self.subTest(label=label):
                self.assertEqual(identify(bytes(offset) + signature)[0], label)

    def test_wrong_name(self):
        path = self.root / 'photo.jpg'
        data = gzip.compress(b'example')
        path.write_bytes(data)
        code, rows = self.run_tool(path)
        self.assertEqual((code, rows[0]['type'], rows[0]['status']), (1, 'GZIP', 'mismatch'))
        self.assertEqual(path.read_bytes(), data)

    def test_zip_family(self):
        path = self.root / 'archive.docx'
        with zipfile.ZipFile(path, 'w') as archive:
            archive.writestr('sample.txt', 'example')
        self.assertEqual(self.run_tool(path)[1][0]['type'], 'ZIP family')

    def test_tar_offset(self):
        path = self.root / 'sample.tar'
        with tarfile.open(path, 'w') as archive:
            archive.addfile(tarfile.TarInfo('example.txt'))
        self.assertEqual(self.run_tool(path)[1][0]['evidence'][0]['offset'], 257)

    def test_wave(self):
        path = self.root / 'song.WAV'
        with wave.open(str(path), 'wb') as audio:
            audio.setparams((1, 1, 8000, 0, 'NONE', ''))
            audio.writeframes(bytes(100))
        code, rows = self.run_tool(path)
        self.assertEqual((code, rows[0]['type']), (0, 'WAVE'))

    def test_sqlite_no_extension(self):
        path = self.root / 'store'
        db = sqlite3.connect(path)
        db.execute('CREATE TABLE sample(id INTEGER)')
        db.close()
        row = self.run_tool(path)[1][0]
        self.assertEqual((row['type'], row['status']), ('SQLite', 'no-extension'))

    def test_short_and_unknown(self):
        self.assertEqual(identify(b'')[0], 'Empty')
        for data in (b'hello', b'\x89PNG', b'RIFF', b'PK', b'\xff\xd8'):
            self.assertEqual(identify(data)[0], 'Unknown')

    def test_brands(self):
        for brand, kind in [(b'avif', 'AVIF'), (b'qt  ', 'QuickTime'), (b'xxxx', 'ISO base media')]:
            self.assertEqual(identify(b'\x00\x00\x00\x14ftyp' + brand + bytes(8))[0], kind)

    def test_nested_and_errors(self):
        directory = self.root / 'nested'
        directory.mkdir()
        (directory / 'a.txt').write_bytes(b'%PDF-1.4')
        self.assertEqual(self.run_tool(self.root), (0, []))
        code, rows = self.run_tool('-r', self.root / 'missing', self.root)
        self.assertEqual(code, 2)
        self.assertEqual([row['status'] for row in rows], ['error', 'mismatch'])


if __name__ == '__main__':
    unittest.main()
