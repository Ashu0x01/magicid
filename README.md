# MagicID

A read-only Python command-line tool that identifies common file families by inspecting up to 512 bytes per file. Works with Python 3.10+ and uses only the standard library.

## Run

Extract the ZIP and open a terminal in the folder containing magicid.py. On Windows use py instead of python3.

```sh
python3 magicid.py -v "photo.jpg"
python3 magicid.py -r "Downloads"
python3 magicid.py -r --json "Downloads" > results.jsonl
```

Keep output outside the scanned directory. Use full paths if the folder is elsewhere. Multiple file and folder arguments are supported. Directory scans skip symlinks. No files are executed, extracted or renamed.

## Try it with a real file

```sh
python3 -c "import gzip, pathlib; pathlib.Path('demo.jpg').open('xb').write(gzip.compress(b'hello'))"
python3 magicid.py -v demo.jpg
```

Expected result

```text
MISMATCH      GZIP                   'demo.jpg'
  offset 0: 1F 8B 08
  Common extensions: .gz, .tgz, .svgz
```

The extension suggests a JPEG. The first three bytes match gzip with deflate compression. For a WebP file, the program checks RIFF at byte 0 and WEBP at byte 8. TAR uses a marker at offset 257.

## Understanding results

| Status | Meaning |
| --- | --- |
| MATCH | The suffix is common for the detected family. |
| MISMATCH | The suffix is outside the list of common extensions. |
| NO-EXTENSION | A signature matched a file without a suffix. |
| UNVERIFIED | Empty, unknown, or a container without a recognized subtype. |
| ERROR | File or folder could not be inspected. |

Exit codes are 0 for no mismatch or error, 1 for a mismatch, 2 for an error. JSON mode produces one object per line with byte offsets and hex evidence for each detected signature.

## Coverage and limits

Includes PNG, JPEG, GIF, WebP, TIFF, BMP, ICO, AVIF, HEIC, PDF, RTF, OLE, ZIP, GZIP, BZIP2, XZ, 7-Zip, RAR, Zstandard, TAR, FLAC, Ogg, ID3, MIDI, WAVE, AVI, EBML, QuickTime, M4A, MP4, SQLite, ELF, MZ, WebAssembly, WOFF, WOFF2 and OpenType.

A signature is a clue, not proof of file validity or safety. Short signatures may match unrelated data. ZIP-based formats such as DOCX and APK share a container signature. The tool does not inspect their contents. Text files and unsupported formats may return Unknown. A mismatch alone does not imply malicious content.

## Tests

```sh
python3 -m unittest discover -s tests -v
```
