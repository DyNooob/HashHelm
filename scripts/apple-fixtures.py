"""Generate synthetic Apple-format fixtures with the known password "hashcat".

These are test-only, non-sensitive files that exercise the extractor and the
password verifier for:
  - iTunes/iOS backup Manifest.plist (Hashcat 14700 & 14800)
  - Apple iWork encrypted document (Hashcat 23300) with a decryptable .iwa
  - Apple Keychain kych database (Hashcat 23100)

Run: python scripts/apple-fixtures.py
"""
from pathlib import Path
import hashlib
import io
import plistlib
import struct
import sys
import zipfile

sys.path.insert(0, str(Path('tests/python-deps').resolve()))
from Cryptodome.Cipher import AES, DES3  # noqa: E402

BASE = Path('tests/fixtures/import')
BASE.mkdir(parents=True, exist_ok=True)
PASSWORD = b'hashcat'


def aes_key_wrap(kek: bytes, plain: bytes) -> bytes:
    assert len(plain) % 8 == 0 and len(plain) >= 16
    n = len(plain) // 8
    a = 0xA6A6A6A6A6A6A6A6
    r = [plain[i * 8:(i + 1) * 8] for i in range(n)]
    for j in range(6):
        for i in range(n):
            t = n * j + i + 1
            b = AES.new(kek, AES.MODE_ECB).encrypt(a.to_bytes(8, 'big') + r[i])
            a = int.from_bytes(b[:8], 'big') ^ t
            r[i] = b[8:]
    return a.to_bytes(8, 'big') + b''.join(r)


class Keybag:
    def __init__(self):
        self.items = []

    def add(self, tag: bytes, value: bytes):
        self.items.append((tag, value))
        return self

    def build(self) -> bytes:
        out = bytearray()
        for tag, value in self.items:
            out += tag + struct.pack('>I', len(value)) + value
            out += b'\0' * ((4 - len(value) % 4) % 4)
        return bytes(out)


def itunes_manifest(path: Path, version: int, password: bytes):
    salt = bytes(range(0x10, 0x24))  # 20 bytes
    wpky_plain = bytes(range(0x20, 0x40))  # 32 bytes (2 blocks of 16)
    if version == 10:
        dpsl = bytes(range(0x40, 0x54))  # 20 bytes
        dpic = 1000
        iterations = 10000
        mid = hashlib.pbkdf2_hmac('sha256', password, dpsl, dpic, 32)
        key = hashlib.pbkdf2_hmac('sha1', mid, salt, iterations, 32)
        wpky = aes_key_wrap(key, wpky_plain)
        bag = Keybag()
        bag.add(b'VERS', struct.pack('>I', 4)).add(b'TYPE', struct.pack('>I', 1))
        bag.add(b'UUID', bytes(range(0x01, 0x11)))
        bag.add(b'HMCK', bytes(40)).add(b'WRAP', struct.pack('>I', 2))
        bag.add(b'SALT', salt).add(b'ITER', struct.pack('>I', iterations))
        bag.add(b'DPWT', struct.pack('>I', 2)).add(b'DPIC', struct.pack('>I', dpic))
        bag.add(b'DPSL', dpsl).add(b'WPKY', wpky)
    else:
        iterations = 10000
        key = hashlib.pbkdf2_hmac('sha1', password, salt, iterations, 32)
        wpky = aes_key_wrap(key, wpky_plain)
        bag = Keybag()
        bag.add(b'VERS', struct.pack('>I', 3))
        bag.add(b'SALT', salt).add(b'ITER', struct.pack('>I', iterations))
        bag.add(b'WPKY', wpky)
    manifest = {
        'BackupKeyBag': bag.build(),
        'Device Name': 'HashHelm Test iPhone',
        'Product Version': '16.4' if version == 10 else '9.3.5',
        'IsEncrypted': True,
    }
    path.write_bytes(plistlib.dumps(manifest, fmt=plistlib.FMT_BINARY))


def iwork_doc(path: Path, password: bytes):
    salt = bytes(range(0x50, 0x60))
    iv = bytes(range(0x60, 0x70))
    iterations = 4000
    key = hashlib.pbkdf2_hmac('sha1', password, salt, iterations, 16)
    plain = bytes(range(32))
    verifier_plain = plain + hashlib.sha256(plain).digest()
    verifier_enc = AES.new(key, AES.MODE_CBC, iv).encrypt(verifier_plain)
    verifier = struct.pack('<HHI16s16s64s', 2, 1, iterations, salt, iv, verifier_enc)

    # A decoy IWA stream: real documents start with Snappy-framed chunk
    # headers; this fixture uses a tiny but valid-looking chunk header.
    iwa_plain = b'\x00' + (5).to_bytes(3, 'little') + b'hello'
    # Encrypted IWA: IV(16) || AES-CBC(PKCS7-padded(16-byte header || plain)) || 20 garbage
    pad_len = 16 - (len(iwa_plain) % 16)
    padded = b'\x11' * 16 + iwa_plain + bytes([16] * (16 if pad_len == 16 else 0))
    body = b'\x11' * 16 + iwa_plain
    body += bytes([16 - len(body) % 16]) * (16 - len(body) % 16)
    enc_iwa = bytes(range(0xA0, 0xB0)) + AES.new(key, AES.MODE_CBC, bytes(range(0xC0, 0xD0))).encrypt(body) + bytes(20)

    index_zip = io.BytesIO()
    with zipfile.ZipFile(index_zip, 'w', zipfile.ZIP_STORED) as z:
        z.writestr('Index/Document.iwa', enc_iwa)
        z.writestr('Index/Metadata.iwa', enc_iwa)

    with zipfile.ZipFile(path, 'w', zipfile.ZIP_STORED) as z:
        z.writestr('.iwpv2', verifier)
        z.writestr('.iwph', 'test hint')
        z.writestr('Index.zip', index_zip.getvalue())
        z.writestr('Metadata/Properties.plist', plistlib.dumps({'fileFormatVersion': '13.0'}))
        z.writestr('preview.jpg', b'ffd8ffe0' + b'\0' * 32)


def keychain_file(path: Path, password: bytes):
    salt = bytes(range(0x30, 0x44))  # 20 bytes
    iv = bytes(range(0x70, 0x78))  # 8 bytes
    dbkey = bytes(range(0x80, 0x98))  # 24-byte plaintext DBKey
    # PKCS#5 pad: 24 bytes is a multiple of 8, so an extra block of 0x08.
    padded = dbkey + b'\x08' * 8
    master = hashlib.pbkdf2_hmac('sha1', password, salt, 1000, 24)
    ciphertext = DES3.new(master, DES3.MODE_CBC, iv).encrypt(padded)  # 32 bytes

    # File header: 'kych', version, headerSize, schemaOffset, authOffset (BE)
    header_size = 20
    # Schema: schemaSize, tableCount, table ids, table offsets (relative to header end)
    table_count = 2
    schema_offset = header_size
    schema_size = 8 + table_count * 4
    table_ids_offset = schema_offset + 8
    table_offsets_offset = table_ids_offset + table_count * 4
    # Table offsets are relative to the end of the 20-byte header; the schema,
    # table id list and offset list occupy [20, 52), so the metadata table
    # starts at 52 -> offset 32.
    # relative to header end: schema struct (8) + table ids + table offsets
    metadata_table_offset = 8 + table_count * 4 + table_count * 4
    # table header is 28 bytes
    table_header_size = 28
    dbblob_offset = 0x38
    dbblob_size = 92
    # DbBlob at metadata_table_offset + 0x38, so metadata table size must be >= 0x38 + 88
    metadata_table_size = 0x38 + dbblob_size
    symmetric_offset = metadata_table_size

    header = struct.pack('>4sIIII', b'kych', 0, header_size, schema_offset, 0)
    schema = struct.pack('>II', schema_size, table_count)
    ids = struct.pack('>II', 0x80008000, 0x0A)  # metadata, symmetric_key
    offsets = struct.pack('>II', metadata_table_offset, symmetric_offset)

    # Metadata table header: TableSize, TableId, RecordCount, Records, IndexesOffset, FreeListHead, RecordNumbersCount
    meta_table = struct.pack('>7I', metadata_table_size, 0x80008000, 1, 0, 0, 0, 0)
    # DbBlob sits at table start + 0x38
    dbblob = bytearray()
    dbblob += struct.pack('>II', 0xFADE0711, 0)  # CommonBlob magic + version
    start_crypto = dbblob_size  # ciphertext follows the DbBlob, relative to DbBlob start
    total_length = start_crypto + len(ciphertext)
    dbblob += struct.pack('>II', start_crypto, total_length)
    dbblob += b'\x22' * 16  # RandomSignature
    dbblob += struct.pack('>I', 1)  # Sequence
    dbblob += b'\x33' * 8  # Params
    dbblob += salt  # Salt (20)
    dbblob += iv  # IV (8)
    dbblob += b'\x44' * 20  # BlobSignature
    assert len(dbblob) == 92, len(dbblob)
    body = bytearray(meta_table)
    body += b'\0' * (dbblob_offset - len(body))
    body += dbblob
    body += b'\0' * (metadata_table_size - len(body))
    body += ciphertext
    # pad to symmetric_offset is total_length; symmetric table can be absent
    data = header + schema + ids + offsets + bytes(body)
    path.write_bytes(data)


if __name__ == '__main__':
    itunes_manifest(BASE / 'itunes-manifest-9.plist', 9, PASSWORD)
    itunes_manifest(BASE / 'itunes-manifest-10.plist', 10, PASSWORD)
    iwork_doc(BASE / 'iwork-encrypted.pages', PASSWORD)
    keychain_file(BASE / 'keychain.kych', PASSWORD)
    print('Generated Apple fixtures; password:', PASSWORD.decode())
