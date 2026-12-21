//! Read-only extraction and verification for Apple password-protected formats
//! that have a Hashcat mode: iOS/iTunes backups (14700/14800), Apple Keychain
//! (23100) and iWork documents (23300).
//!
//! Hash lines match exactly what Hashcat 8.0.0 modules accept (validated
//! against the module example hashes in unit tests). Password checks below
//! (PBKDF2 / AES-KW / 3DES) let the app confirm a recovered password against
//! the original file inside a private verification subprocess.
use plist::{Dictionary, Value as P};
use sha2::Sha256;
use std::io::Cursor;
type Result<T> = std::result::Result<T, String>;
type Bytes = Vec<u8>;

fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn unhex(s: &str) -> Option<Bytes> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn parse_plist(bytes: &[u8]) -> Result<P> {
    if bytes.len() > 32 * 1024 * 1024 {
        return Err("plist 超过 32 MiB 解析上限".into());
    }
    P::from_reader(Cursor::new(bytes)).map_err(|e| format!("无法解析 plist：{e}"))
}
fn ddata<'a>(d: &'a Dictionary, key: &str) -> Option<&'a [u8]> {
    d.get(key).and_then(P::as_data)
}
fn dtext<'a>(d: &'a Dictionary, key: &str) -> Option<&'a str> {
    d.get(key).and_then(P::as_string)
}

// ---------------------------------------------------------------------------
// iTunes / iOS backup (Hashcat 14700 < 10.0, 14800 >= 10.0)
// ---------------------------------------------------------------------------

/// Keybag entries in file order: 4-byte ASCII tag -> raw value bytes.
pub type Keybag = Vec<(String, Bytes)>;

/// Parse keybag data: repeated `tag(4) len(4 BE) value`, each value padded up
/// to a 4-byte boundary.
pub fn keybag_parse(mut data: &[u8]) -> Result<Keybag> {
    let mut entries = Keybag::new();
    while !data.is_empty() {
        if data.len() < 8 {
            return Err("KeyBag 结构不完整".into());
        }
        let tag = String::from_utf8_lossy(&data[..4]).into_owned();
        let len = u32::from_be_bytes([data[4], data[5], data[6], data[7]]) as usize;
        data = &data[8..];
        if len > 4096 {
            return Err("KeyBag 字段长度超出范围".into());
        }
        if len > data.len() {
            return Err("KeyBag 字段长度超出数据范围".into());
        }
        entries.push((tag, data[..len].to_vec()));
        data = &data[(len + 3) & !3..];
    }
    Ok(entries)
}
pub fn keybag_get<'a>(bag: &'a Keybag, tag: &str) -> Option<&'a [u8]> {
    bag.iter()
        .find(|(t, _)| t == tag)
        .map(|(_, v)| v.as_slice())
}

/// Everything needed to build and verify an iTunes backup hash.
#[derive(Clone)]
pub struct Itunes {
    pub version: u8,
    pub wpky: [u8; 40],
    pub iterations: u32,
    pub salt: [u8; 20],
    pub dpic: u32,
    pub dpsl: Bytes,
    pub device_name: Option<String>,
    pub product_version: Option<String>,
}

/// Parse `Manifest.plist` bytes into the backup check values.
pub fn itunes_manifest(bytes: &[u8]) -> Result<Itunes> {
    let root = parse_plist(bytes)?;
    let dict = root
        .as_dictionary()
        .ok_or("Manifest.plist 根节点不是字典")?;
    let keybag = ddata(dict, "BackupKeyBag")
        .ok_or("Manifest.plist 中找不到 BackupKeyBag，可能不是 iTunes/iOS 备份清单")?;
    let bag = keybag_parse(keybag)?;
    let wpky: [u8; 40] = keybag_get(&bag, "WPKY")
        .ok_or("BackupKeyBag 中缺少 WPKY 密码校验值")?
        .try_into()
        .map_err(|_| "BackupKeyBag 的 WPKY 长度不是 40 字节".to_string())?;
    let salt: [u8; 20] = keybag_get(&bag, "SALT")
        .ok_or("BackupKeyBag 中缺少 SALT")?
        .try_into()
        .map_err(|_| "BackupKeyBag 的 SALT 长度不是 20 字节".to_string())?;
    let iterations = be_u32(keybag_get(&bag, "ITER").ok_or("BackupKeyBag 中缺少 ITER")?)
        .ok_or("BackupKeyBag 的 ITER 字段无效")?;
    let dpsl = keybag_get(&bag, "DPSL")
        .map(<[u8]>::to_vec)
        .unwrap_or_default();
    let dpic = keybag_get(&bag, "DPIC").and_then(be_u32).unwrap_or(0);
    // iOS 10.2+ keybags carry DPSL/DPIC and use the version 10 layout.
    let version = if dpic > 0 && dpsl.len() == 20 { 10 } else { 9 };
    Ok(Itunes {
        version,
        wpky,
        iterations,
        salt,
        dpic,
        dpsl,
        device_name: dtext(dict, "Device Name").map(str::to_owned),
        product_version: dtext(dict, "Product Version").map(str::to_owned),
    })
}
fn be_u32(b: &[u8]) -> Option<u32> {
    match b {
        [a, b, c, d] => Some(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => None,
    }
}
impl Itunes {
    pub fn mode(&self) -> u32 {
        if self.version == 10 { 14800 } else { 14700 }
    }
    /// Hashcat 14700/14800 line. The SALT token is hex of the 20-byte salt
    /// (module sets OPTS_TYPE_ST_HEX).
    pub fn hash(&self) -> String {
        if self.version == 10 {
            format!(
                "$itunes_backup$*10*{}*{}*{}*{}*{}",
                hex(&self.wpky),
                self.iterations,
                hex(&self.salt),
                self.dpic,
                hex(&self.dpsl)
            )
        } else {
            format!(
                "$itunes_backup$*9*{}*{}*{}**",
                hex(&self.wpky),
                self.iterations,
                hex(&self.salt)
            )
        }
    }
}

/// Verify a password against the backup WPKY check value.
///
/// - 14700: PBKDF2-HMAC-SHA1(password, SALT, ITER, 32) -> AES-256 unwrap WPKY.
/// - 14800: PBKDF2-HMAC-SHA256(password, DPSL, DPIC, 32) then
///   PBKDF2-HMAC-SHA1(stage1, SALT, ITER, 32) -> AES-256 unwrap WPKY.
pub fn itunes_verify(i: &Itunes, password: &[u8]) -> Result<()> {
    if i.iterations == 0 || (i.version == 10 && i.dpic == 0) {
        return Err("迭代次数无效，无法验证".into());
    }
    let key: [u8; 32] = if i.version == 10 {
        let mut stage1 = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(password, &i.dpsl, i.dpic, &mut stage1);
        let mut stage2 = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&stage1, &i.salt, i.iterations, &mut stage2);
        stage2
    } else {
        let mut key = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, &i.salt, i.iterations, &mut key);
        key
    };
    // Hashcat's kernels accept the password when the AES unwrap integrity
    // value is 0xa6a6a6a6a6a6a6a6, i.e. when `aes_unwrap` succeeds.
    aes_unwrap(&key, &i.wpky)
        .map(|_| ())
        .ok_or_else(|| "密码不正确：校验值不匹配".to_string())
}

fn aes_unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Bytes> {
    use aes::{Aes128, Aes256};
    use cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
    if !wrapped.len().is_multiple_of(8) || wrapped.len() < 16 {
        return None;
    }
    let n = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8].try_into().ok()?;
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks(8)
        .map(|c| c.try_into().ok())
        .collect::<Option<_>>()?;
    for j in (0..6).rev() {
        for i in (0..n).rev() {
            let t = ((n * j + i + 1) as u64).to_be_bytes();
            let mut block = [0u8; 16];
            for k in 0..8 {
                block[k] = a[k] ^ t[k];
            }
            block[8..].copy_from_slice(&r[i]);
            let g = GenericArray::from_mut_slice(&mut block);
            match kek.len() {
                16 => Aes128::new_from_slice(kek).ok()?.decrypt_block(g),
                32 => Aes256::new_from_slice(kek).ok()?.decrypt_block(g),
                _ => return None,
            }
            a = block[..8].try_into().ok()?;
            r[i] = block[8..].try_into().ok()?;
        }
    }
    (a == [0xa6; 8]).then(|| r.concat())
}

// ---------------------------------------------------------------------------
// Apple Keychain (Hashcat 23100)
// ---------------------------------------------------------------------------

/// The keychain's DbBlob: the salt, IV and 3DES-wrapped master key that guard
/// the database key (DBKey). Layout follows Apple's `AppleDatabase` and the
/// chainbreaker project (`_DB_BLOB` / `_APPL_DB_HEADER`).
#[derive(Clone)]
pub struct Keychain {
    pub salt: [u8; 20],
    pub iv: [u8; 8],
    /// Ciphertext between `StartCryptoBlob` and `TotalLength` (normally 48 B).
    pub data: Bytes,
}

impl Keychain {
    pub fn hash(&self) -> String {
        format!(
            "$keychain$*{}*{}*{}",
            hex(&self.salt),
            hex(&self.iv),
            hex(&self.data)
        )
    }
}

const KEYCHAIN_SIG: &[u8] = b"kych";
const RECORD_METADATA: u32 = 0x8000_8000;
const COMMON_BLOB_MAGIC: u32 = 0xFADE_0711;

fn be32_at(b: &[u8], p: usize) -> Option<u32> {
    let s = b.get(p..p + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
/// Parse a legacy Apple keychain database (`kych` header) and return the
/// DbBlob master-key record. SQLite-backed `keychain-2.db` files are rejected.
pub fn keychain_bytes(bytes: &[u8]) -> Result<Keychain> {
    if bytes.len() < 20 || &bytes[..4] != KEYCHAIN_SIG {
        return Err(
            "不是 Apple 钥匙串数据库（缺少 kych 签名），keychain-2.db 的 SQLite 格式暂不支持"
                .into(),
        );
    }
    // Header: 'kych' (4), version, headerSize, schemaOffset, authOffset (all BE).
    let header_size = be32_at(bytes, 8).ok_or("钥匙串头部损坏")? as usize;
    let schema_offset = be32_at(bytes, 12).ok_or("钥匙串头部损坏")? as usize;
    if !(20..=4096).contains(&header_size) {
        return Err("钥匙串头部大小异常".into());
    }
    let schema_size = be32_at(bytes, schema_offset).ok_or("钥匙串 schema 偏移无效")? as usize;
    let table_count = be32_at(bytes, schema_offset + 4).ok_or("钥匙串 schema 损坏")? as usize;
    if table_count == 0 || table_count > 4096 {
        return Err("钥匙串表数量异常".into());
    }
    // Table ids follow the schema struct (8 bytes: schemaSize + tableCount).
    let base = schema_offset + 8;
    let mut metadata_offset = None;
    for i in 0..table_count {
        let Some(id) = be32_at(bytes, base + i * 4) else {
            break;
        };
        let Some(off) = be32_at(bytes, base + table_count * 4 + i * 4) else {
            continue;
        };
        if id == RECORD_METADATA {
            metadata_offset = Some(off as usize);
        }
    }
    let table_offset =
        metadata_offset.ok_or("钥匙串中找不到元数据表（DbBlob），可能不是可恢复的登录钥匙串")?;
    // DbBlob sits 0x38 bytes past the metadata table start (table header +
    // offset array + record header), matching chainbreaker's layout.
    let blob = header_size
        .checked_add(table_offset)
        .and_then(|v| v.checked_add(0x38))
        .ok_or("钥匙串偏移溢出")?;
    if blob + 92 > bytes.len() {
        return Err("钥匙串 DbBlob 超出文件范围".into());
    }
    let magic = be32_at(bytes, blob).ok_or("DbBlob 损坏")?;
    if magic != COMMON_BLOB_MAGIC {
        return Err("钥匙串 DbBlob 魔数不匹配，不是受支持的钥匙串格式".into());
    }
    // _DB_BLOB: CommonBlob(8) StartCryptoBlob(u32) TotalLength(u32)
    // RandomSignature(16) Sequence(u32) Params(8) Salt(20) IV(8) Signature(20)
    // StartCryptoBlob / TotalLength are relative to the DbBlob start.
    let start_rel = be32_at(bytes, blob + 8).ok_or("DbBlob 损坏")? as usize;
    let total_rel = be32_at(bytes, blob + 12).ok_or("DbBlob 损坏")? as usize;
    let start = blob.checked_add(start_rel).ok_or("钥匙串偏移溢出")?;
    let total = blob.checked_add(total_rel).ok_or("钥匙串偏移溢出")?;
    if total_rel <= start_rel || total > bytes.len() {
        return Err("钥匙串密文范围无效".into());
    }
    let salt: [u8; 20] = bytes
        .get(blob + 44..blob + 64)
        .ok_or("DbBlob 盐数据缺失")?
        .try_into()
        .unwrap();
    let iv: [u8; 8] = bytes
        .get(blob + 64..blob + 72)
        .ok_or("DbBlob IV 缺失")?
        .try_into()
        .unwrap();
    let data = bytes.get(start..total).ok_or("钥匙串密文缺失")?.to_vec();
    if data.len() % 8 != 0 || data.len() < 24 {
        return Err("钥匙串密文长度异常".into());
    }
    let _ = schema_size;
    Ok(Keychain { salt, iv, data })
}

/// Verify a keychain password like Hashcat 23100 / chainbreaker:
/// PBKDF2-HMAC-SHA1(password, salt, 1000) -> 24-byte master key; 3DES-EDE-CBC
/// decrypt of `data` with the DbBlob IV yields the DBKey followed by PKCS#5
/// padding (0x08 * 8 at the end).
pub fn keychain_verify(k: &Keychain, password: &[u8]) -> Result<()> {
    use cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
    type Tdes = cbc::Decryptor<des::TdesEde3>;
    let mut key = [0u8; 24];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, &k.salt, 1000, &mut key);
    // `TdesEde3` uses K1||K2||K3 = EDE(key[0..24]) which matches the 3DES
    // EDE order used by chainbreaker's `DES3.new(key, MODE_CBC, IV)`.
    let mut buf = k.data.clone();
    let dec = Tdes::new_from_slices(&key, &k.iv).map_err(|_| "钥匙串密钥初始化失败")?;
    let plain = dec
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| "密码不正确：钥匙串校验值不匹配")?;
    if plain.len() < 24 {
        return Err("密码不正确：钥匙串校验值不匹配".into());
    }
    let pad = plain[plain.len() - 1] as usize;
    if pad == 0 || pad > 8 || !plain[plain.len() - pad..].iter().all(|&b| b == pad as u8) {
        return Err("密码不正确：钥匙串填充校验失败".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Apple iWork (Hashcat 23300)
// ---------------------------------------------------------------------------

/// Parsed `$iwork$` hash fields (Hashcat 23300).
#[derive(Clone)]
pub struct Iwork {
    pub version: u32,
    pub version2: u32,
    pub flags: u32,
    pub iterations: u32,
    pub salt: Bytes,
    pub iv: [u8; 16],
    pub hash: [u8; 64],
}

impl Iwork {
    /// Parse a `$iwork$` hash line back into fields (used for verification
    /// records and tests).
    pub fn parse(line: &str) -> Option<Self> {
        let f: Vec<&str> = line.trim().split('$').collect();
        if f.len() != 9 || f[1] != "iwork" {
            return None;
        }
        Some(Iwork {
            version: f[2].parse().ok()?,
            version2: f[3].parse().ok()?,
            flags: f[4].parse().ok()?,
            iterations: f[5].parse().ok()?,
            salt: unhex(f[6])?,
            iv: unhex(f[7])?.try_into().ok()?,
            hash: unhex(f[8])?.try_into().ok()?,
        })
    }
    pub fn hash(&self) -> String {
        format!(
            "$iwork${}${}${}${}${}${}${}",
            self.version,
            self.version2,
            self.flags,
            self.iterations,
            hex(&self.salt),
            hex(&self.iv),
            hex(&self.hash)
        )
    }
}

/// Verify an iWork password the way Hashcat 23300 does: PBKDF2-HMAC-SHA1
/// (password, salt, iterations, 16) is the AES-128 key; the first 48 bytes of
/// the verifier are AES-CBC decrypted with the stored IV, and
/// `SHA256(plain[0..32])[..16] == plain[32..48]`.
pub fn iwork_verify(i: &Iwork, password: &[u8]) -> Result<()> {
    use aes::Aes128;
    use cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
    use sha2::Digest;
    if i.iterations == 0 {
        return Err("迭代次数无效".into());
    }
    let mut key = [0u8; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, &i.salt, i.iterations, &mut key);
    // cbc 0.1 pairs with cipher 0.4: `cbc::Decryptor` + `decrypt_padded_mut`.
    type Dec = cbc::Decryptor<Aes128>;
    let mut buf = i.hash;
    let dec = Dec::new_from_slices(&key, &i.iv).map_err(|_| "iWork 密钥初始化失败")?;
    let plain = dec
        .decrypt_padded_mut::<NoPadding>(&mut buf)
        .map_err(|_| "iWork 校验值解密失败")?;
    let digest = Sha256::digest(&plain[..32]);
    if digest[..16] == plain[32..48] {
        Ok(())
    } else {
        Err("密码不正确：iWork 校验值不匹配".into())
    }
}

/// Extract the `$iwork$` verifier from an iWork document (`.pages`/`.numbers`/
/// `.key`). Modern iWork (2013+) is a ZIP archive containing a `*.iwpv2`
/// entry with a packed `IWPasswordVerifierData` (little-endian
/// `u16 version, u16 format, u32 iterations, salt[16], iv[16], data[64]`).
/// Older iWork '09 documents store the verifier in the ZIP central directory.
pub(crate) const FILE_LIMIT: u64 = 128 * 1024 * 1024;
const VERIFIER_LEN: usize = 104;

pub fn iwork_from_zip(bytes: &[u8]) -> Result<Iwork> {
    use std::io::Read;
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| "不是可解析的 iWork 文档（ZIP 结构无效）".to_string())?;
    for i in 0..archive.len() {
        let name = archive.name_for_index(i).ok_or("iWork ZIP 成员缺少名称")?;
        if name
            .rsplit('/')
            .next()
            .is_some_and(|n| n.eq_ignore_ascii_case(".iwpv2"))
        {
            let entry = archive.by_index(i).map_err(|e| e.to_string())?;
            let mut buf = Vec::with_capacity(VERIFIER_LEN);
            entry
                .take((VERIFIER_LEN + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| e.to_string())?;
            return iwork_from_verifier(&buf);
        }
    }
    iwork_from_legacy_09(bytes)
}

/// Parse the packed `IWPasswordVerifierData` (little-endian, 104 bytes).
fn iwork_from_verifier(v: &[u8]) -> Result<Iwork> {
    if v.len() != VERIFIER_LEN {
        return Err("iWork 密码校验数据长度不是 104 字节".into());
    }
    let le16 = |p: usize| u16::from_le_bytes([v[p], v[p + 1]]) as u32;
    let le32 = |p: usize| u32::from_le_bytes([v[p], v[p + 1], v[p + 2], v[p + 3]]);
    let version = le16(0);
    let format = le16(2);
    if version != 2 || format != 1 {
        return Err("不支持的 iWork 校验数据版本".into());
    }
    let iterations = le32(4);
    let salt: Bytes = v[8..24].to_vec();
    let iv: [u8; 16] = v[24..40].try_into().unwrap();
    let hash: [u8; 64] = v[40..104]
        .try_into()
        .map_err(|_| "iWork 校验数据长度不足")?;
    Ok(Iwork {
        version: 1,
        version2: version,
        flags: format,
        iterations,
        salt,
        iv,
        hash,
    })
}

/// Old iWork '09: the verifier sits in the ZIP central directory after the
/// first entry: `01 00 01 00`, u32 LE iterations, then 16-byte IV and 64-byte
/// data. The hashcat line uses the literal salt "someSalt".
fn iwork_from_legacy_09(bytes: &[u8]) -> Result<Iwork> {
    // iWork '09 keeps the password verifier in the ZIP central directory,
    // right after the first entry's name (iwork2john.py layout).
    let eocd = bytes
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .ok_or("iWork 文档缺少 ZIP 结束记录")?;
    if eocd + 20 > bytes.len() {
        return Err("iWork 文档 ZIP 结束记录不完整".into());
    }
    let cdl = u32::from_le_bytes(bytes[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    if bytes.get(cdl..cdl + 4).is_none_or(|s| s != b"PK\x01\x02") {
        return Err("iWork 文档没有可识别的密码校验数据".into());
    }
    let name_len = bytes
        .get(cdl + 28..cdl + 30)
        .ok_or("iWork ZIP 中央目录不完整")?;
    let name_len = usize::from(u16::from_le_bytes(name_len.try_into().unwrap()));
    let idx = cdl + name_len;
    let s1 = bytes
        .get(idx + 54..idx + 58)
        .ok_or("iWork '09 校验数据越界")?;
    if s1 != [1, 0, 1, 0] {
        return Err("iWork '09 校验数据签名不符".into());
    }
    let iterations = u32::from_le_bytes(bytes[idx + 58..idx + 62].try_into().unwrap());
    let verifier = bytes
        .get(idx + 62..idx + 142)
        .ok_or("iWork '09 校验数据越界")?;
    let iv: [u8; 16] = verifier[..16].try_into().unwrap();
    let mut hash = [0u8; 64];
    hash.copy_from_slice(&verifier[16..80]);
    Ok(Iwork {
        version: 2,
        version2: 1,
        flags: 1,
        iterations,
        salt: b"someSalt".to_vec(),
        iv,
        hash,
    })
}

/// Length of the encrypted IWA preamble: IV(16) + 20-byte trailing garbage.
fn iwa_key(i: &Iwork, password: &[u8]) -> Result<[u8; 16]> {
    if i.iterations == 0 {
        return Err("迭代次数无效".into());
    }
    let mut key = [0u8; 16];
    pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password, &i.salt, i.iterations, &mut key);
    Ok(key)
}

/// Decrypt one encrypted `.iwa` member: `IV(16) || AES-128-CBC(PKCS7) || 20
/// trailing bytes`, then drop the first 16 bytes of the plaintext (Hashcat /
/// numbers-parser / iWorkFileFormat semantics).
pub fn decrypt_iwa(data: &[u8], key: &[u8; 16]) -> Result<Bytes> {
    if data.len() < 52 || !(data.len() - 36).is_multiple_of(16) {
        return Err("加密 IWA 数据长度无效".into());
    }
    let iv: [u8; 16] = data[..16].try_into().unwrap();
    let ciphertext = &data[16..data.len() - 20];
    let mut buf = ciphertext.to_vec();
    {
        use aes::Aes128;
        use cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
        type Dec = cbc::Decryptor<Aes128>;
        let dec = Dec::new_from_slices(key, &iv).map_err(|_| "IWA 密钥初始化失败")?;
        let plain = dec
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .map_err(|_| "IWA 解密失败：密码错误或数据损坏")?;
        if plain.len() < 16 {
            return Err("解密后的 IWA 数据过短".into());
        }
        Ok(plain[16..].to_vec())
    }
}

/// Decrypt a whole encrypted iWork document and return a fresh ZIP without the
/// password verifier or hint. `.iwa` members (direct or inside Index.zip) are
/// decrypted; everything else is copied as-is.
pub fn iwork_decrypt(i: &Iwork, password: &[u8], bytes: &[u8]) -> Result<Bytes> {
    if i.version != 1 {
        return Err("iWork '09 旧格式暂不支持解密导出；密码已验证，请用原软件打开".into());
    }
    let key = iwa_key(i, password)?;
    // Sanity check: wrong password must fail before producing output.
    iwork_verify(i, password)?;
    use std::io::Write;
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| "不是可解析的 iWork 文档（ZIP 结构无效）".to_string())?;
    let mut out = Vec::new();
    let mut remaining = FILE_LIMIT;
    {
        let cursor = Cursor::new(&mut out);
        let mut writer = zip::ZipWriter::new(cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for idx in 0..archive.len() {
            let entry = archive.by_index(idx).map_err(|e| e.to_string())?;
            let name = entry.name().to_string();
            let lower = name.to_ascii_lowercase();
            if lower == ".iwpv2"
                || lower == ".iwph"
                || lower.ends_with("/.iwpv2")
                || lower.ends_with("/.iwph")
            {
                continue;
            }
            if entry.is_dir() {
                writer
                    .add_directory(name, opts)
                    .map_err(|e| e.to_string())?;
                continue;
            }
            let mut buf = read_iwork_entry(entry, &mut remaining)?;
            if lower.ends_with(".iwa") {
                buf = decrypt_iwa(&buf, &key)?;
            } else if lower.rsplit('/').next() == Some("index.zip") {
                let inner = Cursor::new(&buf);
                {
                    let mut iz =
                        zip::ZipArchive::new(inner).map_err(|_| "iWork Index.zip 已损坏")?;
                    let mut inner_out = Vec::new();
                    {
                        let ic = Cursor::new(&mut inner_out);
                        let mut iw = zip::ZipWriter::new(ic);
                        for j in 0..iz.len() {
                            let e = iz.by_index(j).map_err(|e| e.to_string())?;
                            let n = e.name().to_string();
                            if e.is_dir() {
                                iw.add_directory(n, opts).map_err(|e| e.to_string())?;
                                continue;
                            }
                            let mut b = read_iwork_entry(e, &mut remaining)?;
                            if n.to_ascii_lowercase().ends_with(".iwa") {
                                b = decrypt_iwa(&b, &key)?;
                            }
                            iw.start_file(n, opts).map_err(|e| e.to_string())?;
                            iw.write_all(&b).map_err(|e| e.to_string())?;
                        }
                        iw.finish().map_err(|e| e.to_string())?;
                    }
                    buf = inner_out;
                }
            }
            writer.start_file(name, opts).map_err(|e| e.to_string())?;
            writer.write_all(&buf).map_err(|e| e.to_string())?;
        }
        writer.finish().map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn read_iwork_entry<R: std::io::Read>(
    entry: zip::read::ZipFile<'_, R>,
    remaining: &mut u64,
) -> Result<Bytes> {
    use std::io::Read;
    let limit_error = "iWork 展开内容超过 128 MiB 导出上限。";
    if entry.size() > *remaining {
        return Err(limit_error.into());
    }
    let mut bytes = Vec::new();
    entry
        .take(*remaining + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    *remaining = remaining
        .checked_sub(bytes.len() as u64)
        .ok_or(limit_error)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ITUNES_14700: &str = "$itunes_backup$*9*ebd7f9b33293b2511f0a4139d5b213feff51476968863cef60ec38d720497b6ff39a0bb63fa9f84e*10000*2202015774208421818002001652122401871832**";
    const ITUNES_14800: &str = "$itunes_backup$*10*17a3b858e79bc273be43a9f113b71efe7ec8e7e401396b350180b4592ef45db67ffef7b2d64329a5*10000*2721336781705041205314422175267631184867*1000*99fafc983e732998adb9fadc162a2e382143f115";

    fn parse_itunes(h: &str) -> Itunes {
        let p: Vec<&str> = h.split('*').collect();
        let wpky: [u8; 40] = unhex(p[2]).unwrap().try_into().unwrap();
        let salt: [u8; 20] = unhex(p[4]).unwrap().try_into().unwrap();
        let dpsl = unhex(p[6]).unwrap_or_default();
        Itunes {
            version: p[1].parse().unwrap(),
            wpky,
            iterations: p[3].parse().unwrap(),
            salt,
            dpic: p[5].parse().unwrap_or(0),
            dpsl,
            device_name: None,
            product_version: None,
        }
    }

    #[test]
    fn itunes_examples_verify_with_hashcat_passwords() {
        // Hashcat's example hashes use password "hashcat".
        let a = parse_itunes(ITUNES_14700);
        assert_eq!(a.mode(), 14700);
        assert!(itunes_verify(&a, b"hashcat").is_ok());
        assert!(itunes_verify(&a, b"wrong").is_err());
        assert_eq!(a.hash(), ITUNES_14700);

        let b = parse_itunes(ITUNES_14800);
        assert_eq!(b.mode(), 14800);
        assert!(itunes_verify(&b, b"hashcat").is_ok());
        assert!(itunes_verify(&b, b"wrong").is_err());
        assert_eq!(b.hash(), ITUNES_14800);
    }

    #[test]
    fn keychain_example_verifies() {
        let h = "$keychain$*74cd1efd49e54a8fdc8750288801e09fa26a33b1*66001ad4e0498dc7*5a084b7314971b728cb551ac40b2e50b7b5bd8b8496b902efe7af07538863a45394ead8399ec581681f7416003c49cc7";
        let p: Vec<&str> = h.trim_start_matches("$keychain$*").split('*').collect();
        let k = Keychain {
            salt: unhex(p[0]).unwrap().try_into().unwrap(),
            iv: unhex(p[1]).unwrap().try_into().unwrap(),
            data: unhex(p[2]).unwrap(),
        };
        assert_eq!(k.hash(), h);
        assert!(
            keychain_verify(&k, b"hashcat").is_ok(),
            "hashcat example password"
        );
        assert!(keychain_verify(&k, b"wrong").is_err());
    }

    #[test]
    fn generated_fixtures_extract_and_verify() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/import");
        for (name, mode) in [
            ("itunes-manifest-9.plist", 14700),
            ("itunes-manifest-10.plist", 14800),
        ] {
            let bytes = std::fs::read(base.join(name)).unwrap();
            let i = itunes_manifest(&bytes).unwrap();
            assert_eq!(i.mode(), mode, "{name}");
            assert!(itunes_verify(&i, b"hashcat").is_ok(), "{name}");
            assert!(itunes_verify(&i, b"wrong").is_err(), "{name}");
            assert!(
                i.hash()
                    .starts_with(&format!("$itunes_backup$*{}*", i.version))
            );
        }
        let bytes = std::fs::read(base.join("keychain.kych")).unwrap();
        let k = keychain_bytes(&bytes).unwrap();
        assert!(keychain_verify(&k, b"hashcat").is_ok());
        assert!(keychain_verify(&k, b"wrong").is_err());
        let bytes = std::fs::read(base.join("iwork-encrypted.pages")).unwrap();
        let i = iwork_from_zip(&bytes).unwrap();
        assert_eq!(i.version, 1);
        assert_eq!(i.version2, 2);
        assert!(iwork_verify(&i, b"hashcat").is_ok());
        assert!(iwork_verify(&i, b"wrong").is_err());
        let plain = iwork_decrypt(&i, b"hashcat", &bytes).unwrap();
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(plain)).unwrap();
        let mut names: Vec<String> = (0..z.len())
            .map(|i| z.by_index(i).unwrap().name().to_string())
            .collect();
        names.sort();
        assert!(!names.iter().any(|n| n.contains("iwpv")), "{names:?}");
        let mut doc = z.by_name("Index.zip").unwrap();
        let mut inner = Vec::new();
        std::io::Read::read_to_end(&mut doc, &mut inner).unwrap();
        let mut iz = zip::ZipArchive::new(std::io::Cursor::new(inner)).unwrap();
        let mut iwa = iz.by_name("Index/Document.iwa").unwrap();
        let mut got = Vec::new();
        std::io::Read::read_to_end(&mut iwa, &mut got).unwrap();
        assert_eq!(got, b"\x00\x05\x00\x00hello");
    }

    #[test]
    fn iwork_example_verifies() {
        let h = "$iwork$2$1$1$4000$b31b7320d1e7a5ee$01f54d6f9e5090eb16fef2b05f8242bc$69561c985268326b7353fb22c3685a378341127557bd2bbea1bd10afb31f2127344707b662a2c29480c32b8b93dea0538327f604e5aa8733be83af25f370f7ac";
        let i = Iwork::parse(h).unwrap();
        assert_eq!(i.salt.len(), 8);
        assert_eq!(i.hash(), h);
        assert!(iwork_verify(&i, b"hashcat").is_ok());
        assert!(iwork_verify(&i, b"wrong").is_err());
    }
}
