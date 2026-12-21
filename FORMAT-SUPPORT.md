# 文件支持与验证范围 · 0.13.0

HashHelm 使用 Hashcat 进行候选搜索，独立验证器负责用找到的密码读取原文件。两者的状态分别显示；导入成功、Hashcat 匹配、原文件验证通过是不同阶段。

| 文件 | 本机提取 / Hashcat 模式 | 原文件验证 | 导出 |
| --- | --- | --- | --- |
| ZIP / ZIP64 ZipCrypto Stored / Deflate | 17210 / 17200；所选项压缩后不超过 300 KiB | 完整读取所选项并检查 CRC32 | 所选项的解密文件 |
| ZIP / ZIP64 WinZip AES | 13600；所选项不超过 8 MiB | 完整读取所选项，检查 AES 认证 | 所选项的解密文件 |
| RAR3 内容加密 | Stored 23700 / 压缩 23800；密文 ≤327680 B，原文 ≤655360 B；跳过固实后续项 | UnRAR 校验全部文件 | 无密码 ZIP 副本 |
| RAR3 文件名加密 | 12500 | UnRAR 校验全部文件 | 无密码 ZIP 副本 |
| RAR5 内容 / 文件名加密 | 13000；需密码检查字段及其有效校验和 | UnRAR 校验全部文件 | 无密码 ZIP 副本 |
| 7z AES + Copy / LZMA / LZMA2 | 11600；包括常见文件名加密；不带盐、单流线性编码链；大固实块优先使用块首小文件的 CRC 和有限密文前缀 | 大固实包只验证所选块首文件；普通小包逐项检查 CRC32 | 无密码 ZIP 副本 |
| Office 2007/2010 标准、Agile | 9400 / 9500 / 9600 | 实际解密并完整读取 OOXML ZIP；Agile 按库默认策略检查完整性 | 解密文档 |
| 部分旧 Word / Excel RC4 | 9800 等（以导入结果为准） | 密码校验、解密及 CFB 结构检查 | 解密文档 |
| PDF Standard Security R2–R6 | 10400 / 10500 / 10510 / 10600 / 10700 | 密码验证及对象解密 | 解密 PDF |
| 外部哈希文本 | 用户确认算法 | 没有原文件记录时不自动验证 | 可复制匹配密码 |
| iTunes / iOS 备份 `Manifest.plist` | 14700 (< iOS 10) / 14800 (≥ iOS 10.2，带 DPSL/DPIC) | 校验 WPKY：PBKDF2-SHA1 / 两级 PBKDF2-SHA256-SHA1 + AES-KW 解包 | 仅验证（用 iTunes/Finder 打开原备份） |
| Apple Keychain `*.keychain-db`（`kych` 数据库） | 23100；读取元数据表的 DbBlob | 校验 DBKey：PBKDF2-SHA1 1000 次 + 3DES-CBC 填充 | 仅验证（用原系统/钥匙串工具打开） |
| Apple iWork `.pages` / `.numbers` / `.key`（2013+，`.iwpv2`；'09 旧格式尽力解析） | 23300 | 校验密码校验值：PBKDF2-SHA1 + AES-128-CBC 摘要比对 | 解密副本（去除密码的重打包 ZIP）；失败或旧格式不导出 |

导入 Microsoft Access 文件时会读取数据库签名，提示 MDB（Jet 3 / Jet 4）或 ACCDB。可在兼容版本的 Access 中使用已知密码打开数据库。[Microsoft Access MDB 文件格式说明](https://www.loc.gov/preservation/digital/formats/fdd/fdd000462.shtml)

RAR/7z 的 ZIP 副本仅保留文件内容和相对名称，不保留原始压缩格式、时间戳、权限及其他归档元数据。拒绝不安全的相对路径；不会把归档路径直接解压到磁盘。ZIP 仅验证所选项目，不能推断其他项目的密码。

文件内容校验的强度取决于格式。CRC32 不是密码学完整性认证，PDF 和部分旧 Office 没有全文件认证。原文件 SHA-256 用于检查相对于导入时是否变化，不能证明导入之前没有被修改。

## 资源和操作限制

- Apple 文件解析上限为 128 MiB。iWork 导出时累计读取的 ZIP 成员展开数据（含嵌套 Index.zip）也以 128 MiB 为上限。

- 不支持分卷、自解压、证书/IRM、特殊或多流 7z 编码链。对于没有密码检查字段的 RAR5、带盐 7z 等会明确拒绝，不生成猜测的验证数据。
- ZIP 中央目录 ≤16 MiB，最多 20000 项；7z 文件头 ≤2 MiB。7z 的 8 MiB 限制针对提交给 Hashcat 的验证密文与 CRC 数据范围，不是整个压缩包的大小；仅使用真实 CRC 校验，不采用已不受 Hashcat 支持的 type-128 填充猜测。若块首文件本身过大或没有独立 CRC，仍会明确拒绝。ZIP64 解决 64 位偏移/大小读取，不解除 Hashcat 验证块限制。
- 大固实包的验证记录明确标记“所选文件”，不证明其他文件或其他压缩块使用相同密码；完整导出仍要求全包逐项校验，并保留 1 GiB / 20000 项上限。超出时请用原软件输入密码打开。
- 独立验证子进程限时 120 秒，可随时取消。7z 解码器内存配置为 128 MiB，单线程读取；归档输出总量 ≤1 GiB、最多 20000 项；RAR 导出单项 ≤128 MiB；Office/PDF ≤128 MiB。
- 原文件按 SHA-256 在导入前后、验证前后核对。失败不生成“已验证”记录；导出再次验证并以不覆盖方式提交新文件。
- 旧任务需要重新导入原文件，才能创建本版的验证记录。
- Apple 格式：iTunes 备份的密码只用于验证备份清单（不还原备份内容）；钥匙串只验证主密钥（不导出解密钥匙串）；iWork 验证通过后可导出解密副本（外层 ZIP 去除 `.iwpv2`/`.iwph` 并解密 `.iwa`，保留原格式），不支持的整包成员会原样复制。iWork ‘09 等旧格式仅能做校验值比对，不提供解密导出。

## 固定回归样本

`tests/fixtures/import` 仅含合成和公开许可的测试数据。覆盖 ZIP/ZIP64、RAR3/RAR5 内容/文件名加密、7z Copy/LZMA/LZMA2、Office 标准/Agile/旧 RC4、PDF R2–R6。来源见该目录上级 README 和 THIRD_PARTY.md。

```sh
cargo build --locked --bin extract-check --bin verify-check
python3 scripts/file-verification-tests.py
# 需要本机可用的 Hashcat 和计算后端；HASHHELM_ENGINE 可指定原生引擎。
python3 scripts/archive-recovery-tests.py
```

前一项检查错误密码、正确密码、独立子进程、解密导出、禁止覆盖和原文件变化；后一项实际搜索新增归档的已知测试密码。Windows 已运行，macOS/Linux 的同一验证流程纳入四个原生 CI 任务，尚待对应机器执行结果。

## VeraCrypt 文件容器（0.11）

使用 Hashcat 8.0 新文本模式 `$veracrypt$盐$加密卷头`：RIPEMD-160 29411–29413、SHA-512 29421–29423、Whirlpool 29431–29433、SHA-256 29451–29453、Streebog 29471–29473、BLAKE2s 29491–29493。后缀 1/2/3 对应 XTS 总密钥长度 512/1024/1536 bit。模式会尝试对应级联长度的受支持算法，不从随机卷头猜测 PRF 或加密算法。

支持普通、隐藏、普通备份和隐藏备份卷头；默认只读 512 字节及密钥文件前 1 MiB，不为导入而扫描整个大型容器。按用户所选参数准备输入，并按目标匹配 Hashcat 模式。密钥文件和 PIM 会明确出现在参数预览中，PIM 注记与密码分开显示和复制。

原文件验证支持这些 PBKDF2 PRF 和 AES、Serpent、Twofish、Camellia、Kuznyechik 单算法及其两/三级联，通过 VERA 和双 CRC32 验证卷头。指纹范围明确为卷头，不验证数据区，不导出解密磁盘映像。物理设备、系统/boot 模式、Argon2id、TrueCrypt 兼容卷及未知密钥文件内容不在此界面的支持范围，完整命令仍保留 Hashcat 本身的能力。

验证样本为公开 Hashcat 8.0 ST_HASH/ST_PASS 和 OpenSSL 生成的合成卷头，来源记录在 tests/fixtures/containers/manifest.json；未使用用户案件。

大型固实块回归：`python scripts/large-seven-tests.py`。该测试用 7-Zip 生成公开测试数据，再验证真实 Hashcat 匹配与独立 CRC。7-Zip 只用于开发测试，产品导入不需要安装它。实现参考 [7z2hashcat 的块首 CRC 前缀提取](https://github.com/philsmd/7z2hashcat)及固定版 Hashcat 11600。

## 哈希工具与 Hash Recipe

算法库来自用户所选引擎的 `--example-hashes --machine-readable`，不是固定的支持承诺。捆绑 Hashcat 8.0.0 当前返回 728 个模式，涵盖原始/带盐哈希、操作系统、数据库、密码管理器、钱包、私钥、网络协议、文档、归档和磁盘加密。某种哈希模式可用，不代表能直接拖入对应软件的原文件；未集成本机提取器的类型需要先用该格式的提取工具取得哈希。

识别调用原生 `--identify`，可能同时返回多个算法。创建任务前通过 `--left` 和独立空结果库检查全部输入；检查不启动 GPU 搜索。哈希工具接收最多 2 MiB、20,000 条不同的 UTF-8 文本，去除 BOM、空行和完全重复行，保留盐中的空格；大型哈希列表仍可从原有任务入口导入。

组合器使用模式 4000 `--hash-recipe`，支持已知盐、第二份盐、Pepper、用户名、迭代次数。摘要和字段用引擎要求的 `*` 拼接。自定义表达式的语法由引擎检查；内层 hex 与 `_bin` 字节语义不同。未知盐、Pepper、未知算法不能凭借界面自动推断；专用算法模式可能比通用 Recipe 更快。

Hashcat Recipe 对长摘要按其原生规则比较部分摘要，不构成完整原文件验证。外部哈希结果显示为引擎匹配，仍需在来源应用中验证。格式选项、表达式和原生参数保留在任务/队列/恢复记录中；可复用策略模板只迁移搜索策略，沿用当前目标的格式选项。

模式 4000 的新任务按阶段隔离结果库，避免同一摘要在不同表达式下复用到错误密码；查看结果时合并各阶段记录。`--show` 返回的 `$HEX[...]` 包装只解码一层，保留原始返回表示，不递归解释密码文本。
