//! Bounded, read-only Hashcat format discovery and validation. Never invokes a shell.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const MAX_INPUT: usize = 2 * 1024 * 1024;

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FormatOptions {
    pub recipe: String,
    pub username: bool,
    pub hex_salt: bool,
    pub separator: String,
}

impl FormatOptions {
    pub fn args(&self, mode: Option<u32>) -> Result<Vec<String>, String> {
        let mut args = Vec::new();
        if self.recipe.len() > 4096 || self.recipe.contains(['\0', '\n', '\r']) {
            return Err("哈希表达式过长或包含换行".into());
        }
        if mode == Some(4000) {
            if self.recipe.trim().is_empty() {
                return Err("模式 4000 需要 Hash Recipe 表达式".into());
            }
            args.extend(["--hash-recipe".into(), self.recipe.clone()]);
        }
        if self.username {
            args.push("--username".into());
        }
        if self.hex_salt {
            args.push("--hex-salt".into());
        }
        if !self.separator.is_empty() {
            if self.separator.len() != 1 || !self.separator.as_bytes()[0].is_ascii_graphic() {
                return Err("分隔符需为一个可见 ASCII 字符".into());
            }
            args.extend(["--separator".into(), self.separator.clone()]);
        }
        Ok(args)
    }
}

fn query(
    exe: &Path,
    data: &Path,
    args: &[String],
    cancel: &AtomicBool,
) -> Result<std::process::Output, String> {
    let cache = data.join("cache");
    std::fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
    let mut command = Command::new(exe);
    command
        .current_dir(crate::platform::engine_workdir(exe))
        .args(["--quiet", "--logfile-disable", "--cache-path"])
        .arg(cache)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::engine::query_input(command, cancel, Duration::from_secs(60), &[])
}

fn failure(output: &std::process::Output) -> String {
    let message = String::from_utf8_lossy(&output.stderr);
    if message.trim().is_empty() {
        format!("Hashcat 格式检查失败：{}", output.status)
    } else {
        message.chars().take(2400).collect()
    }
}

pub fn catalog(exe: &Path, data: &Path, cancel: &AtomicBool) -> Result<Value, String> {
    let output = query(
        exe,
        data,
        &["--example-hashes".into(), "--machine-readable".into()],
        cancel,
    )?;
    if !output.status.success() {
        return Err(failure(&output));
    }
    let modes: BTreeMap<String, Value> = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("引擎不支持结构化算法库：{e}"))?;
    let mut rows = Vec::new();
    for (id, value) in modes {
        let mode = id.parse::<u32>().map_err(|_| "引擎返回无效算法编号")?;
        let mut row = json!({"mode":mode});
        for key in [
            "name",
            "category",
            "slow_hash",
            "is_salted",
            "is_deprecated",
            "deprecated_notice",
            "usage_notice",
            "advice_notice",
            "example_hash_format",
            "example_hash",
            "example_pass",
            "password_len_min",
            "password_len_max",
            "salt_len_min",
            "salt_len_max",
            "autodetect_enabled",
        ] {
            if let Some(v) = value.get(key) {
                // Large binary formats do not make useful copyable text examples.
                if v.as_str().is_some_and(|s| s.len() > 65536) {
                    continue;
                }
                row[key] = v.clone();
            }
        }
        rows.push(row);
    }
    rows.sort_by_key(|v| v["mode"].as_u64());
    Ok(json!(rows))
}

pub fn read_text(input: &Value) -> Result<String, String> {
    let text = if let Some(path) = input
        .get("path")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
        if !meta.is_file() || meta.len() > MAX_INPUT as u64 {
            return Err(
                "哈希工具接收 2 MiB 以内的 UTF-8 文本；更大文件请用新建任务直接导入".into(),
            );
        }
        // Take limits actual reads too, if the file grows after metadata inspection.
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|e| e.to_string())?
            .take((MAX_INPUT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        String::from_utf8(bytes).map_err(|_| "哈希文本需使用 UTF-8 编码")?
    } else {
        input["text"].as_str().unwrap_or("").to_owned()
    };
    if text.len() > MAX_INPUT || text.contains('\0') {
        return Err("哈希文本超过 2 MiB 或包含空字符".into());
    }
    let mut lines = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.trim_start_matches('\u{feff}').lines() {
        // Salts and account names may contain significant leading/trailing spaces.
        if !line.is_empty() && seen.insert(line) {
            lines.push(line);
        }
        if lines.len() > 20000 {
            return Err("哈希工具每次最多处理 20,000 条不同哈希".into());
        }
    }
    if lines.is_empty() {
        return Err("请填写哈希文本或选择哈希文件".into());
    }
    Ok(lines.join("\n") + "\n")
}

pub fn identify(
    exe: &Path,
    data: &Path,
    input: &Value,
    options: &FormatOptions,
    cancel: &AtomicBool,
) -> Result<Value, String> {
    std::fs::create_dir_all(data).map_err(|e| e.to_string())?;
    let text = read_text(input)?;
    let mut file = tempfile::NamedTempFile::new_in(data).map_err(|e| e.to_string())?;
    file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    let mut args = options.args(None)?;
    args.extend([
        "--identify".into(),
        "--machine-readable".into(),
        file.path().to_string_lossy().into_owned(),
    ]);
    let output = query(exe, data, &args, cancel)?;
    // Hashcat exits 255 on an unrecognized format; distinguish it from a useful empty result.
    if !output.status.success() {
        return Err(failure(&output));
    }
    let mut modes = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|s| !s.is_empty())
    {
        modes.push(line.parse::<u32>().map_err(|_| "引擎返回无效识别结果")?);
    }
    modes.sort_unstable();
    modes.dedup();
    Ok(json!({"modes":modes,"count":text.lines().count()}))
}

pub fn prepare(
    exe: &Path,
    data: &Path,
    input: &Value,
    mode: u32,
    options: &FormatOptions,
    cancel: &AtomicBool,
) -> Result<Value, String> {
    let text = read_text(input)?;
    let folder = data.join("hashes");
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let mut target = tempfile::Builder::new()
        .prefix("target-")
        .suffix(".hash")
        .tempfile_in(&folder)
        .map_err(|e| e.to_string())?;
    target
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())?;
    let pot = tempfile::NamedTempFile::new_in(data).map_err(|e| e.to_string())?;
    let mut args = options.args(Some(mode))?;
    args.extend([
        "-m".into(),
        mode.to_string(),
        "--left".into(),
        "--outfile-json".into(),
        "--potfile-path".into(),
        pot.path().to_string_lossy().into_owned(),
        target.path().to_string_lossy().into_owned(),
    ]);
    let output = query(exe, data, &args, cancel)?;
    if !output.status.success() {
        return Err(failure(&output));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: Result<Vec<Value>, _> = stdout
        .lines()
        .filter(|s| !s.trim().is_empty())
        .map(serde_json::from_str)
        .collect();
    let accepted = parsed.as_ref().map(|rows| rows.len()).unwrap_or(0);
    // --quiet still writes parse warnings to stdout. Counting plain lines can
    // accidentally accept a malformed batch; require only JSON hash records.
    if accepted == 0
        || accepted > text.lines().count()
        || !output.stderr.is_empty()
        || !parsed.as_ref().is_ok_and(|rows| {
            rows.iter()
                .all(|row| row["hash_hex"].is_string() && row["password_hex"] == "")
        })
    {
        return Err(format!(
            "格式检查未完整通过（输入 {} 条，接受 {} 条）。{}\n{}",
            text.lines().count(),
            accepted,
            String::from_utf8_lossy(&output.stderr)
                .chars()
                .take(1800)
                .collect::<String>(),
            if parsed.is_err() {
                stdout.chars().take(1800).collect::<String>()
            } else {
                String::new()
            }
        ));
    }
    if cancel.load(Ordering::SeqCst) {
        return Err("格式检查已取消".into());
    }
    let (_, path) = target.keep().map_err(|e| e.to_string())?;
    Ok(
        json!({"path":path,"mode":mode,"count":accepted,"inputCount":text.lines().count(),"options":options}),
    )
}

/// Read only named result libraries within this workspace, retaining recipe provenance.
pub fn results(
    exe: &Path,
    data: &Path,
    target: &Path,
    sources: &Value,
    cancel: &AtomicBool,
) -> Result<Vec<Value>, String> {
    let sources = sources
        .as_array()
        .filter(|v| !v.is_empty() && v.len() <= 100)
        .ok_or("结果查询来源无效")?;
    let mut seen = std::collections::HashSet::new();
    let mut queried = std::collections::HashSet::new();
    let mut entries = Vec::new();
    for source in sources {
        if !queried.insert(source.to_string()) {
            continue;
        }
        let mode = source["mode"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or("无效的哈希类型")?;
        let name = source["potfileName"].as_str().ok_or("结果库名称无效")?;
        if name.len() <= 8
            || name.len() > 110
            || !name.ends_with(".potfile")
            || !name[..name.len() - 8]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("结果库名称无效".into());
        }
        let options: FormatOptions =
            serde_json::from_value(source.get("options").cloned().unwrap_or(json!({})))
                .map_err(|e| e.to_string())?;
        for mut entry in crate::engine::results_with_options(
            exe,
            target,
            mode,
            &data.join(name),
            &options,
            cancel,
        )? {
            entry["hash_mode"] = json!(mode);
            if mode == 4000 {
                entry["recipe"] = json!(options.recipe);
            }
            let key = json!([
                entry["hash_mode"],
                entry["recipe"],
                entry["hash_hex"],
                entry["filename_hex"],
                entry["username_hex"],
                entry["password_hex"]
            ])
            .to_string();
            if seen.insert(key) {
                entries.push(entry);
            }
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn input_preserves_salt_spaces_and_deduplicates() {
        assert_eq!(
            read_text(&json!({"text":"\u{feff}abc: salt \r\nabc: salt \r\n\n"})).unwrap(),
            "abc: salt \n"
        );
        assert!(read_text(&json!({"text":"x\0y"})).is_err());
        assert!(read_text(&json!({"text":""})).is_err());
    }
    #[test]
    fn result_libraries_cannot_escape_workspace() {
        let cancel = AtomicBool::new(false);
        for name in [
            "../secret.potfile",
            "C:\\other.potfile",
            ".potfile",
            "a/b.potfile",
            "something.json",
        ] {
            let source = json!([{"mode":"0","potfileName":name}]);
            assert!(
                results(
                    Path::new("missing"),
                    Path::new("."),
                    Path::new("missing"),
                    &source,
                    &cancel
                )
                .unwrap_err()
                .contains("结果库名称")
            );
        }
    }
    #[test]
    fn format_options_are_literal_and_bounded() {
        let opt = FormatOptions {
            recipe: "md5(pass . 'a b')".into(),
            username: true,
            separator: "|".into(),
            ..Default::default()
        };
        assert_eq!(
            opt.args(Some(4000)).unwrap(),
            [
                "--hash-recipe",
                "md5(pass . 'a b')",
                "--username",
                "--separator",
                "|"
            ]
        );
        assert!(!opt.args(Some(0)).unwrap().contains(&"--hash-recipe".into()));
        assert!(FormatOptions::default().args(Some(4000)).is_err());
        assert!(
            FormatOptions {
                separator: "\n".into(),
                ..Default::default()
            }
            .args(None)
            .is_err()
        );
    }
}
