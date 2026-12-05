//! Mac の rsyslog が書く日ごとのフォルダを読む。
//!
//! 置き場は `<root>/YYYY/MM/DD/<プログラム名>.log`。ホストごとに分けた置き場
//! (`<root>/<ホスト名>/YYYY/MM/DD/<プログラム名>.log`。hell-mon の受け口が書く形) も読める。ファイルは追記されるだけで、
//! 日が変わると新しいフォルダに移る。どこまで読んだかはバイト位置で覚える。

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};

/// 見つけたログファイル
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFile {
    pub path: PathBuf,
    /// `<root>` からの相対パス (`2026/12/02/kernel.log`)。チェックポイントのキー
    pub key: String,
    /// ファイル名から取ったプログラム名
    pub program: String,
    /// ホストごとに分けた置き場のとき、フォルダの名前から取ったホスト名
    pub host: Option<String>,
}

/// ホストごとに分けた置き場 `<root>/<ホスト名>/YYYY/MM/DD/*.log` を、ホストの名前順に返す。
/// キーは `<ホスト名>/2026/12/02/kernel.log`。名前が `.` で始まるフォルダ (rsyslog の作業場所など) と、
/// 数字だけの名前のフォルダ (日付の置き場を間違えて指したとき) は読まない。
pub fn discover_hosts(root: &Path, wanted: impl Fn(&str) -> bool) -> io::Result<Vec<LogFile>> {
    let mut hosts: Vec<(String, PathBuf)> = fs::read_dir(root)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_dir())
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?.to_owned();
            let skip = name.starts_with('.') || name.bytes().all(|b| b.is_ascii_digit());
            (!skip).then_some((name, p))
        })
        .collect();
    hosts.sort();
    let mut files = Vec::new();
    for (host, dir) in hosts {
        for mut file in discover(&dir, &wanted)? {
            file.key = format!("{host}/{}", file.key);
            file.host = Some(host.clone());
            files.push(file);
        }
    }
    Ok(files)
}

/// `<root>/YYYY/MM/DD/*.log` を日付の古い順に返す。`wanted` が偽を返すプログラム名は除く。
pub fn discover(root: &Path, wanted: impl Fn(&str) -> bool) -> io::Result<Vec<LogFile>> {
    let mut files = Vec::new();
    for year in numeric_dirs(root, 4)? {
        for month in numeric_dirs(&year, 2)? {
            for day in numeric_dirs(&month, 2)? {
                let mut logs: Vec<PathBuf> = fs::read_dir(&day)?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().is_some_and(|ext| ext == "log") && p.is_file())
                    .collect();
                logs.sort();
                for path in logs {
                    let Some(program) = path.file_stem().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if !wanted(program) {
                        continue;
                    }
                    let Some(key) = path
                        .strip_prefix(root)
                        .ok()
                        .and_then(|rel| rel.to_str())
                        .map(|s| s.replace('\\', "/"))
                    else {
                        continue;
                    };
                    files.push(LogFile {
                        program: program.to_owned(),
                        key,
                        path,
                        host: None,
                    });
                }
            }
        }
    }
    Ok(files)
}

/// 名前が `digits` 桁の数字だけのサブフォルダを、名前順に
fn numeric_dirs(dir: &Path, digits: usize) -> io::Result<Vec<PathBuf>> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.len() == digits && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    dirs.sort();
    Ok(dirs)
}

/// 1 行と、その行の直後のバイト位置
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub end_offset: u64,
}

/// ファイルを `offset` から行単位で読む。改行で終わっていない末尾 (書きかけの行) は返さない。
pub struct LineReader {
    reader: BufReader<File>,
    offset: u64,
    buf: Vec<u8>,
}

impl LineReader {
    pub fn open(path: &Path, offset: u64) -> io::Result<Self> {
        let mut file = File::open(path)?;
        // ファイルが覚えている位置より短ければ、作り直されたとみなして先頭から読む
        let offset = if file.metadata()?.len() < offset {
            0
        } else {
            offset
        };
        file.seek(SeekFrom::Start(offset))?;
        Ok(LineReader {
            reader: BufReader::with_capacity(1 << 16, file),
            offset,
            buf: Vec::new(),
        })
    }

    /// 読み始めた位置 (`open` に渡した位置か、ファイルが短かったときは 0)
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// 次の行。ファイルの終わり、または書きかけの行に達したら `None`
    pub fn next_line(&mut self) -> io::Result<Option<Line>> {
        self.buf.clear();
        let n = self.reader.read_until(b'\n', &mut self.buf)?;
        if n == 0 || self.buf.last() != Some(&b'\n') {
            return Ok(None);
        }
        self.offset += n as u64;
        let bytes = &self.buf[..n - 1];
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        Ok(Some(Line {
            text: String::from_utf8_lossy(bytes).into_owned(),
            end_offset: self.offset,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn discovers_dated_files_in_order() {
        let dir = tempfile::tempdir().unwrap();
        for rel in [
            "2026/12/02/kernel.log",
            "2026/12/02/audispd.log",
            "2026/12/01/kernel.log",
            "2026/12/02/kernel.log.gz",
            ".rsyslog/state.log",
            "2026/x/02/kernel.log",
        ] {
            let p = dir.path().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "").unwrap();
        }
        let found = discover(dir.path(), |p| p == "kernel").unwrap();
        let keys: Vec<_> = found.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["2026/12/01/kernel.log", "2026/12/02/kernel.log"]);
        assert_eq!(found[0].program, "kernel");
    }

    #[test]
    fn discovers_per_host_folders() {
        let dir = tempfile::tempdir().unwrap();
        for rel in [
            "web1/2026/12/02/sshd.log",
            "helium/2026/12/01/kernel.log",
            "helium/2026/12/02/kernel.log",
            ".rsyslog/2026/12/02/kernel.log",
            "2026/12/02/kernel.log",
        ] {
            let p = dir.path().join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "").unwrap();
        }
        let found = discover_hosts(dir.path(), |_| true).unwrap();
        let got: Vec<_> = found
            .iter()
            .map(|f| (f.key.as_str(), f.host.as_deref().unwrap()))
            .collect();
        assert_eq!(
            got,
            [
                ("helium/2026/12/01/kernel.log", "helium"),
                ("helium/2026/12/02/kernel.log", "helium"),
                ("web1/2026/12/02/sshd.log", "web1"),
            ]
        );
    }

    #[test]
    fn reads_only_complete_lines_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        fs::write(&path, b"one\ntwo\r\nthr").unwrap();

        let mut r = LineReader::open(&path, 0).unwrap();
        assert_eq!(r.next_line().unwrap().unwrap().text, "one");
        let two = r.next_line().unwrap().unwrap();
        assert_eq!((two.text.as_str(), two.end_offset), ("two", 9));
        assert_eq!(r.next_line().unwrap(), None);

        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"ee\n\xff\n")
            .unwrap();
        let mut r = LineReader::open(&path, two.end_offset).unwrap();
        assert_eq!(r.next_line().unwrap().unwrap().text, "three");
        assert_eq!(r.next_line().unwrap().unwrap().text, "\u{fffd}");
        assert_eq!(r.next_line().unwrap(), None);
    }

    #[test]
    fn restarts_when_file_shrank() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.log");
        fs::write(&path, b"new\n").unwrap();
        let mut r = LineReader::open(&path, 100).unwrap();
        assert_eq!(r.offset(), 0);
        assert_eq!(r.next_line().unwrap().unwrap().text, "new");
    }
}
