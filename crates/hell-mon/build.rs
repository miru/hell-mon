//! 画面のファイル (`web/dist`) をバイナリに埋め込むための準備。
//! まだ画面をビルドしていなくても Rust 側がビルドできるように、空のフォルダを用意する。

use std::path::Path;

fn main() {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/dist");
    std::fs::create_dir_all(&dist).expect("web/dist を作れない");
    println!("cargo:rerun-if-changed=../../web/dist");
}
