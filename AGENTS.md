# AGENTS.md — hell-mon

このリポジトリに固有のルールで、ルールの正本。全プロジェクト共通のルールは [AGENTS-miru.md](AGENTS-miru.md) にあり、このファイルを補う。作業の前に両方を読む。

@AGENTS-miru.md

## ルールの優先順位
- このファイルと AGENTS-miru.md が違うときは、このファイルに従う。このファイルに無いことは AGENTS-miru.md に従う
- AGENTS-miru.md の `[ ]` の空欄（概要、構成・コマンド、変更前の確認が必要な箇所、ADR の場所）は、プロジェクトごとに決める項目。このファイルに書いた内容を使い、書いていない項目は無いものとして扱う
- AGENTS-miru.md は編集しない。直すのはユーザーだけ。プロジェクト固有のことはこのファイルに書く

## 概要
- 目的：サーバーに届く攻撃や不審なアクセスのログを集めて数え、ブラウザ、REST API、MCP から確かめられるようにする
- 関連文書：構成、使い方、開発の手順は [README.md](README.md)、設定の項目は [docs/config.md](docs/config.md)

## 構成・コマンド
- 言語・実行環境：Rust（1.94 以上）、画面は React + Vite（Node.js 22）
- 書式と静的解析：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`
- テスト：`cargo test --workspace --locked`
- 画面の型検査とビルド：`cd web && npm ci && npm run build`

## ブランチ
- 作業は `develop` から切ったブランチで行い、`develop` へのプルリクエストにする。`main` はリリースしたものだけで、直接は変えない

## 文書
- README は README.md（日本語）の 1 つ。英語の README、仕様書、changelog はまだ無い
- 公開しているリポジトリなので、実際のアドレス、ホスト名、ユーザー名を書かない。フィクスチャの行は README の「開発」のとおりに置き換えてから入れる
