# REPORT-K2 — fix/mls-audit-integrity

基点: `main` 8f69820 / 作業ブランチ: `fix/mls-audit-integrity`

## 変更点

1. **MLS 署名鍵の無言の再生成を禁止** (`crates/kaname-mls/src/lib.rs`)
   - `signer_pk` メタ行について、「行が無い = 初回生成」と「行はあるが読めない / openmls storage から秘密鍵を復元できない」を区別するようにした。
   - 後者は新規鍵を生成せず、`MlsMailError::Storage` で理由を返す。`INSERT OR REPLACE` による公開鍵の上書きは行わない。
   - 初回の鍵生成経路は変更していない。
   - 回帰テスト `永続化_壊れた署名鍵メタでは再生成せずエラーになる` を追加し、壊れた行が残ることも確認した。

2. **監査チェーン検証の `Err` を起動時警告の対象にした** (`crates/kaname-ui/src/commands.rs`)
   - `history_open` で `Ok(false)` だけでなく `Err` (`AuditChainBroken` を含む) も既存と同じ警告を出すようにした。
   - 判定を `audit_chain_verified` に切り出し、回帰テスト `audit_chain_verified_はerrも破損として扱う` を追加した。

3. **メール保存失敗を Inbox に表示** (`crates/kaname-ui/src/commands.rs`, `src/ui/Inbox.tsx`)
   - `record_received` / `save_message` のどちらかが失敗したメールに `save_failed` を付ける。
   - Inbox は `save_failed=true` の行数を数え、1件以上なら既存バナーと同じ通知形式で
     「ローカル履歴に保存できなかったメールが N 件あります」を表示する。正常時の表示は変えない。
   - なお `src-tauri` の既存 wrapper と `MailConnect` は `Vec<EmailRow>` を期待している。対象範囲外のファイルを変えずに後方互換を保つため、応答 envelope をオブジェクト化せず、件数は各行のフラグから正確に集計する形にした。ワイヤ上に `save_failed` が出ることは `email_rowは保存失敗フラグをipc応答に含める` で固定した。

4. **mls.db オープン時の整合性確認** (`crates/kaname-mls/src/lib.rs`)
   - `open_db` に `PRAGMA integrity_check` を追加し、history.db と同じく `ok` 以外または確認失敗を `MlsMailError::Storage` にした。
   - 鍵の生成・保管経路には触れていない。

5. **無言の読み捨てに warn を追加**
   - MLS 復元時の長さ不正な会話 ID 行 / Welcome 帳簿行のスキップに `tracing::warn!` を追加した。
   - 文体プロファイル保存値の JSON パース失敗に `tracing::warn!` を追加した。送信者文字列などの PII はログに出していない。従来どおり新規プロファイルへフォールバックする振る舞いは変えていない。

## テスト結果

実行コマンド:

```bash
LIBCLANG_PATH=$HOME/tools/libclang18/usr/lib/llvm-18/lib \
LD_LIBRARY_PATH=$HOME/tools/libclang18/usr/lib/llvm-18/lib \
BINDGEN_EXTRA_CLANG_ARGS='-I/usr/lib/gcc/x86_64-linux-gnu/13/include -I/usr/include' \
cargo test -p kaname-mls -p kaname-ui
```

結果:

- `kaname-mls`: **39 passed / 0 failed**
- `kaname-ui`: **64 passed / 0 failed**
- doc-tests: 両クレートとも 0 件、失敗なし

補助確認:

- `cargo fmt --all --check`: pass
- `git diff --check`: pass

## 未検証事項 / 注意事項

- `cargo clippy` は今回実行していない（`kaname-ui` 依存の `kaname-render` コンパイルが非常に重く、今回の検証では `cargo test` のビルドに 25 分かかった）。
- フロントエンドの `npm run typecheck` は `node_modules` がこの clone に無いため実行していない。Inbox の差分は既存の SolidJS signal/banner 構文に合わせた最小差分。
- 実 JMAP サーバと実 Store 障害を組み合わせた end-to-end の保存失敗注入は未検証。Rust 側のワイヤ形状テストと Inbox の集計ロジック確認に留まる。
- Store 未接続時は従来どおり保存処理自体をスキップする。今回の `save_failed` は `record_received` / `save_message` を実行して失敗した場合に付く。
- 監査警告については、tracing 出力の捕捉ではなく「`Err` を警告対象と判定する」純粋関数の回帰テストを追加した。
