# Kaname i18n 第1段報告 — en/ja 土台の再構築

日付: 2026-12-01  
ブランチ: `feat/i18n-rebuild-stage1`  
基点: 現行 `main` (`d3c61a5`)

## 実施内容

### i18n 基盤

- `src/i18n/locales/ja.json` / `src/i18n/locales/en.json` に文言カタログを追加した。
- `src/i18n/index.ts` に以下を実装した。
  - `t(key, params)` によるキー参照と `{{name}}` 形式の変数展開
  - `currentLocale()` による Solid のリアクティブな再描画
  - `setLocale()` による切替、`<html lang>` 更新、永続化
  - `normalizeLocale()` / `resolveLocale()` による言語判定
  - `translateBackendKey()` によるバックエンド返却キーの翻訳
- 言語判定は要求どおり **保存済み設定 (`localStorage.kaname.locale`) > OS/ブラウザ言語 (`navigator.languages` / `navigator.language`) > 英語**。
- 外部依存は追加していない。Solid/Vite/TypeScript の既存依存だけで実装した。

### 設定画面と言語切替

- `src/ui/Settings.tsx` を新設し、下部ナビゲーションに「設定 / Settings」を追加した。
- 日本語・English を切り替えると、再読み込みなしで表示言語と `<html lang>` が変わる。
- 保存に失敗した場合は失敗表示を出す。永続化は localStorage に限定される。

### キー化した範囲

第1段として、利用者が常時見る主要範囲とバックエンド連携キーを対象にした。

- アプリ起動/起動エラー/再起動
- 下部ナビゲーション: 受信トレイ、作成、サーバ接続、セキュリティ、ファイル解析、設定
- 受信箱:
  - 状態表示、検索欄、空表示、読み込み表示、追加読み込み
  - オフライン表示、保存失敗、一覧エラー
  - 差出人なし、今日/昨日/曜日など相対日時の文言
- メール詳細:
  - BEC 警告、検出シグナル、本人確認、添付警告、機微情報
  - deepfake 補助文、添付ダウンロード、復号済み本文、本文解析注意、ゴミ箱/閉じる
- OOBV セレモニー:
  - 開始/入力/照合中/再試行などの操作文言
  - `oobv_verify` が返す `message_i18n_key` (`oobv.result.*`) の翻訳
  - `OpenedEmail` の OOBV 推奨文を `oobv_message_key` で翻訳
- 作成画面:
  - `oobv_recommend` が返す `message_i18n_key` に基づく助言文言

### Rust / IPC 側の変更

- `crates/kaname-ui/src/commands.rs` の `ImportedEmail` に `oobv_message_key: String` を追加した。
- `oobv_level` から `oobv.recommend.none` / `optional` / `strong` を返す。
- 既存の `oobv_message` は後方互換と監査用に残し、日本語の完成文自体は変更していない。
- `oobv_verify` 側には既存の `message_i18n_key` があったため、暗号・認証ロジックには触れず、フロントエンドでそのキーを表示文言へ変換するようにした。

### E2E モック

- `e2e/tauri-mock.ts` に `uiLocale?: "ja" | "en" | null` を追加した。
- 既定は保存済み設定 `ja` とし、既存の日本語 UI を前提にした検査を維持した。
- `uiLocale: null` のときだけ保存済み設定を外し、OS/ブラウザ言語による初期判定を検証できるようにした。
- `oobv_recommend` モックは `level` に対応する `message_i18n_key` を返すようにした。

### ドキュメント

- `CLAUDE.md` の「UI 文字列」節を、i18n 再構築後の正規配置と残存範囲に合わせて更新した。
- `CHANGELOG.md` の `[Unreleased]` に今回の追加を記録した。

## 残りの未対応範囲

第1段の範囲外として、以下には日本語ハードコードが残っている。

- オンボーディング画面
- サーバ接続画面
- セキュリティダッシュボード
- ファイル解析画面の大部分
- 作成画面の入力ラベル/送信操作の大部分
- バックエンドや既存 Rust エラーの人間可読文字列の多く
- HTML 本文解析で生成される `render_risks` 等、クレート内部で生成される日本語文言
- 検出シグナル・添付リスク・DLP 所見など、既にデータとして返ってくる日本語文字列
- localStorage を使えない環境での設定永続化、OS アカウント単位の設定同期

## 追加した依存と理由

- 新規外部依存: **なし**
- 理由: 2言語・少数キーの第1段では、既存の Solid signal と Vite の JSON import で十分であり、i18n ライブラリ追加による攻撃面・依存更新コストを避けた。

## 検証結果

### Rust

対象クレート `kaname-ui` のみ、要求どおり実行した。

```text
LIBCLANG_PATH=/home/hatch/tools/libclang18/usr/lib/llvm-18/lib \
LD_LIBRARY_PATH=/home/hatch/tools/libclang18/usr/lib/llvm-18/lib \
BINDGEN_EXTRA_CLANG_ARGS="-I/usr/lib/gcc/x86_64-linux-gnu/13/include -I/usr/include" \
cargo test --offline -p kaname-ui
```

結果:

```text
test result: ok. 64 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
Doc-tests: 0 passed; 0 failed
```

`cargo fmt --check` 相当の整形確認済み。テスト件数は減らしていない。`oobv_message_key` には既存テスト内へ追加 assertion を入れた。

### フロントエンド単体テスト

```text
npm run test:unit -- --reporter=dot
```

結果:

```text
Test Files  3 passed (3)
Tests       26 passed (26)
```

内訳:

- 既存 `app.test.ts`: 6 件を維持
- 既存 `ui-error-honesty.test.tsx`: 7 件を維持
- 新規 `i18n.test.tsx`: 13 件を追加

新規テストで以下を固定した。

- en/ja のキー集合一致
- ロケール JSON が文字列として読み込めること
- BCP 47 風タグの正規化
- 保存済み設定 > OS 言語 > 英語の優先順位
- 未対応言語の英語フォールバック
- `setLocale` による保存、`<html lang>` 更新、表示文言切替
- OOBV のバックエンドキー翻訳と未知キーの扱い
- キーがない backend メッセージを文言変更せず表示する互換経路

### TypeScript / Lint / Build

```text
npm run typecheck -- --pretty false   # 合格
npm run lint                          # 合格
npm run build                         # 合格
```

`npm run build` では `tsc && vite build` が成功し、本番バンドル生成まで確認した。

### Playwright E2E

```text
npx playwright test --project="Chromium (Desktop)"
```

結果:

```text
20 passed
```

主な追加分:

- 保存済み `ja` が OS の `en-US` より優先されること
- 保存済み設定がない場合に OS の `en-US` が初期英語 UI へ反映されること
- 設定画面で日本語/英語を切り替えると、見出し・ナビゲーション・`<html lang>` が実際に変わること

既存 E2E の assertion は削除していない。日本語固定を前提にしていた検査は、モックの保存済み設定を `ja` にすることで同等の検査として維持し、優先順位と英語切替の assertion を追加した。

## 未検証 / 注意事項

- 実機の Tauri アプリ起動は未実施。検証は Vitest、Vite production build、Playwright の Tauri IPC モックで行った。
- Playwright は Chromium (Desktop) のみ実行。Firefox/WebKit プロジェクトは未実行。
- `cargo test` は要求に合わせて変更対象の `kaname-ui` のみ実行。workspace 全体の `cargo nextest run --workspace` は未実行。
- 実 OS ごとの `navigator.languages` の値差異、OS アカウント単位の言語設定同期は未検証。
- 既存 backend 文字列のうち検出シグナルやエラーメッセージなどデータ生成文言は未翻訳。英語 UI でも日本語が混ざる可能性がある。
