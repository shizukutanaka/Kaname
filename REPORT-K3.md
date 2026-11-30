# REPORT-K3 — 画面の失敗表示・案内の正直化・README 実態合わせ

作業ブランチ: `fix/ui-error-honesty`  
基点: `80735bb` (現行 main)

## 変更点の概要

変更ファイルは対象 5 件とその検証に必要な範囲のみ:

- `src/ui/Inbox.tsx`
- `src/ui/SecurityDashboard.tsx`
- `src/ui/Onboarding.tsx`
- `README.md`
- `src/__tests__/ui-error-honesty.test.tsx` (新規: 今回の挙動を固定する UI テスト)

暗号プリミティブ、通信層、データ層、Rust 側コマンドの振る舞いは変更していない。

## 対象ごとの直し方

### 1. ゴミ箱移動の失敗が画面に出ない

- `EmailDetailPanel` にゴミ箱移動専用の `trashError` を追加した。
- `mail_trash` 失敗時は、メール本文の有無に関係なくツールバー直下の既存バナー形式で
  `ゴミ箱への移動に失敗しました: <理由>` を表示する。
- `openError` は従来どおり `mail_open` 失敗専用とし、ゴミ箱移動失敗と混線しないようにした。
- 別メールを開いたとき、または再試行開始時に古い失敗表示を消す。

### 2. セキュリティ画面のボタンが失敗理由を表示しない

`SecurityDashboard` の次の操作で、失敗理由を画面上の操作結果表示に出すようにした。

- モデルダウンロード + LLM 起動 (`ai_model_download` → `ai_llm_start`)
- LLM 起動 (`ai_llm_start`)
- MLS 初期化 (`mls_init`)
- KeyPackage 表示 (`mls_key_package`)

表示形式は既存の `mlsMsg` と同じ小さい成功/失敗メッセージに倣い、AI 側にも同型の `aiMsg` を置いた。
メッセージは状態取得用の `<Show>` の外に出したため、操作後の状態再取得に失敗しても失敗理由自体は消えない。
成功時も従来の MLS 操作と同じく短い成功メッセージを出す。

### 3. オンボーディングの「後で設定する」が保存されない

- 「後で設定する」でも既存の `settings_save_onboarding` を呼ぶようにした。
- 保存に成功した場合だけ `onComplete` を呼ぶ。
- 保存失敗時は完了したふりをせず、理由を画面に表示する。Store が開けない等で保存できなかった場合は、
  従来どおり次回起動でもオンボーディングが出る正直な挙動を維持する。
- 通常の「始める → 完了」導線には手を入れていない。

### 4. README の Speed 節が未実装機能を実装済みと書いている

以下 4 機能を「設計上の目標であり、現行の UI・IPC コマンドには未実装」と明示した。

- 送信者スクリーナー
- スマートトリアージ
- スヌーズ + Reply Later
- ⌘K コマンドパレット

Speed 節以外の看板記述には触れていない。

### 5. 「AI アクセス監査ログ」が常時空なのに保証文言が常時表示される

- 画面のバッジを「取得コマンドは未実装」に変更した。
- 空状態の文を「AI アクセス単位の監査は製品経路に接続されておらず、取得コマンドも未実装です」に変更した。
- 常時表示されていた次の保証文言を外した。
  - AI がアクセスしたのは各メール1通のみ
  - 受信箱全体へのアクセスなし
  - 全アクセスをハッシュチェーンで証明
- 代わりに、AI アクセス単位の監査が製品経路に未接続であることと、実装済みの操作監査は
  下の「監査証跡」を参照することを表示する。
- README の「AI アクセス監査ログ」節も同じ実態に合わせた。取得コマンド自体は実装していない。

補足: `kaname-ai::threat_intel` には AiAccessController の実装が残っているが、製品経路に接続されていない。
そのため「監査機能そのものが完全に存在しない」とは書かず、「製品経路に接続されていない」表現にした。

## テスト結果

### Rust

```bash
env LIBCLANG_PATH="$HOME/tools/libclang18/usr/lib/llvm-18/lib" \
    LD_LIBRARY_PATH="$HOME/tools/libclang18/usr/lib/llvm-18/lib" \
    BINDGEN_EXTRA_CLANG_ARGS="-I/usr/lib/gcc/x86_64-linux-gnu/13/include -I/usr/include" \
    cargo test -p kaname-ui
```

結果: 合格

- 64 passed
- 0 failed
- doc-tests: 0件

初回ビルドを含め 29分51秒。失敗はないため pristine main との対照確認は不要だった。

### フロントエンド

```bash
npx vitest run
```

結果: 合格

- Test Files: 2 passed
- Tests: 13 passed
  - 既存 `app.test.ts`: 6件
  - 新規 `ui-error-honesty.test.tsx`: 7件

新規テストでは次を固定した。

- 本文を開いた状態で `mail_trash` が失敗しても理由が見える
- モデルダウンロード失敗理由が見える
- LLM ロード失敗理由が見える
- MLS 初期化失敗理由が見える
- KeyPackage 表示失敗理由が見える
- 「後で設定する」が保存成功後にだけ完了する
- スキップ保存失敗時に完了せず理由が見える
- AI アクセス監査の未接続/未取得表示になり、旧保証文言が出ない

### 追加の静的検証

```bash
npm run typecheck
npm run lint
git diff --check
```

結果: すべて合格。

## 未検証

- 実際の Tauri ランタイム上での手動操作、実 JMAP サーバ、実モデルダウンロード、実 MLS ストアを使った End-to-End 検証はしていない。
- Playwright の E2E は今回の指示どおり対象外。
- 画面表示は jsdom 上の実コンポーネント描画テストで確認したが、WebKit/WebView 上の見た目・スクリーンショット確認はしていない。
