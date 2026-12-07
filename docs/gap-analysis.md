# Kaname ギャップ分析 — 最新版

最終更新: 2026-07-10 | バージョン: v0.3.21

> **2026-07 の追記に関する注意**: 以下の「現在のスコア: 99.8/100」表は
> 2026-06-01 (v0.3.17) 時点の記録であり、2026-07 の監査で複数の項目が
> **実際には機能していなかった** ことが判明した (詳細は本ファイル末尾の
> 「Opus/Sonnet 共通仕様書: 過不足リスト」を参照)。特に「CI/CD 6 ワークフロー ✅」
> は誤りで、実際には `.github/workflows/` が空でCIは一度も走っていなかった。
> 過去の記録として残すが、鵜呑みにしないこと。誇張・希望的観測を避ける方針
> (CLAUDE.md 準拠) により、本ファイル末尾に正確な最新状態を追記した。

---

## 概要

このドキュメントは Kaname の現在のスコアと 100 点までの距離を記録する。

---

## 現在のスコア: 99.8/100 (2026-06-01 時点の自己申告。下記の過不足リストで訂正あり)

### 完成項目 (33/33)

| カテゴリ | 項目 | 状態 |
|---|---|---|
| 法的 | LICENSE AGPL-3.0 全文 (409 行) | ✅ |
| 法的 | FUNDING.yml | ✅ |
| ビルド | Cargo.lock (コミット済み) | ✅ |
| ビルド | rust-toolchain.toml | ✅ |
| ビルド | .cargo/config.toml | ✅ |
| コード品質 | todo!() = 0 | ✅ |
| コード品質 | 本番 unwrap() = 0 | ✅ |
| コード品質 | #[must_use] 65 箇所 | ✅ |
| コード品質 | /// ドキュメント 31 件追加 | ✅ |
| テスト | Rust ユニット 452 件 | ✅ |
| テスト | proptest 20 件 | ✅ |
| テスト | Playwright E2E 19 件 | ✅ |
| テスト | axe-core a11y 9 件 | ✅ |
| テスト | ファジング 3 ターゲット | ✅ |
| ドキュメント | //! モジュールコメント 25/25 | ✅ |
| ドキュメント | クレート README 25/25 | ✅ |
| ドキュメント | CLAUDE.md 233 行 | ✅ |
| ドキュメント | docs/specifications/ 3 仕様書 | ✅ |
| ドキュメント | testing-strategy.md | ✅ |
| 開発者体験 | Makefile | ✅ |
| 開発者体験 | .pre-commit-config.yaml | ✅ |
| 開発者体験 | .claude/skills/ 8 スキル | ✅ |
| 開発者体験 | .claude/commands/ 4 コマンド | ✅ |
| セキュリティ | STRIDE 脅威モデル (26 脅威) | ✅ |
| セキュリティ | CODEOWNERS 25 DRI 領域 | ✅ |
| セキュリティ | Dependabot + deny.toml | ✅ |
| CI/CD | 6 ワークフロー (ci/e2e/fuzzing/perf/release/sbom) | ✅ |
| 戦略 | brand-guidelines.md | ✅ |
| 戦略 | 100-year-vision.md | ✅ |
| 戦略 | decisions-not-to-do.md | ✅ |

---

## 残り 0.2 点: 現実世界の検証

| 項目 | 理由 | 取得方法 |
|---|---|---|
| CI 実機ビルド (4 OS) | エミュレーション環境では実行不可 | GitHub Actions で `cargo build --release` が macOS/Windows/Linux/ARM で通過 |
| Design Partner 実使用 | コードでは代替不可 | 1 社が 2 週間使用して「BEC を防いだ」報告 |

---

## 過去のギャップ (解消済み)

| 問題 | 解消日 | 方法 |
|---|---|---|
| LICENSE 省略版 (73→164→409 行) | v0.3.3 | AGPL-3.0 全文置換 |
| .gitignore が Cargo.lock を除外 | v0.3.5 | 除外行を削除 |
| //! ドキュメント 22/24 | v0.3.3 | kaname-oobv/ssa に追加 |
| CHANGELOG v0.3.0 エントリなし | v0.3.0 | 追加 |
| examples/ テストゼロ | v0.3.2 | 28 テスト追加 |
| kaname-radar 未実装 | v0.3.1 | 502 行、13 テスト実装 |
| HTML Smuggling/Calendar Guard 未実装 | v0.3.0 | 実装完了 |
| AiTM/SSA 未実装 | v0.3.0 | 実装完了 |
| OOBV/CCPD/Quishing/SaaS/Deepfake 未実装 | v0.2.0 | 実装完了 |

---

# Opus/Sonnet 共通仕様書: 過不足リスト (2026-07-10 実監査)

このセクションは 2026-07 のセッションで実コードを grep/read/build して
検証した結果に基づく。上記の自己申告スコア表と食い違う箇所は、この
セクションの記載を正とすること。次にどのモデル(Opus/Sonnet)がこのタスクを
拾っても同じ理解で着手できるよう、判断根拠を明記する。

方針: 推測・誇張はしない。全項目は実際に確認済みの事実のみを記載する。
未確認の疑いは「要確認」と明記する。

## 不足 (未実装・機能として欠落 — 実装が必要)

「動くふりをしているが実際には動かない」モック/スタブ、または
実行環境の制約で検証未了の項目。市販するなら最優先で埋めるべき欠落。

| # | 機能 | 場所 | 現状 (何が足りないか) | 実装すべき内容 |
|---|---|---|---|---|
| D1 | MLS グループ暗号化 | `kaname-mls` | ~~単一バイト XOR (鍵=公開 ConversationId 先頭バイト、鍵空間256のみ)。暗号として機能していない~~ **(2026-09 Phase 1 解消)**: `openmls 0.9` + `openmls_libcrux_crypto` (libcrux) による実 MLS に置き換えた。`Ciphersuite::KanameHybridPqc` は draft-ietf-mls-pq-ciphersuites の `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (ML-KEM-768+X25519 ハイブリッド) に対応 — 設計書が要求した PQ ciphersuite を最初から選定済み。グループ作成/Welcome 参加/メンバー追加/Application 暗号化・復号/epoch 検証すべて実動作 (34 テスト全パス、実復号の往復検証あり)。KeyPackage は TLS シリアライズした実 `KeyPackageIn`。**(同月 Phase 2 解消)**: `openmls_sqlite_storage` (rusqlite/SQLCipher) の `SqliteStorageProvider` を組み込んだ独自 `KanameProvider` に差し替え、`try_new_persistent(identity, db_path, key_hex)` で openmls グループ状態・署名鍵ペア (`SignatureKeyPair::read`/`store` 経由)・会話メタ・`seen_welcomes` リプレイ帳簿を SQLCipher ファイルに永続化。再起動後のグループ復元・暗号往復継続・Welcome リプレイ拒否・発行済み KP での参加を 3 本の永続化テストで実証済み (全38テストパス)。なお本クレート内の `mls_conversations` メタテーブルは MLS 専用 DB 内の帳簿であり、kaname-store DB 側の同名テーブル (account_id FK 付き) とは別物 — UI 側アカウント単位の紐付けは Phase 4 の統合時に接続する。**(同月 Phase 4 解消 — 受信側配線)**: `kaname_render::extract_mls_envelopes` (multipart を再帰走査し `application/mls-envelope+cbor` パートを抽出) を新設し、kaname-ui が kaname-mls に依存する辺を追加。`analyze_raw_email` (mail_open/mail_import_eml/mail_analyze_bytes の唯一の解析経路) がエンベロープを自動処理し、Welcome 参加・メンバー変更・復号本文を `mls_events`/`mls_plaintexts` として返す — E2E バッジ (`is_mls`) も実検出で立つ。IPC に `mls_init`/`mls_status`/`mls_key_package` を追加 (登録33 = 呼出33 = モック33)、SecurityDashboard に MLS 管理カード (初期化・状態・KP 表示/コピー)。MLS DB は `<data_dir>/kaname/mls.db` (SQLCipher、鍵は `mls.key` — `resolve_or_create_key` を汎用化して history.key と同じ 0600 運用)。既定 ciphersuite は `KanameHybridPqc` (X-Wing)。Welcome 参加→暗号往復の実ラウンドトリップを kaname-ui テストで実証済み。**(同月 Phase 3 解消 — KP 配送 + 送信側暗号化)**: `OutgoingAttachment` + `send_email` の multipart/mixed 化で添付送信経路を実装し、KeyPackage を `application/mls-key-package` 添付で往復させる (設計書推奨 a — サーバ変更不要)。受信側は `analyze_raw_email` が `extract_mls_key_packages` で検出 → `validate_key_package` (署名検証) 通過分のみ `kp_cache` 自動取込。IPC +4 (`mls_conversations`/`mls_send_key_package`/`mls_start_conversation`/`mls_send_encrypted` → 37=37=37)。`mls_send_encrypted` は実件名・本文を `subject\x00body` ペイロードとしてエンベロープ内のみに封入し外側はプレースホルダ — 送信前 DLP は暗号化前の実内容で評価するため E2E 経路でも実効化のまま。Compose は会話成立済み単一宛先にのみ「MLS で暗号化」選択肢を表示、SecurityDashboard に KP 送信/会話開始/安全番号表示を実装。**(同月 Phase 5 解消 — 安全番号セレモニー)**: kaname-store の `mls_conversations` テーブル (設計済みシーム — `safety_number`/`safety_number_verified_at` 列があったが書込経路ゼロ、D69 クラス) に `mls_mark_verified`/`mls_verification_state` を実装し「この時点の番号で照合した」記録を conversation_id で upsert。IPC `mls_mark_verified` 追加 (38=38=38) + `MLS_SAFETY_VERIFIED` 監査。`mls_conversations` は各相手に `verified`/`safety_changed` を返し、照合記録と現在値の不一致 (鍵変更・再参加・中間者) を `safety_changed` で警告 — SecurityDashboard の会話カードに 3 状態バッジ + 照合記録ボタン、Compose の MLS 選択肢でも送信前に警告表示。Store 未接続時は verified=false — 検証状態を偽らない。**これで D1 の 5 フェーズすべてが実装済み** — 実 openmls (X-Wing)→SQLCipher 永続化→KP 添付往復+暗号送信→受信自動処理→照合記録。`kp_cache` は揮発のまま (他人の公開 KP キャッシュで、喪失は再取得可能なため意図的) | D1 は全フェーズ解消済み。残る任意改善: OOBV セレモニーとの統合、グループ会話 UI。設計計画は `docs/design-d1-mls.md` |
| D2 | ローカル LLM 推論 (Q-LLM/P-LLM) | `kaname-ai::llm_bridge` | ~~固定文字列を返すだけで tokens_in/out も常に0だった~~ **(2026-09 解消)**: `LocalLlmRunner` を `llama-cpp-2` で実推論に接続 (Phase 1)、SHA-256 検証付きモデル DL `download_model` (Phase 2 — HF の Phi-4-mini GGUF はゲート済みで匿名 DL 不可のため sha256 は管理者入力運用)、分離ワーカー `kaname-llm-runner` バイナリ + 死亡時の偽 SAFE 応答を潰す実プロセス判定 (Phase 3)、`bec_score` アダプタ + `impl<F: Fn> LocalLlm` でクロージャ配線 (Phase 4 — bec→ai 依存辺を増やさない)、kaname-ui→kaname-ai 依存辺 + IPC 3件 + SecurityDashboard モデル管理パネル (Phase 5)。`NullLlm` フォールバックでモデル不在でも製品は動く | 計画は `docs/design-d2-local-llm.md`。残存: seccomp/Seatbelt の実強制適用はワーカー起動経路に未接続 (D121)、モデルの実機検証は `KANAME_TEST_MODEL` ゲート |
| D3 | Q-LLM/P-LLM のプロセス分離 | `kaname-ai::subprocess` | seccompプロファイルの「パス文字列」を生成するだけ。実際に分離を強制する外部バイナリ `kaname-llm-runner` が存在するか自体が未確認 | `kaname-llm-runner` バイナリを実装し、seccomp-bpf (Linux) / sandbox-exec (macOS) / Job Object (Windows) を実際に適用する |
| D4 | Firecracker microVM サンドボックス | `kaname-sandbox` | `spawn_vm`/`VsockChannel` が no-op。セマフォ管理・プールの衛生管理コードは実装済みだが VM 自体は起動しない | Firecracker バイナリとの実連携、vsock通信の実装。**2026-09-20 追記**: 4フェーズの実装計画を `docs/design-d4-firecracker.md` に解体済み (プロセス制御→vsock通信→OS分岐→UI統合)。実機検証は Linux/KVM が必須で、現行 macOS 環境では Phase 1-2 はコードのみ書けて検証不可 — D63 (CI) が実質ブロッカー |
| D5 | 自動アップデート | `src-tauri` | `tauri.conf.json` から無効な `updater` 設定を削除済みだが (2026-07修正)、`tauri-plugin-updater` 自体が未導入。機能そのものが存在しない | プラグイン導入 + 署名鍵ペア生成 + 配信サーバー構築 |
| D6 | ~~課金基盤の永続化~~ **(2026-09 解消: クレート削除)** | `kaname-billing` | エンタイトルメント/冪等性キーが全てインメモリで、プロセス再起動で消える。Stripe webhookのペイロードを検証なしに信頼し、ライブAPIで再確認していない | ~~`kaname-store` (永続化層) との連携、Redis等での分散重複排除、監査用の台帳ハッシュチェーン検証を追加~~ **解消済み**: 課金は製品スコープ外 (maturity 表で判定済み) のため、欠陥を抱えたまま放置するよりクレートごと削除。将来必要になれば git 履歴から復元可能
| D7 | CI が実行されていない | `.github/workflows/` | このディレクトリが空。ワークフロー定義は `ci-templates/*.yml` (ci/e2e/fuzzing/perf/release/sbom の6つ) に退避されたまま。旧ギャップ分析表の「CI/CD 6ワークフロー ✅」は誤りで、**push/PRのたびに自動テストが一切走っていない**。**2026-07-10 に実際に `git mv ci-templates/*.yml .github/workflows/` を試みたところ、GitHub から `refusing to allow a GitHub App to create or update workflow ".github/workflows/ci.yml" without "workflows" permission` で push が拒否されることを確認済み** | コード変更・エージェント操作では解決不可能と確定。リポジトリ管理者(人間)が GitHub App の権限設定に `workflows` スコープを追加するか、管理者自身の認証情報で `git mv ci-templates/*.yml .github/workflows/` を実行する必要がある |
| D8 | ~~E2Eテストの実行検証が未完了~~ **(2026-09 解消)** | `e2e/*.spec.ts`, `e2e/tauri-mock.ts`, `playwright.config.ts` | 実実行したところ spec 群は存在しない UI (Smart Reply 3候補・スワイプ・Cmd+Z・`data-testid="email-row"`・`ai_summarize_email` HTTP) を前提に書かれており陳腐化していた。**実 UI に合わせて全面書き換え**し、`@tauri-apps/api` の mockIPC と同構造の `__TAURI_INTERNALS__` 注入モック (`e2e/tauri-mock.ts`) で Tauri ランタイムなしの vite 起動上で UI 層 E2E を実現した。**実行が新たな実欠陥を検出した**: ミュート色 `#5A6473` がコントラスト 2.7–3.2:1 で WCAG AA 未達 → `#8B96A5` へ、危険色 `#E5484D` が自身の tint 背景上で 4.15:1 → `#FF6B70` へ、ナビ非選択 `rgba(255,255,255,.3)` → `.55` へ修正。加えて `h1` 不在 (Inbox 見出しを `<h1>` 化)、アイコン専用 `×` ボタンの aria-label 欠落、ランドマーク (`role="navigation"`/`role="main"`) 不足、`prefers-reduced-motion` 未尊重を修正。spec が呼ばない mockserver の webServer 起動とモバイルスワイプ project は削除 (実行阻害/実体なし)。スナップショット基準画像スクリプトと空プレースホルダも削除 (spec 側に toHaveScreenshot が残っていない) | 解消。Chromium/WebKit/Firefox/Accessibility の全行列で 62 pass / 1 skip (WebKit の Tab フォーカスは OS 既定仕様) を確認 |
| D9 | SSA の敵対的LLM生成サンプル校正 | `kaname-ssa` | 文体認証の閾値 (0.60/0.75) がハードコードで、LLM生成なりすましサンプルによる訓練・校正がない。arxiv 2603.29454 は「敵対的LLM生成サンプルを訓練に含めた検証器はLLMなりすましを回避されない (含めなければ精度が落ちる)」と示した | ローカルLLM推論 (D2) 実装後に、自組織の送信者プロファイルに対する敵対的なりすましサンプルを生成し、閾値を校正するパイプラインを追加する。D2 が前提のため単独では着手不可。**2026-09-20 追記**: 3フェーズの設計案を `docs/design-d9-ssa-calibration.md` に解体済み (敵対的サンプル生成器→検出率測定→閾値校正+回帰ガード)。実装は D2 Phase 4 が前提だが設計自体は完了。**2026-09-20 追記 (Phase 2 部分実施)**: モデル不要の決定論的測定を `kaname-ssa` の `calibration_tests` モジュールとして実装 — 「被害者プロファイルを完全に知る攻撃者が任意の軸を最大乖離させた」全31軸サブセットを列挙し、検出面を回帰ガードとして固定。実測の検出面: **1軸のみの最大乖離は警告にすら届かない** (最大 0.25 < Low 0.40 — 「文体を完璧に真似たが深夜送信」は素通し)、2軸の最大乖離は Low まで (Medium 不可)、最強3軸 (時刻+formality+文長) で初めて Medium、全5軸で High。また `paragraphs`/`sentences_per_paragraph`/`signature_lines` の3特徴は `style_distance` の重みに一切寄与しないデッド次元であることも判明 (抽出のみ・計上されない)。正当なばらつき (±20% + 1時間ずれ) では警告なしを確認 — 誤検知面も正常。残る Phase 1/3: 敵対的サンプル生成器 (D2 モデル必要) と閾値の再校正 |
| D10 | **メールクライアントとしての配線が存在しない (最重要・2026-07 First Principles 監査で全面改訂)** | `kaname-ui/Cargo.toml`, `kaname-store`, `app_state.rs`, UI 全般 | 当初「UIコマンド層がモック」と記載したが**過小評価だった**。実際には (1) `kaname-ui/Cargo.toml` に `kaname-jmap`/`kaname-store`/`kaname-core` の依存が無く、出荷バイナリからネットワークにも DB にも**コンパイル時点で到達経路が無い**、(2) ~~`messages` への INSERT/SELECT がゼロ件~~ **(2026-07 解消: `save_message`/`list_messages`/`search_messages` を実装)**、(3) `kaname-jmap` は RFC 8621 準拠の本物の実装だが**呼び出し元ゼロ** (同期ループはフラグ操作のみでI/Oなし)、(4) `app_state.rs` の `accounts` は `vec![]` 固定でアカウント設定 UI も無い、(5) ~~検索は `<input>` にハンドラ未バインド~~ **(2026-07 解消: `mail_search` に接続)**、(6) ~~添付 blob download 未実装~~ **(2026-09 解消: `download_blob` + `mail_download_attachment`。書き込み前に必ず `scan_attachment_bytes` で検査し、危険なら保存しない)**。**これで D10 の全項目が解消** — 受信→保存→表示→送信→検索→添付DLが配線され、~~「セキュリティ・ライブラリ集 + デモUI」~~は**機能上メールクライアントになった** (総括は `docs/socratic-review.md`) | 受信→保存→表示→送信の**バックエンド統合そのもの**が必要: kaname-ui へ jmap/store 依存追加 → Store のメッセージ CRUD 実装 → 同期ループ結線 → アカウント設定 UI/永続化 → 送信コマンド → 検索/添付。**次セッションの最優先課題** (要ネットワーク: cargo によるコンパイル検証が必須の規模) |
| D15 | 実装済みコマンドの死蔵 (2026-07 一部是正済み) | `kaname-ui/src/commands.rs`, `src-tauri/src/main.rs` | 実装・テスト済みの13コマンドが `invoke_handler` 未登録で到達不能だった。加えて `commands.rs` の `#[cfg_attr(feature = "tauri-app", tauri::command)]` は **src-tauri が `features = ["tauri-app"]` を指定していないため無効**という二重の死蔵だった | **10件は登録済み** (arxiv 防御コマンド: 入力スクリーニング/出力監査/Tiered-Risk/メモリ信頼/Rule of Two/引数検証/トラジェクトリ×2/OOBV推奨/Deepfake判定)。残る3件 (`oobv_start`/`oobv_verify`/`pivot_analyze`) は `Arc<V02AppState>` を引数に取るため Tauri の `.manage()` によるステート管理設定が必要だった。**2026-09 配線済み**: `main.rs` に `.manage(commands::V02AppState::new())` を追加し、3コマンドを `tauri::State<'_, Arc<V02AppState>>` ラッパー経由で `invoke_handler` に登録した。これで `commands.rs` の全公開コマンドが到達可能になった。なお現時点でこれらを呼ぶ UI は存在しない (static-check の「登録済みだが UI 未呼出」WARN に移行) — 実装済み・到達可能・UI 未着手という正直な状態として記録する |
| D20 | **ビルド検証が組織のエグレスポリシーにより不可能 (2026-07 確定)** | ビルド環境全体 | エージェントプロキシの診断 (`curl $HTTPS_PROXY/__agentproxy/status` および `/root/.ccr/README.md`) により、**推測ではなく確定事実として**判明: プロキシの `noProxy` には `index.crates.io` (sparse index) が含まれるが、実際のクレート配信元 **`static.crates.io` は組織のエグレスポリシーで遮断**されている。README は「403/407 は組織ポリシーの拒否であり、**リトライも迂回もせず報告せよ**」と明記。ローカルにも `~/.cargo/registry` キャッシュ・`vendor/`・`target/` は一切存在せず (実測)、`node_modules` も無いため TypeScript 型検査も不可 | **迂回してはならない (README の明示的指示)**。組織側で `static.crates.io` を許可するか、依存を vendor 済みのイメージを使う必要がある。**代替として実施したこと**: `~/.rustup/toolchains/stable-*/bin/rustc` (1.94.1) が直接実行可能であることを発見し、変更した全 Rust ファイルの**構文チェック**を実施済み (型検査・借用検査は依存が無いため不可)。この制約は本セッションの全コミットが `cargo check` 未検証であることの根拠であり、ネットワーク解放後の最優先作業は全体の型検査。**実害が発生した**: PR #64 の編集で `analyze_body_risks` の定義ごと誤削除され、呼び出しだけが残ってコンパイルエラーの状態が PR #65〜#69 の 5 PR にわたり検出されなかった (PR #70 で修正)。型検査が無い環境では意図しない削除を人間の注意力では捕捉できないことが実証された。**対策として `scripts/static-check.sh` を追加** — 全 Rust ファイルの構文チェックと「定義が消えた関数の呼び出し」検出を自動化した (型検査の代替にはならないが、同種の回帰は捕捉できる) | **追記 (2026-09-20)**: 現在の Devin VM (macOS) では crates.io へ到達可能で `cargo +stable` (1.98.1) による `test --workspace` (46スイート)/`clippy`/`fmt`/`cargo install cargo-machete`/`cargo bench` がすべて実走可能になった (rust-toolchain.toml の 1.94.1 ピンは rustup 解決不可のため `+stable` 指定が必要 — C4)。本行の「実行不可」は当時の環境固有の記録として残す。結果として D46 等の「D20 のため未検証」付記も解消 — 全テストは現在実行・グリーン確認済み | **追記 (2026-09-24)**: 9-20 時点の「全テストは実行・グリーン確認済み」は以後維持されていなかった — D160 (2026-09-22) で追加された `kaname-ui` のテスト 14 箇所が存在しないフィールド `r.render_risks` を読み (正しくは `r.body.render_risks`)、`kaname-ui` のテストターゲットは #618 (D571) で修正されるまでコンパイル不能だった。つまり 9-22 以降の PR では `kaname-ui` のテストが実行されていなかった。Claude のクラウド環境では `static.crates.io`/`crates.io`/`static.rust-lang.org` は依然としてゲートウェイが 403 (ポリシー拒否) で `cargo` は実行不可。一方 `registry.npmjs.org` は到達可能になり、main (74b53c3) でフロントエンドを実測: `npm ci`・`tsc --noEmit`・`eslint --max-warnings 0`・`vitest` 6/6・`vite build`・Playwright 27/27 (Chromium + Accessibility。WebKit/Firefox は未インストールのため未実行) がすべてグリーン |
| D24 | **登録済みコマンド 37 件のうち 19 件が UI から呼ばれない (2026-09 検査5 で自動検出)** | `src-tauri/src/main.rs`, `src/ui/*` | D21 の**鏡像**。「UI が呼ぶ先はすべて実装」は達成したが、逆方向は未達で、実装済みコマンドの半数に到達経路が無い。内訳: ~~**(a) LLM 依存で意図的に未配線 (10)** — `ai_smart_reply`/`ai_summarize_email`/`audit_ai_output`/`check_action_risk`/`check_memory_trust`/`check_rule_of_two`/`validate_tool_argument`/`record_agent_step`/`reset_trajectory`/`screen_user_input`。LLM 推論がスタブ (D2) の現状で配線すると**偽の AI 出力を表示する**ため配線しないのが正しい。~~ **この分類も一部誤りだった (2026-09 訂正、D30)**: 実際に LLM 生成を必要とするのは `ai_smart_reply`/`ai_summarize_email` の**2件のみ**で、両方とも「未実装」を明示するエラーを正しく返している。残り8件 (`audit_ai_output`/`check_action_risk`/`check_memory_trust`/`check_rule_of_two`/`validate_tool_argument`/`record_agent_step`/`reset_trajectory`/`screen_user_input`) は **LLM 生成そのものではなく、LLM 呼び出しの前後に置く決定論的な防衛策** (入力スクリーニング・出力監査・Tiered-Risk アクセス制御・Rule of Two・引数検証・メモリ信頼スコア・トラジェクトリ記録) であり、`kaname-ai::llm_bridge` や `QuarantinedLlm`/`PrivilegedLlm` を一切呼んでいない。「配線すると偽のAI出力を表示する」という理由は成り立たない。**ただし配線しない判断自体は正しい**: `kaname-ui/src/commands.rs` を検索した限り、防衛すべき実際の LLM 呼び出し経路が製品内に一つも無いため (D2)、今これらを UI に繋いでも守るものが無い「先出しの防具」になるだけである。**(b) 配線すべき (5)** — ~~`mail_download_attachment`~~・~~`mail_trash`~~ **(2026-09 解消: 受信トレイ詳細パネルにツールバーと添付ダウンロードボタンを追加)**、`oobv_recommend`、`deepfake_evaluate`、`history_mark_verified`。~~**(c) 内部 API として正当 (4)** — `history_open`/`history_close` (起動時は `history_open_default` を使う)、`settings_get`/`settings_set` (他コマンドから使用)~~ **この分類は誤りだった (2026-09 訂正、D29)**: `settings_get`/`settings_set` は「他コマンドから使用」ではなく、**引数を無視して `Ok(())`/`Ok(None)` を返すだけのスタブで、呼び手も一つも無かった**。検証せずに分類したのが原因。`history_open`/`history_close` の分類は正しい (起動時経路が別に存在する) | (a) のうち `ai_smart_reply`/`ai_summarize_email` の2件は LLM 本実装まで据え置き (配線したら嘘になる)。残り8件は「配線したら嘘になる」からではなく「守るべき LLM 呼び出しが製品内にまだ無いから」据え置く — LLM 本実装と同時に、それを呼ぶ経路の入出力に組み込むのが正しい順序である。(b) は 5 件中 2 件を配線済み。**(b) の 5 件は全件解消**。`history_mark_verified` は 2026-09 に配線済み (詳細パネルの BEC 警告バナーに「本人確認済みにする」ボタンを追加。`account_id` はフロントエンドが持っていなかったため、他コマンドと同様に `current_account_id()` で内部解決するようシグネチャを簡素化した)。`oobv_recommend`・`deepfake_evaluate` の**判定ロジック**も 2026-09 に配線済み (`analyze_raw_email` が本文と添付を既に手元に持っている時点で `OobvRecommender::recommend()` / `DeepfakeAdvisory::evaluate()` を直接呼び、判定結果 (`oobv_level`/`oobv_message`/`deepfake_advisory`) を `ImportedEmail` に埋め込んだ。素の本文・添付一覧をフロントに渡してから往復で判定させるより、露出も往復も増えない)。**さらに `oobv_recommend` コマンド自体も 2026-09 に台帳記載の想定用途どおり配線済み**: 作成画面 (Compose) の本文入力 debounce (中身が空のスタブだった) を実装に置き換え、送金要求・急迫表現等の「受信側で別経路確認を推奨」される文脈を送信前に助言表示する (ブロックではなく助言、失敗時は送信を妨げない)。`deepfake_evaluate` コマンドは当時意図的に未到達としていたが、**E11 (2026-09) でコマンドごと削除** — 判定ロジックは `analyze_raw_email` に内製済みのためエンドポイントは不要。(c) のうち `history_open`/`history_close` は現状維持。~~`settings_get`/`settings_set` は D29 でスタブから実装に修正したが、呼び出す UI がまだ無いため WARN は残る~~ **E11 で呼び手ゼロのためコマンドごと削除 — WARN も解消。****再発防止は自動化済み**: `scripts/static-check.sh` の検査5が WARN として毎回列挙するため、数が増えれば必ず気付く |
| D25 | **`mail_list` 削除 (PR #86) の際、同じ関数をまだ呼んでいたテスト2件がコンパイルエラーのまま残った** | `crates/kaname-ui/src/commands.rs`, `scripts/static-check.sh` | `static-check.sh` の検査2はハードコードされたシンボル一覧 (`analyze_body_risks` 等) しか見ておらず、一覧に無い `mail_list` への参照消失を検出できなかった。D20 (cargo check 不可) が実証されるたびに「一覧を都度足す」運用をしていたが、それ自体が同じ穴を繰り返す設計だった | **解消済み**: 検査2をリポジトリ全体スキャン方式に一般化した (ハードコード一覧を廃止)。一般化の過程で、属性・raw文字列・char リテラル・行末コメント・複数行 `use`・クロージャ束縛を正しく除外できず 70 件超の誤検知が出たため、これらをすべて修正 (詳細はコミットメッセージ)。修正後は誤検知ゼロで、合成的に「削除済み関数への参照」を注入したテストでも正しく検出できることを確認済み。壊れていた2テスト (`mail_list_respects_limit`/`bec_dangerous_in_mock`) はモック実装 (D10 解消で既に削除済みの `mail_list`) を前提にしていたため削除した |
| D26 | **D25 と同じ欠陥クラスのフロントエンド版: `app.test.ts` の `makeEmail()` が削除済み `KanameApp.tsx` の `Email` 型を import せず参照していた** | `src/__tests__/app.test.ts`, `scripts/static-check.sh` | `KanameApp.tsx` 削除 (PR #82) の際、同ファイルからしか import されていなかった `Email` 型への参照が `app.test.ts` に残った。`makeEmail()` はどこからも呼ばれない未使用コードでもあった。`tsc`/`vitest` が動けば型エラーで即発覚するが D20 により実行できず、3セッション気付かれなかった | **解消済み**: `makeEmail()` を削除。再発防止として `static-check.sh` に検査6を追加し、「大文字始まりの識別子が import も同一ファイル内定義も無いまま型位置で使われている」ケースを機械的に検出する。最初の実装は `Partial<Email>` のようなジェネリクス**使用**側まで「ローカル宣言」として誤って許可しており、まさに検出したかったバグを素通りさせていた (合成的な回帰テストで発覚し修正)。ワークスペース全体で誤検知ゼロ、合成回帰で検出できることを確認済み |
| D27 | **CLAUDE.md 不変条件 I6 (「`unwrap()` は本番コードに使用禁止」) が一度も検証されていなかった** | 全クレート、`scripts/static-check.sh` | `#[deny(clippy::unwrap_used)]` で強制する設計だが `clippy` は D20 により実行不可。手動で全ワークスペースを走査した結果、**本番コードでの `.unwrap()` 使用は 0 件**であることを確認した (テストコード `#[cfg(test)] mod` / 個々の `#[test]` 関数を正しく除外した上で)。I6 は現状守られている | **解消済み (検証のみ、コード変更なし)**。再発防止として `static-check.sh` に検査6として自動化し、以後の変更で違反が入れば即座に検出される。合成的に本番コードへ `.unwrap()` を注入して検出されること、テストコード内では誤検知しないことの両方を確認済み |
| D28 | **CLAUDE.md I5 (「ログに PII を含めない」) を守るはずの `PrivacyLayer` が、どの tracing subscriber にも登録されておらず一度も実行されていなかった。さらにコード自体も docstring が主張する「イベントをドロップ」を実装しておらず、警告を追加発行するだけだった (最重要・2026-09 発見)** | `crates/kaname-observability/src/lib.rs` (`PrivacyLayer`), `crates/kaname-ui/src/lib.rs` (`run()`) | `kaname-ui` は `kaname-observability` に依存しているが、実際に import していたのは `trajectory::TrajectoryMonitor` のみ。ロガー初期化 (`kaname_ui::run()`, `src-tauri/main.rs:371` から実際に呼ばれている) は `tracing_subscriber::fmt()...init()` だけで `PrivacyLayer` を組み込んでいなかった。加えて `PrivacyLayer::on_event` は PII 検出時に `target: "kaname::privacy"` で警告ログを**追加発行するだけ**で、元のイベント (PII を含む) は他の Layer にそのまま伝播し出力される。`tracing-subscriber` の `Layer::on_event` には他レイヤーへの伝播を止める権限が無く、真にブロックするには `Filter::event_enabled` でイベント構築前に判定する設計が要る。docstring は「ドロップする」と誤って主張していた。I5 は正規表現による手動監査では違反ゼロを確認済み (D27 と同様の走査) だが、これは**プログラマの注意力のみに依存する脆い保証**であり、多重防衛層として設計された `PrivacyLayer` が完全に無効だったのは重大 | `tracing_subscriber::registry().with(env_filter).with(fmt::layer()).with(PrivacyLayer).init()` に変更し、`PrivacyLayer` を実際の subscriber に組み込んだ。docstring を実装どおり (検知のみ・非ブロック) に修正。**残作業 → 2026-09-20 解消**: (a) `registry()` 構成は cargo 実走環境で検証済み (このブランチの clippy/test が全パス)。(b) `event_enabled` は false を返しても**他レイヤーの `on_event` は止められない**ため、抑制は `fmt::layer` の Writer に `SanitizingWriter` を挟む方式で実装済み — fmt が書く全イベントのバイト列が `PrivacySanitizer` を通る (フィールド値パターンを実マスク)。`PrivacyLayer` の警告発行はフィールド名ベースの検知として存続。回帰テスト `sanitizing_writer_masks_pii_in_output_bytes` で固定 |
| D29 | **D24 (c) の分類が誤りだった: `settings_get`/`settings_set` は「他コマンドから使用される内部 API」と書いたが、実際は引数を無視して `Ok(())`/`Ok(None)` を返すだけのスタブで、呼び手は一つも無かった (2026-09 発見)** | `crates/kaname-ui/src/commands.rs` | D24 を書いた時点で、この2コマンドの実装を確認せず「内部APIとして正当」と分類していた。実際には `_account_id`/`_key`/`_value` と、使わない引数に `_` を付けたまま何もしないスタブだった。対照的に `settings_save_onboarding`/`settings_is_onboarded` (オンボーディング専用) は既に `kaname_store::Store::set_setting`/`get_setting` を実際に呼んでいた — 同じ store が実在するのに、汎用版だけがスタブのまま放置されていた | **解消済み**: `Store::set_setting`/`get_setting` を呼ぶ実装に置き換えた。~~ただし呼び出す UI は依然として存在しないため、`static-check.sh` 検査5の WARN は残る~~ **その後 E11 でコマンドごと削除** — 「実装はしたが UI 未着手」という中間状態は解消し、WARN もゼロになった |
| D30 | **D24 (a) の分類も一部誤りだった: 「LLM 依存で意図的に未配線」10 件のうち 8 件は LLM 生成そのものではなく、LLM 呼び出しの前後に置く決定論的な防衛策だった (2026-09 発見)** | `crates/kaname-ui/src/commands.rs`, `crates/kaname-screen`, `crates/kaname-ai`, `crates/kaname-observability/src/trajectory.rs` | D24 (a) は「配線すると偽の AI 出力を表示する」という理由で10件すべてを一括りにしていたが、`audit_ai_output`/`check_action_risk`/`check_memory_trust`/`check_rule_of_two`/`validate_tool_argument`/`record_agent_step`/`reset_trajectory`/`screen_user_input` の実装を確認すると、どれも `PromptScreener`/`OutputAuditor`/`TieredRisk`/`ArgumentValidator`/`TrajectoryMonitor` 等の**決定論的なチェッカー**を呼んでいるだけで、`kaname-ai::llm_bridge` や `Dual-LLM` の trait を一切呼んでいない。本当に LLM 生成を要するのは `ai_smart_reply`/`ai_summarize_email` の2件のみで、この2件は既に「未実装」を明示するエラーを正しく返している | **配線しない判断自体は維持する (実装の訂正は不要)**。`kaname-ui/src/commands.rs` に実際の LLM 呼び出し経路が一つも無いため (D2)、防衛すべき対象が無い現状でこれらを UI に繋いでも意味を持たない。**LLM 本実装 (要ネットワーク) と同時に、その入出力の境界にこれら8件を組み込むのが正しい順序**であり、D24 の分類理由のみを訂正した |
| D31 | **README のバッジ・clone 手順が `kaname-app/kaname` (このセッションの GitHub アクセス範囲外のリポジトリ) を指していた** | `README.md` (CI/Security Audit/Platform バッジ、`git clone` コマンド) | 実際にこのセッションが操作しているリポジトリは `shizukutanaka/kaname` である。`README.md` の4箇所が `kaname-app/kaname` を参照しており、新規利用者が README どおりに `git clone` すると**現在到達可能なコードに辿り着けない**。`Cargo.toml` の `repository` フィールドと `authors` の `security@kaname.app` (ブランドドメイン)、`CLAUDE.md` の `@kaname-app/security-lead` (レビューチーム) など、他 13 ファイルにも同じ `kaname-app` への言及が残る | **README のみ修正した** (バッジ4箇所を `shizukutanaka/kaname` に訂正)。`Cargo.toml`/`CLAUDE.md`/その他ドキュメントは**意図的に変更していない**: `kaname-app` が製品の恒久的なブランド/組織名で `shizukutanaka/kaname` が開発中の一時的な置き場である可能性があり、この区別はコードからは判断できない (人間の意思決定が必要)。README の `git clone` 手順だけは「今日この repo を使う人」に対して実害が確定していたため先に直した |
| D32 | **リリースカット時にビルドマニフェスト3箇所 (Cargo.toml/package.json/tauri.conf.json) のバージョン更新を手順として忘れる、を再発防止せず前セッションで口頭反省だけして終えていた** | `scripts/static-check.sh` | v0.6.0 のまま放置されていた3箇所を修正した直後、「次のセッションのために記憶しておくべき事項」と書いただけで、実際には何も自動化していなかった。これは D25/D26 で学んだはずの教訓 (「一度見つけた欠陥クラスは自動化するまで再発防止にならない」) を、その場で忘れていたことになる | **解消済み**: `static-check.sh` に検査8として追加し、3ファイルの version フィールドが一致していることを機械的に検証する。合成的に `package.json` を `0.6.0` に戻して検出されることを確認し (実際に起きたバグをそのまま再現)、復元後に誤検知が無いことも確認済み |
| D33 | **CONTRIBUTING.md の i18n 節が実態と3点ズレていた: 存在しないディレクトリ (`src/i18n/`, 実際は `src/locales/`)、存在しない言語ファイル (`zh-CN.json`/`ko.json`)、存在しない CI 検証 (D7 により CI 自体が無い)** | `CONTRIBUTING.md`, `src/i18n.ts` | `src/i18n.ts` の `Language` 型は `"zh-CN"`/`"ko"` を宣言し、ブラウザ言語判定 (`nav.startsWith("zh"/"ko")`) で自動選択されうるが、対応する翻訳 JSON は未作成。実害は無い (`t()` の `resolveKey` は `undefined` を安全に処理し日本語へフォールバックする。クラッシュ・空表示にはならない) が、CONTRIBUTING.md はこの状態を反映していなかった。`git clone` の URL も D31 と同じ誤りを含んでいた (`kaname-app/kaname`) | **解消済み**: パス・言語ファイル一覧・CI 主張を実態に合わせて訂正し、`git clone` を `shizukutanaka/kaname` に訂正 (D31 と同じ理由: 実行可能な手順としての実害が確定していたため)。`src/i18n.ts` 冒頭コメントの誤ったファイルパス表記・CI 主張も訂正した |
| D34 | **`SECURITY.md` (脆弱性報告者が最初に読む文書) が、実装されていない保護機構3件を「実装済み」と主張していた (最重要)** | `SECURITY.md` | 「主要保護メカニズム」節が (1) Dual-LLM 型安全を「`Content<Untrusted>` を `PrivilegedLlm` に渡すことはコンパイル時に不可能」と断定 (実際は D17: trait 実装0件で型を経由しない生 `&str` API が実推論経路)、(2) MLS を「件名を含む全暗号化」と主張 (実際は D1: 単一バイト XOR モック)、(3) Firecracker サンドボックスを実装済みと主張 (実際は D4: no-op) していた。サポート対象バージョン表も v0.3.x を最新と記載したまま (実際は v0.7.1) だった。**セキュリティ方針文書自体が、この製品の README・threat-model・gap-analysis が総力で正そうとしてきた「誇張」を体現していた** | **解消済み**: 3項目を `docs/gap-analysis.md`/`docs/threat-model.md` の実態に合わせて訂正し、脆弱性報告者が誤った前提で判断しないようにした。バージョン表も v0.7.x に更新。報告経路・SLA・重大度分類・報奨・監査計画等の運用面は変更していない (人間の意思決定領域) |
| D35 | **CHANGELOG.md 末尾のバージョン比較リンクが誤ったリポジトリ (`kaname-app/kaname`) を指し、かつ v0.1.4 以降更新されていなかった。さらに git tag が一つも作成されていないため訂正後も404になる** | `CHANGELOG.md` | D31/D33 と同じ欠陥クラス。加えて `git tag -l` が空を返すことを確認した — v0.1.0〜v0.7.1 のどのリリースにもタグが付いていない。Keep a Changelog 形式の比較リンクは GitHub の tag 間比較機能に依存するため、タグが無ければリポジトリを訂正しても機能しない | **リポジトリ参照のみ訂正**。タグ作成はリリース権限を持つ人間の判断領域のため本セッションでは行わない (release-approval スキルが `push main`/`tag`/`ship` を人間承認必須としている)。v0.5.0 以降のリンクは追加していない — 存在しないタグへのリンクを増やすだけになるため |
| D36 | **`docs/testing-strategy.md` がテスト件数・カバレッジ「現状」(91%/87%/85%等) をあたかも実測済みであるかのように主張していた** (SECURITY.md D34 と同種) | `docs/testing-strategy.md` | 「CI 実行マトリクス」節は D7 (CI ワークフロー自体が存在しない) を、「カバレッジ目標」表の「現状」列は D20 (`cargo test`/`cargo nextest`/`npm test` のいずれもこの環境で実行不可) を前提にしており、どちらも本環境では検証不能な主張だった。テストコード自体は実在し `static-check.sh` の構文検証は通るが、実行結果 (合格・失敗・カバレッジ率) は一切確認できていない | **解消済み**: 文書冒頭に、テスト件数・CI マトリクス・カバレッジ「現状」列がこの環境で未検証であることを明記する訂正を追加した。数値そのものは書き換えていない (このリポジトリの実測値かどうか本セッションでは判定不能なため、削除も訂正もせず「未検証」と明示するに留めた) |
| D37 | **`docs/performance-history.md` が「実測は v0.2.0 リリース時に追記」と予告したまま、v0.7.1 に至るまで一度も追記されていなかった** | `docs/performance-history.md` | v0.1.0/v0.1.4 は実測の歴史的記録として正しく残されているが、それ以降 (v0.2.0〜v0.7.1) のベンチマーク実測セクションが存在しない。`cargo bench` は D20 により本環境で実行不可、`.github/workflows/perf.yml` が想定する CI ベンチマークも D7 により存在しないため、この空白は今後も埋まらない可能性が高い | **解消済み (記録のみ)**: 「追記」が一度も行われていない事実と、D7/D20 によりこの環境では埋められないことを明記した。v0.1.0/v0.1.4 の歴史的記録は変更していない | **追記 (2026-09-20)**: D20 解消により `cargo bench --workspace` が実行可能になったため、core_bench の9系を実測し v0.7.1 セクションとして追記した (実測値はドキュメント参照)。なお同ドキュメントの v0.1.x 表の一部にはベンチコード不在の再現不能数値が含まれていた (D118 で訂正済み) |
| D38 | **`SETUP.md` に D7/D31 と同じ欠陥クラスが3箇所あった: 誤ったリポジトリへの `git clone`、存在しない `.github/workflows/*.yml` をディレクトリツリーに記載、CI が自動ビルド・配布すると主張** | `SETUP.md` | `git clone https://github.com/kaname-app/kaname.git` (D31/D33/D35 と同じ誤リポジトリ)。ディレクトリツリー図が `workflows/` に `ci.yml`/`sbom.yml`/`release.yml` が存在すると記載していたが `.github/workflows/` は空 (D7)。リリース手順が `git push origin vX.Y.Z` で「CI が自動的にビルド・配布」すると説明していたが、CI 自体が存在しないため配布は起きない | **解消済み**: clone URL を `shizukutanaka/kaname` に訂正。ディレクトリツリー図と配布手順の記載を D7 の実態 (CI 不在、手動配布が必要) に合わせて訂正した。`scripts/release.sh` 自体は実在することを確認済み (9ステップの一部は動くが、配布の自動化部分だけが機能しない) |
| D39 | **`docs/brand-guidelines.md` の「推奨表現」リストが、未実装の機能を主張するマーケティング文言を執筆者に使うよう指示していた (最重要級)** | `docs/brand-guidelines.md` | 「推奨表現」に `"型システムで保証"`/`"コンパイル時に検証"` (D17: trait 実装0件で型を経由しない生 `&str` API が実推論経路) と `"RFC 9420 準拠"` (D1: MLS は単一バイト XOR モック) が含まれていた。SECURITY.md (D34)・testing-strategy.md (D36) は「既に書かれた文書が誇張していた」問題だったが、これは**将来書かれるマーケティング文言・UI 文言が誇張することを積極的に推奨する**という、より先行的な害を持っていた | **解消済み**: 該当2表現を取り消し線付きで「使用禁止」に変更し、D1/D17 解消後にのみ使用可能と明記した。他の推奨表現 ("ローカルで実行"/"受信箱を読みません") は実態と一致しており変更していない |
| D40 | **`docs/competitive-analysis.md` の「実装した改善」「独自優位性」表に、モック/スタブ/未配線の機能が実装済みとして6項目含まれていた。加えて発見: `ZeroKnowledgeSearch` は実装されているが出荷経路 (`mail_search`) に一度も配線されておらず、実際の検索は平文 LIKE 検索だった** | `docs/competitive-analysis.md`, `docs/launch-keynote-2026.md`, `docs/vision-keynote.md`, `docs/product-film-script.md` | 件名 MLS 暗号化 (D1)・Dual-LLM 型安全 (D17)・Firecracker 添付分離 (D4)・ローカル AI 推論 (D2) が実装済みと主張。ゼロ知識検索は `kaname-privacy::ZeroKnowledgeSearch` として実在するが `kaname-ui` から一度も呼ばれておらず、D12/D13/D21 と同じ「実装したが組み付けていない」パターンだった。一方 `launch-keynote-2026.md`/`vision-keynote.md`/`product-film-script.md` は Amazon/Apple 流「Working Backwards」(製品化前に発表の言葉を先に書く) を自ら明記した到達目標であり、SECURITY.md/testing-strategy.md/brand-guidelines.md とは性質が異なるため全面修正はしていない | **competitive-analysis.md は該当6項目に実態を注記** (⚠️/✅ で区別)。**3本の keynote/vision 脚本は本文を書き換えず、冒頭に `docs/maturity.md`/`docs/gap-analysis.md` を参照するよう促す注記のみ追加** (Working Backwards の性質上、詳細な行単位の訂正は目的に反するため)。**追跡調査で `ZeroKnowledgeSearch` 自体の doc コメントも「本番: SQLite FTS5 使用」と誤って主張していた (実際はインメモリ `Vec` で永続化されない) ことが判明し、これも訂正済み**。配線については、永続化を失う退行になるため見送りが正しい判断と結論した (`kaname_store::search_messages` は SQLCipher 永続化済み) |
| D41 | **出荷 UI (`src/ui/SecurityDashboard.tsx`、到達可能な9モジュールの一つ) がハードコードされた偽データと、実装されていない保護機構を「Kaname の独自機能」として表示していた (このセッション最重要)** | `src/ui/SecurityDashboard.tsx` | 「セキュリティ」タブを開くたびに (1) 偽の AI アクセスログ (架空の email_id・判定)・偽の連絡先インテリジェンス (架空の氏名「田中 花子」「佐藤 太郎」)・偽のアクションアイテムをハードコードで表示、(2) `ai_detect_phishing` がエラーになった場合に無言で `score: 0.15 (安全)` という偽の判定にフォールバック (本物のフィッシングメールを安全と誤信させかねない)、(3) 「競合比較カード」で「ローカル AI 推論」(D2: 未実装) と「MLS + PQC 暗号化」(D1: XOR モック) を実装済みの独自機能として表示 — していた。SECURITY.md (D34)・brand-guidelines.md (D39)・competitive-analysis.md (D40) と同じ欠陥だが、**これは文書ではなく実際にユーザーが操作する出荷画面**であり、影響が最も直接的だった | **解消済み**: (1) 偽データ注入を削除し、実データ取得元が無いため空状態を表示する (各サブコンポーネントは空配列を正しく処理する)。(2) エラー時は専用のエラーメッセージを表示し、スコアバー・偽の安全判定は出さない。(3) 5項目を実装状況どおりに ✓ (実装済み) / ⚠ (部分実装、UI 未接続) / ✗ (未実装) に区分し直した |
| D42 | **D41 の追跡監査: バックエンドの BEC 判定エラー時フォールバックは正しく "UNKNOWN" を返していた (SAFE と偽らない) が、フロントエンドの `BecBadge` がこのケースをラベルマップに含めておらず内部の生文字列 "UNKNOWN" がそのまま UI に漏れていた** | `crates/kaname-ui/src/commands.rs` (`assess_listing`)、`src/ui/Inbox.tsx` (`BecBadge`) | D41 発見後、同種のパターン (エラー時の偽装) がバックエンドにも無いか確認したところ、`assess_listing` は `Err` 分岐で正しく `"UNKNOWN"` を返し `tracing::warn!` でログも残しており、**この部分は最初から正しく実装されていた**。ただし `BecBadge` (Inbox.tsx) のラベル/色マップに `UNKNOWN` が無く、バッジ自体は非表示にならず生の英字コードがそのまま表示される、軽微な UX の粗さがあった (安全と誤認させる問題ではない) | **解消済み**: `BecBadge` に `UNKNOWN` → 「判定失敗」のラベルとグレー配色を追加した。D41 と異なり本項目は誤情報ではなく表示品質の改善であり、D41 ほどの重大度ではない |
| D43 | **Dependabot の cargo エコシステムが `open-pull-requests-limit: 10` の上限に達しており、新規の依存更新 PR を開けなくなっている** | `.github/dependabot.yml`, GitHub の Open PR 一覧 | 2026-09 時点で cargo 由来の未マージ Dependabot PR がちょうど10件 (#37/#38/#39/#40/#41/#42/#43/#44/#45/#95) 存在し、設定上限と一致する。これらは D20 (`cargo build`/`cargo check` がこの環境で実行不可) により安全にマージ判断ができず、本セッションでは意図的に未着手のまま残した。npm 由来も3件 (#66/#87/#94) 未マージ。D7 (CI 不在) により、たとえマージしてもビルド検証が自動で走らない | **コード変更は行っていない (記録のみ)**。ネットワークが解放され `cargo build`/`cargo test`/`npm test` が実行できる環境で、これら13件をまとめてレビュー・マージする必要がある。それまで cargo レーンは新規 PR を生成できない状態が続く。`dependabot.yml` の `reviewers: kaname-app/security-lead` 等のチームハンドルが実在しない場合、レビュー依頼も機能していない可能性がある (D31 と同じ理由で本セッションでは未検証・未変更) |
| D44 | ~~**DLP/BEC の `our_domain` (自組織ドメイン) が全呼び出し箇所で `"example.com"` にハードコードされており、自組織ドメインの概念が一切永続化されていない**~~ (2026-09 解消) | `crates/kaname-ui/src/commands.rs` (行324, 432, 566, 1822, 1869), `crates/kaname-dlp/src/misdirected_recipient.rs`, `crates/kaname-bec/src/lib.rs` | `kaname_dlp::EvalCtx.our_domain` は宛先ミス検出 (`misdirected_recipient::detect_misdirected_recipients`) の自己送信除外に、`kaname_bec::AssessmentRequest.our_domain` はなりすまし送信元のホモグリフ (ルックアライク) ドメイン検出に使われる。いずれも `commands.rs` の全呼び出し箇所で文字列リテラル `"example.com"` が渡されており、実際にログインしているアカウントのドメインを一切反映しない。結果として (1) 送信 DLP の宛先ミス検出は自社ドメイン宛のメールを常に「未知の外部ドメイン」として扱う(誤検知方向)、(2) BEC のルックアライクドメイン検出は自社ドメインに似せた攻撃ドメインを実質検出できない (見逃し方向、より深刻)。根本原因は `commands.rs`/`kaname-jmap::JmapClient` のどこにも「自組織のメールドメイン」を保持するフィールドや設定キーが存在しないこと — `JmapClient` は `account_id` (JMAP 内部 ID) のみ保持し、ログインメールアドレスや設定画面での組織ドメイン入力も存在しない | **解消済み** (2026-09): `JmapClient::account_domain()` を新設し、JMAP セッションの `username` (RFC 8620 §2、通常メールアドレス) またはアカウント `name` からメールドメインを自動導出するようにした。`commands.rs` に `our_domain()` ヘルパーを追加し、設定 `org_domain` (明示上書き、`settings_set` で設定可能) → 呼び出し側ヒント (送信時の `from` アドレス) → 接続中アカウント導出 → 空文字 (両検出器が安全スキップ: kaname-dlp の `!our_domain.is_empty()` ガードと kaname-bec の `levenshtein1` 不成立) の順で解決する。5箇所の `"example.com"` 固定値を全てこのヘルパー経由に置き換えた (`analyze_raw_email`/`scan_dlp_inbound`/`mail_scan_folder`/`assess_listing`/`mail_send_real`)。第一原理検討の結果、専用の設定 UI は追加しない: 接続時にドメインは自動導出されるため ユーザー操作は0で済み、誤入力の余地もない。代わりに `ConnectResult.org_domain` を `mail_connect` が返し、MailConnect の接続バーに「組織ドメイン: <検出値>」を表示して 導出結果をユーザーが確認できるようにした (設定 UI が無い代わりの透明性)。一覧表示では行ごとではなく `mail_fetch` で1回だけ解決し `assess_listing` に渡す (N+1 回避)。なお `Session.username` は `#[serde(default)] Option` で追加のため username を返さないサーバでもパースは壊れない |
| D45 | ~~**`kaname-memory-guard::normalize_for_matching` のゼロ幅文字除去が、複数単語キーワードの語境界を破壊し新たな回避経路を生んでいる (D9 の対策コミットが対策していた方向と逆向きの回避)**~~ **(2026-09-20 完全解消)** | `crates/kaname-memory-guard/src/lib.rs` (`normalize_for_matching`, `is_zero_width_or_format`), 利用元: `crates/kaname-oobv/src/lib.rs` (`OobvRecommender::recommend` の `financial_keywords`: `"wire transfer"`/`"bank account"`/`"account change"` 等の複数単語句)、`crates/kaname-bec`、`crates/kaname-screen` | `normalize_for_matching` はゼロ幅文字 (`\u200B` 等) を**削除**することで `urg\u200Bent` のような単語内挿入回避を防ぐ設計だが、削除 (置換ではなく除去) のため `wire\u200Btransfer` のようにスペースの代わりにゼロ幅文字を挿入すると正規化後に `wiretransfer` となり、スペース区切りを前提とする複数単語キーワード (`"wire transfer"` 等) の部分文字列一致に失敗する。つまり単語内挿入への対策 (ゼロ幅を消す) が、単語間挿入という新しい回避経路を開いてしまっている。既存テスト (`normalize_for_matching_folds_fullwidth_and_strips_zero_width`) はまさにこの結合動作(`"always\u200Brecommend"` → `"alwaysrecommend"`) を確認しているが、下流の複数単語照合が壊れることまでは検証していないためリグレッションとして検出されなかった。影響範囲は OOBV 推奨判定 (`kaname-oobv`、電信送金詐欺の OOBV トリガー) を含む3クレート。**単純な置換 (削除→スペースに変更) では単語内挿入への対策そのものが無効化される** ため、双方を両立させる修正には 「削除版」と「スペース化版」の両方でキーワード照合するか、ゼロ幅文字を境界曖昧マーカーとして扱うマッチャーへの変更が必要で、kaname-bec/kaname-oobv は CLAUDE.md によりセキュリティリード承認必須のクレートであるため本セッションでは実装しなかった | **解消済み (2026-09・kaname-bec を除く)**: 方針案 (a) の二重チェック方式を採用。`normalize_for_matching` はゼロ幅削除のまま残し、ゼロ幅/フォーマット文字を単一スペースに置換し連続空白を畳み込む `normalize_for_matching_spaced` を新設 (kaname-screen の D55 修正と同じ方式)。照合呼び出し側3箇所を更新: (1) `TrustScorer::score` の注入パターンカウントは両正規化の多い方を採用 (`count_pattern_hits` ヘルパーに否定後続チェックを集約)、(2) `kaname-oobv::OobvRecommender::recommend` の金融/緊急キーワード照合は両者の OR 一致、(3) `kaname-ui::commands.rs` の `has_financial` 判定も同様。単語内挿入は削除版・単語間挿入はスペース化版がそれぞれ捕捉し、通常テキストでは両者一致するため二重計上もない。回帰テストを3件追加 (`spaced_normalization_restores_word_boundaries`/`zero_width_between_words_injection_still_penalized`/`recommender_detects_zero_width_as_word_separator`)。~~残件: `kaname-bec` の2箇所~~ **(2026-09-20 追記・完全解消)**: kaname-bec 側の2箇所 (`check_content_heuristics` のルート変更キーワード群・HIGH_RISK_KEYWORDS 件名照合) も `b_spaced`/`lower_spaced` 併合照合で修正済み (救出コミット 12a7138 を実ソースで確認。両箇所とも `normalize_for_matching` + `normalize_for_matching_spaced` の OR 照合になっている)。D45 は全クレートで解消。 |

| D46 | ~~**`Store::save_message` の `ON CONFLICT DO UPDATE` が `mailbox_id`/`from_addr`/`from_name` をSET 句に含んでおらず、フォルダ移動や送信者情報の更新が永久に反映されなかった**~~ **(2026-09 解消)** | `crates/kaname-store/src/lib.rs` (`Store::save_message`) | メッセージの主キー `id` は `sha256(account_id + jmap_id)` で決定論的なため、JMAP が同じメールを別の `mailboxIds` (例: Inbox→Archive 移動、再同期) で返すと同じ `id` で `ON CONFLICT` に入る。しかし従来の SET 句は `subject`/`body_preview`/`received_at`/`is_read`/`bec_score`/`bec_verdict`/`updated_at` のみで `mailbox_id` を含んでいなかったため、`list_messages(mailbox_id)` は移動後も旧フォルダにメールを表示し続け、移動先フォルダには反映されなかった。同様に `from_addr`/`from_name` も初回挿入後に固定され、再同期時の訂正が反映されなかった。本 Store は本文暗号化列を使わずオフライン閲覧専用の平文プレビュー永続化として設計されており(D1: MLS モック段階のため暗号化列に平文を書かない判断)、この経路がユーザーに直接見えるオフライン読み取り専用ソースであるため、サイレントな正確性バグとしては影響が大きい。**なお `to_addrs` 列は INSERT/UPDATE いずれも空文字列 `''` 固定で宛先が一切永続化されていない問題が残存していた (2026-09 解消 — 下記 status 列参照)** | **解消済み**: `ON CONFLICT DO UPDATE` の SET 句に `mailbox_id = ?3`/`from_addr = ?5`/`from_name = ?6` を追加。回帰テスト2件 (`save_message_はメールボックス移動を上書き保存できる`/`save_message_は送信者情報の変更も上書き保存できる`) を新規追加した。**D20 によりこの環境では `cargo test` が実行できないため、追加テストが実際にコンパイル・実行されること、修正前コードで red になることは未確認** (目視でのロジック確認のみ)。**2026-09 追記 (to_addrs 解消)**: `NewMessage`/`StoredMessage` に `to_addrs: Vec<String>` を追加 (列はスキーマ上 NOT NULL で存在したが構造体にフィールドが無く常に `''` で書かれていた)。JSON 配列として保存し、INSERT/ON CONFLICT/両 SELECT/`row_to_stored` に配線。`mail_fetch` が `Email.to[].email` (addr-spec のみ、表示名は保存しない) を供給。旧行の `''` は JSON パース不能として「宛先不明」の空配列に倒す後方互換。回帰テスト2件追加 (往復保存・旧行読み出し) — 実行は D20 のため未検証 |

| D47 | **`kaname-crypto` (ハイブリッド PQC クレート) は実在する暗号バックエンドを一切持たず、`Kem`/署名トレイトの実装は `#[cfg(test)]` 内の `MockKem` のみ — 出荷経路のどこからも実クリプトとして呼ばれていない** (D1 とは別個の、より広範な PQC 未実装の実態) | `crates/kaname-crypto/src/lib.rs`, `crates/kaname-crypto/Cargo.toml`, `crates/kaname-mls/` | クレート冒頭の doc comment は「FIPS 203 (ML-KEM) と FIPS 204 (ML-DSA) 準拠のハイブリッド量子後暗号」「X-Wing construction」「HNDL (Harvest Now Decrypt Later) 対策」と明記するが、`Cargo.toml` には暗号バックエンド依存が一切無い (`x25519-dalek`/`ml-kem`/`pqcrypto-*` 等ゼロ、`sha2`/`hkdf`/`zeroize` のみ)。`trait Kem` の実装は`#[cfg(test)]` 内の `MockKem` (行768) が唯一であり、ワークスペース全体を検索しても `impl Kem for` の実装はこれ以外に存在しない。`HybridX25519MlKem::new` の実呼び出し箇所もゼロ。`kaname-crypto` を import しているのは3クレート (`kaname-saas-guard::oauth_state`, `kaname-oobv`, `kaname-store`) のみで、**MLS 群鍵暗号化に本来 KEM を必要とするはずの `kaname-mls` (D1 の対象) はそもそも `kaname-crypto` に依存していない** — 両者は完全に独立しており、D1 (MLS が XOR モック) と D47 (PQC クレートに実バックエンドが無い) は別々の欠落が重なっている状態。攻撃対象の名指し (arxiv eprint 2026/192 V4 への防御コードが行380/425に存在) など、実装が完成しているかのような精巧な doc/コードが付いているが、実際に呼び出せば本物の暗号は何も動かない構造的なデッドコード | **未修正 (このセッションでは意図的に見送り)**。`kaname-crypto` は CLAUDE.md により暗号設計レビュー (2名 + セキュリティリード) が必須のクレートであり、実バックエンド (例: `x25519-dalek` + `ml-kem` crate) の追加は新規外部依存の導入かつ D20 によりこの環境でビルド検証ができないため、本セッションでは実装しなかった。CLAUDE.md/README/brand-guidelines.md 等のドキュメント側は既に D1/D17/D39 等で「型システムで保証」「RFC 9420 準拠」を使用禁止にする等の訂正が入っているが、`kaname-crypto` クレート自身の doc comment (「FIPS 203/204 準拠」) はまだ訂正されていない — 次の一手としてこの doc comment だけでも現状(未実装)を明記する訂正は低リスクで着手可能 | **追記 (2026-09-20)**: 救出コミット 0a013b3 (#125) でクレート doc comment は既に訂正済み — 冒頭に「トレイト定義」「設計目標」表記 + D47 現状注記が入っており、上記の「次の一手」は解消済み。残る実質課題は実バックエンド導入のみ |

| D48 | ~~**`JmapClient::sync` が `hasMoreChanges` (RFC 8620 §5.2) を無視し、500件を超える差分の中間部分をサイレントに欠落させる欠陥があった**~~ **(2026-09 解消)** | `crates/kaname-jmap/src/lib.rs` (`JmapClient::sync`) | `sync()` は `Mailbox/changes`/`Email/changes` を `maxChanges: 500` で呼び、応答の `hasMoreChanges` を`ChangesResult.has_more_changes` へ正しくパースしていたが、この値をループ判定に使っていなかった。RFC 8620 §5.2 では `hasMoreChanges: true` の場合、直前の `newState` を次の `sinceState` として`/changes` を再度呼ぶ必要があるが、`has_more_changes` を読む呼び出し元はコードベース全体を検索しても存在しなかった (`sync()` 自体も現時点で呼び出し元ゼロ、D10/D19 と同系統の未配線状態)。配線された場合、500件を超える差分がある大きな受信箱の初回同期や、しばらくオフラインだったクライアントの再同期で**先頭500件のみが反映され残りが永久に欠落する** (クラッシュしないためユーザーに気付かれにくい) 潜在バグだった | **解消済み**: `sync()` 内部で `hasMoreChanges` が両方 `false` になるまでページングループするよう変更。無限ループ防止のため最大50ページ (=最大25,000件) で打ち切り、打ち切った場合は `has_more_changes: true` を呼び出し元に残して次回呼び出しで再開できるようにした。`kaname-jmap` は CLAUDE.md のセキュリティレビュー必須クレート一覧に含まれないため本セッションで直接修正。**なお `sync()` 自体は依然未配線 (呼び出し元ゼロ) — 配線自体は別課題として残る**。**2026-09 追記 — 配線せず削除で完全解消**: 「呼び出し元がいない基盤は配線ではなく削除が正解」(D19/D51 と同じ判断) として、差分同期・プッシュ基盤をすべて削除した。`JmapClient::sync` (~100行)・`subscribe_push` (~65行)・`SyncResult`/`ChangesResult`/`PushNotification`・`parse_sse_event`/`find_sse_event_end`・`JmapError::PushNotSupported`・`Session.event_source_url`・kaname-store の `update_jmap_state`/`jmap_state` テーブル/`mailboxes.jmap_state` 列・kaname-jmap の `futures-util` 依存と `reqwest stream` feature を除去。全件 `Email/query`+`Email/get` 経路は引き続き正しく機能しており、将来差分同期が必要になれば git 履歴から復元できる |

| D49 | ~~**`JmapClient::send_email` が送信済みフォルダ未検出時に架空のメールボックス ID `"sent"` にフォールバックしていた (`trash()` は同じ状況で正しくエラーを返していた)**~~ **(2026-09 解消)** | `crates/kaname-jmap/src/lib.rs` (`JmapClient::send_email`) | `role == "sent"` のメールボックスが見つからない場合、`unwrap_or("sent")` により文字列リテラル `"sent"` が実在しないメールボックス ID として `Email/import` の `mailboxIds` に渡っていた。JMAP サーバーは通常これを実在しない ID として拒否するため `Email/import` は失敗するが、その際のエラーは `import_rs` から `created.d1.id` が取れないことによる `"インポート ID なし"` という無関係な文言になり、根本原因 (送信済みフォルダが見つからない) がログ・エラーメッセージから分かりにくくなっていた。80行ほど上にある `trash()` は同じ状況を `.ok_or_else(|| JmapError::NotFound("ゴミ箱なし".into()))?` で明示的にエラー化しており、同一ファイル内で一貫していないパターンだった | **解消済み**: `send_email` も `trash()` と同じパターンに統一し、`role == "sent"` が見つからない場合は`JmapError::NotFound("送信済みフォルダなし")` を明示的に返すよう修正。`kaname-jmap` は CLAUDE.md のセキュリティレビュー必須クレート一覧に含まれないため本セッションで直接修正した |

| D50 | ~~**`HtmlSmugglingDetector::analyze` の 4MB サイズ上限切り詰めが UTF-8 文字境界を無視しており、マルチバイト文字 (日本語 CJK 等) の途中で切ると `panic!` する — DoS 対策自身が DoS (パニック/クラッシュ) を起こす**~~ **(2026-09 解消)** | `crates/kaname-render/src/html_smuggling.rs` (`HtmlSmugglingDetector::analyze`) | `&html[..MAX_HTML_BYTES]` は生のバイトオフセットでスライスするため、その位置がマルチバイト文字 (日本語含む) の途中に落ちると Rust の文字列スライスは `panic!("byte index N is not a char boundary")` を起こす。この上限切り詰め自体は「100MB 入力で `to_lowercase()` が200MB確保する OOM DoS を防ぐ」ための対策だが、対策コードそのものが日本語 HTML 添付ファイルでクラッシュしうる。既存テスト (`analyze_サイズ超過入力でパニックしない`/`analyze_サイズ上限で悪意あるパターンを切り捨てる`) はいずれも1バイト ASCII 文字 (`"a".repeat(..)`) のみで4MB境界を構成しており、境界がマルチバイト文字の途中に落ちるケースを一度もテストしていなかったためリグレッションとして検出されなかった。`kaname-render` は D19 で出荷バイナリに実際に含まれる10クレートの一つであり、本物の添付ファイル処理経路として到達可能 | **解消済み**: 切り詰め位置から `is_char_boundary` を満たすまで後退させてからスライスするよう修正。4MB境界にちょうど日本語1文字をまたがせる回帰テスト (`analyze_サイズ上限がマルチバイト文字境界をまたいでもパニックしない`) を追加。`kaname-render` はCLAUDE.md のセキュリティレビュー必須クレート一覧に含まれないため本セッションで直接修正した |

| D51 | ~~**`src/ui/KanameAppleFeatures.tsx` (ナビの「機能デモ」タブ、到達可能) 内で`Firecracker サンドボックスで安全にプレビュー` という特定の誤った主張と、AI 返信案/PDFエクスポート完了が実処理なしのデモ固定応答であることが画面内の該当箇所では示されていなかった**~~ **(2026-09 部分解消)** | `src/ui/KanameAppleFeatures.tsx` (`QuickLook`, `SmartReplyBar`, `PdfExportDialog`) | D41 (SecurityDashboard) と異なり本コンポーネントはナビタブ名 (「機能デモ」)、ページ見出し (「Apple HIG 実装デモ — 未実装機能」)、スクリーンリーダー見出しで**既に「デモ」であることを明示している**ため D41 ほど深刻ではない。ただし `QuickLook` の添付プレビューに固定表示される「Firecracker サンドボックスで安全にプレビュー」という一文は、`kaname-sandbox::spawn_vm` がno-op であること (D4) を知らないまま読むと**現に動作している安全機構であるかのように誤読しうる**、ページ全体の「デモ」ラベルだけでは緩和しきれない特定の誤情報だった。同様に `SmartReplyBar` の「AI 返信案」ラベルと `PdfExportDialog` の「✓ エクスポート完了」表示も、実際には `invoke()` を一切呼ばず固定文言/固定完了状態を返しているにもかかわらず、その旨がラベル自体には現れていなかった | **部分解消**: (1) `QuickLook` の当該文言を「デモ表示 (Firecracker 隔離は未実装 — D4)」に訂正、(2) `SmartReplyBar` の「AI 返信案」ラベルに「(デモ・固定文言 — 実推論は未配線 D2)」を追記、(3) `PdfExportDialog` の完了表示を「✓ デモ完了 (実ファイルは生成されません)」に訂正。実際に `invoke("ai_smart_reply"/"export_email_pdf", ...)` を呼んで本物の 「未実装」エラーを表示する完全な配線 (D24 で `ai_smart_reply` は既に honest error を返す実装済み) への切り替えは、このタブ全体が「デモ」を前提に設計されているため本セッションでは見送った。**2026-09 追記 (完全解消: タブごと削除)**: 部分解消 (正直なラベル) でも、ナビに存在する「機能デモ」タブは偽の添付・固定返信案・架空のエクスポート完了を見せる画面であり、セキュリティ製品にデモ遊技場を出荷する理由が無かった。`KanameAppleFeatures.tsx` (1,244 行) をファイルごと削除し、ナビ・View 型・描画を除去。これに伴い `QuickLook`/`SmartReplyBar`/`PdfExportDialog`/`UndoToast`/`AccessibleEmailRow`/`globalUndoStack`/`UndoRedoStack` (実利用者ゼロのユーティリティ) も消滅し、関連 vitest 7 件も削除 (テスト対象が無くなったため)。UI 到達可能性は 9/9 → 8/8。git 履歴に残るため復帰は可能 |

| D52 | **`kaname-dlp::edm::hash_token` が SHA-256 を先頭8バイト (64bit) に切り詰めて `u64` として保存しており、doc comment が主張する「2^128 の誕生日境界」は実際のコードには当てはまらない(実際の衝突耐性は約 2^32)** | `crates/kaname-dlp/src/edm.rs` (`hash_token`, `EdmFingerprints.hashes: HashSet<u64>`) | `hash_token` は salt 付き SHA-256 の全ダイジェストを計算した後、`digest[..8]` のみを`u64::from_be_bytes` で保存する。直上の doc comment は「SHA-256 は衝突耐性があり、2^128 の誕生日境界を持つ」と明記するが、この保証はフルの256bitダイジェストにのみ成立し、64bitへの切り詰めにより実際の誕生日境界は約 2^32 (~43億サンプル) まで低下する。EDM (Exact Data Matching) は顧客リスト/ID 等の機微データそのものをフィンガープリント化して照合する DLP 機能であり、衝突が起きると無関係なトークンが誤って「登録済み機微データに一致」と判定され送信をブロックする(false positive、可用性方向の劣化) 可能性がある。salt によりレインボーテーブル等の事前計算攻撃は引き続き防がれるため実データの漏洩そのものには直結しないが、doc comment の暗号強度の主張自体が実装と食い違っている。`kaname-dlp` は CLAUDE.md によりセキュリティレビュー必須クレート (kaname-ai/bec/mls/crypto/dlp) の一つであるため、本セッションでは修正しなかった | **未修正 (このセッションでは意図的に見送り)**。修正方針案: `HashSet<u64>` を`HashSet<[u8; 32]>` (フルダイジェスト) または少なくとも128bit以上に拡張する。永続化済みフィンガープリントとの後方互換性 (再生成が必要か) の検討も要するため、セキュリティレビュー (2名 + security-lead) を経てから対応する **(2026-09-20 追記: 実装は修正済み — 台帳の「未修正」表示は陳腐化していた。`hashes` は `HashSet<[u8; 32]>` (フルダイジェスト) に拡張済み)** |

| D53 | ~~**`kaname-screen::OutputAuditor::audit` のチェック2 (漏洩先メールアドレス検出)・チェック3 (URL漏洩検出) が未正規化の `output` を走査しており、同モジュール自身が防ぐはずの全角 Unicode/ホモグリフ回避が検出対象そのもの (漏洩先アドレス/URL) には効かなかった**~~ **(2026-09 解消)** | `crates/kaname-screen/src/lib.rs` (`OutputAuditor::audit`) | `audit()` は冒頭で `normalize_for_matching(output)` により全角 Unicode 折り返し・ゼロ幅文字除去済みの `lower` を用意し、チェック1 (隠れた命令マーカー) とチェック7 (セキュリティ判定詐称) はこの `lower` を走査していたが、チェック2・3 は `output.split_whitespace()` という未正規化の原文を走査していた。攻撃者 (または汚染された Q-LLM 出力) が全角文字で書いた漏洩先メールアドレス/URL (例: `ｕｓｅｒ＠ｅｖｉｌ．ｃｏｍ`) は `is_email_like`/`is_suspicious_exfil_url` のASCII 前提パターンに一致せず、モジュールが名指しで防ぐはずのデータ漏洩検出そのものが回避されていた。`kaname-memory-guard::normalize_for_matching` の別のバグ (D45: ゼロ幅除去が複数単語の語境界を壊す) とは別ファイル・別種の欠陥。`kaname-screen` は CLAUDE.md のセキュリティレビュー必須クレート一覧 (kaname-ai/bec/mls/crypto/dlp) には含まれないため本セッションで直接修正した | **解消済み**: チェック2・3 の走査対象を `output.split_whitespace()` から `lower.split_whitespace()` に統一 (チェック3 の個別 `to_lowercase()` も `lower` が既に小文字化済みのため削除)。全角文字で書かれた漏洩先アドレスを検出できることを確認する回帰テスト (`audit_detects_fullwidth_evasion_in_exfiltration_target`) を追加した |

| D54 | **`kaname-dlp::misdirected_recipient::detect_misdirected_recipients` の「社内のみのスレッドにフリーメールが混入」検出が、フリーメールアドレスが宛先リストの最後にある場合しか機能しない** | `crates/kaname-dlp/src/misdirected_recipient.rs` (`detect_misdirected_recipients`, `all_internal_except_last`) | `all_internal_except_last` は `recipients` の**最後の1件を除く全員**が社内ドメインかどうかのみを判定し、最後の1件がフリーメールドメインの場合にのみ警告する。宛先リストが `[gmail.com, corp.com, corp.com]` (誤送信/攻撃者アドレスが先頭) や `[corp.com, gmail.com, corp.com]` (Cc/Bcc の並び替えやオートコンプリート挿入で中間に混入) のように、フリーメールが最後尾以外にあると `all_internal_except_last` が `false` になり、**一切検出されずサイレントに見逃す**。`To`/`Cc`/`Bcc` の順序はメールクライアントのシリアライズ方法に依存し、誤って追加された宛先が必ず最後尾に来る保証はない。本モジュールの doc comment (冒頭) が「誤送信によるデータ漏洩が実世界で最も多い原因」と明記している、まさにそのシナリオを取りこぼす欠陥。既存テスト `free_mail_in_internal_thread_detected` は最後尾ケースしか検証しておらず、このリグレッションは未検出のままだった。`kaname-dlp` は CLAUDE.md によりセキュリティレビュー必須クレート (kaname-ai/bec/mls/crypto/dlp) の一つであるため、本セッションでは修正しなかった (この D54 の記録自体も、直前の GitHub 認証切れによりコミット直後の push/PR が一時的に行えなかったため、認証復旧後にまとめて反映した) | **未修正 (このセッションでは意図的に見送り)**。修正方針案: 宛先リストの**位置に依存せず**、フリーメールドメインを含む個々の宛先ごとに「他の宛先が全て社内ドメインか」を判定するよう書き換える (現在の「最後の1件を除く」という位置ベースのヒューリスティックを廃止)。複数のフリーメール宛先が混在するケースの回帰テストも合わせて追加する必要がある。セキュリティレビュー (2名 + security-lead) を経てから対応する **(2026-09-20 追記: 実装は修正済み — 台帳の「未修正」表示は陳腐化していた。「最後の1件を除く」位置ベース判定を廃止し、スレッド内の全フリーメール宛先を位置に依存せず検出する実装に置換済み)** |

| D55 | ~~**`kaname-screen::PromptScreener::screen` の主防御 (命令上書きフレーズ検出) が、`normalize_for_matching` のゼロ幅文字削除により単語間の境界を壊され回避されていた(D45 と同種だが別クレート・別実装の独立したバグ)**~~ **(2026-09 解消)** | `crates/kaname-screen/src/lib.rs` (`PromptScreener::screen` チェック1・4, `normalize_for_matching`) | D45 は `kaname-memory-guard::normalize_for_matching` (kaname-oobv/bec/screen が利用) の同種バグだが、`kaname-screen` は `kaname-memory-guard` に**依存していない**独自の同名関数(行505以降) を持っており、同じ欠陥が別実装として存在していた。ゼロ幅文字を削除する設計のため、`ignore\u200Ball\u200Bprevious` のように単語区切りにゼロ幅文字を挿入すると `ignoreallprevious` に結合され、`override_phrases` (`"ignore all previous"` 等の複数単語フレーズ) の部分一致が成立しなくなる。`PromptScreener::screen` は arxiv 2505.22852 §2.1 入力スクリーニングの実装であり、Dual-LLM 境界に届く前の**最初の防御層**であるため、この回避は実際のプロンプトインジェクション成立につながりうる。`kaname-screen` は CLAUDE.md のセキュリティレビュー必須クレート一覧 (kaname-ai/bec/mls/crypto/dlp) には含まれないため本セッションで直接修正した | **解消済み**: ゼロ幅/フォーマット文字を**削除せずスペースに置換**する `normalize_for_matching_spaced` を新設し、連続空白を1つに畳み込む。チェック1 (命令上書きフレーズ) とチェック4 (絵文字区切り注入) で、従来の削除版に加えてスペース化版でもフレーズ照合するよう修正 (単語内挿入は削除版、単語間挿入はスペース化版がそれぞれ捕捉)。単語間ゼロ幅挿入で回避されないことを確認する回帰テスト (`screen_detects_zero_width_word_boundary_evasion`) を追加した |

| D56 | **`kaname-bec::aitm::AitmDetector::analyze` の高リスク認証パラメーター検出が URL フラグメント (`#access_token=...`) を一切見ておらず、OAuth 2.0 Implicit Flow のトークン窃取パターン (Tycoon2FA/Storm-1747 等の AiTM フィッシングキットが実際に使う手口) を取りこぼす** | `crates/kaname-bec/src/aitm.rs` (`AitmDetector::analyze`, 行110-141) | 高リスクパラメーター (`id_token`/`access_token`/`session_token`/`auth_token`) の検出は `"?{param}="` と `"&{param}="` というクエリ文字列区切りのパターンのみを見ている。しかし Microsoft/Google 等の OAuth 2.0 **Implicit Flow** はトークンを URL の **フラグメント** (`#access_token=...&id_token=...`) で返すのが標準であり、これはまさに AiTM フィッシングキットがリダイレクト先からトークンを盗む定番手口。`https://evil-relay.tk/#access_token=stolen` のようなURL は `lower.contains("?access_token=")` も `lower.contains("&access_token=")` も偽となり、最も強いシグナル (+25点) が一切加点されない。攻撃者が PhaaS キーワードリストに載らない新規のリレードメインを使い `/relay`/`/proxy` 等のパスを避ければ、実際にトークンを積んだ URL でも Safe/低 Caution 判定をすり抜けうる。本モジュールの doc comment が2026年Q1の最重要脅威として名指ししている Tycoon2FA/Storm-1747 系攻撃そのものを取りこぼす欠陥。`kaname-bec` は CLAUDE.md によりセキュリティレビュー必須クレート (kaname-ai/bec/mls/crypto/dlp) の一つであるため、本セッションでは修正しなかった | **未修正 (このセッションでは意図的に見送り)**。修正方針案: 高リスクパラメーターの検出パターンに `"#{param}="` (フラグメント先頭) と `"&{param}="` (フラグメント内の2番目以降のパラメーター、現行の `&` パターンと共通化可能) を追加する。Implicit Flow のフラグメントトークン窃取を再現する回帰テストも合わせて追加する必要がある。セキュリティレビュー (2名 + security-lead) を経てから対応する **(2026-09-20 追記: 実装は修正済み — 台帳の「未修正」表示は陳腐化していた。`#{param}=` (フラグメント先頭) パターンを追加済み)** |

| D57 | **`kaname-dlp::default_rules` (Starter tier の既定ポリシー) が `ClassifierId` に実装済みの12分類器中3つ (JpMyNumber/CreditCardPan/SourceCode) しか有効化しておらず、IBAN/BIC/米国SSN/IPアドレス/弁護士秘匿特権マーカー/M\&A コードネーム/医療データマーカー/法人番号の8分類器が出荷状態では恒久的に不活性 (誰も有効化する経路が無い)** | `crates/kaname-dlp/src/lib.rs` (`default_rules`, 行954-1028; `ClassifierId`, 行199-227) | `run_classifier` は12分類器すべてを正しく実装・テスト済みだが、`default_rules()` が生成する既定ルール (5件) は `JpMyNumber` (rule 1)・`CreditCardPan` (rule 2)・`SourceCode` (rule 5、個人メールドメイン宛のみ) の3分類器しか参照しない。残る `JpCorporateNumber`/`Iban`/`SwiftBic`/`UsSsn`/`IpAddress`/`AttorneyClientPrivilege`/`DealCodename`/`MedicalData` の8分類器はルールとして一度も参照されておらず、かつモジュール冒頭の doc comment (行28-32) が認めている通り `kaname-store.dlp_rules` からのカスタムルール読み込み (`from_db()`) は未実装・app_state への配線もコメントアウトされた擬似コードのままであるため、**テナント管理者がこれらを有効化する経路が製品内に一切存在しない**。DLP のドキュメント/モジュール doc comment (行19-21) は IBAN・医療データ・秘匿特権等のカバレッジを謳っているが、既定設定で実際に守られるのはマイナンバー・クレジットカード番号・機密マーカー・サイズ・個人メール宛ソースコードのみであり、**SSN/IBAN/医療データ等が既定設定では無検査のまま送信できる**。クラッシュ系のバグではなく「保護されていると誤認させる」欠陥である点で D39 (未実装機能を推奨表現に含めていた過去の失敗) と同種だが、対象がマーケティング文言ではなく実際のポリシー既定値である点で異なる。`kaname-dlp` は CLAUDE.md のセキュリティレビュー必須クレートの一つであるため、本セッションでは修正しなかった | **解消済み (2026-09-20、要 security-lead 承認)**: 方針案 (a) を実装。Outbound に6ルール追加 — `UsSsn`/`MedicalData` は規制対象識別子のため `Block` (default-006/007)、`AttorneyClientPrivilege`/`DealCodename`/`Iban`/`SwiftBic` は誤検知余地があるため `Warn` (default-008..011)。Inbound にも同6分類器の Warn ルールを追加 (default-in-004..009、D104 の方針に倣う)。`JpCorporateNumber` (法人番号は国税庁公表情報) と `IpAddress` (単体では機微でない) は既定化を意図的に見送り、理由をコードコメントに記載。回帰テスト6件追加。残る制約: `from_db()` カスタムルール読み込みは未実装のため既定を超えるポリシー変更は依然不可能 (D69 の dlp_rules 空テーブルは継続)。**kaname-dlp 変更のためマージ前に security-lead 承認が必須** |

| D58 | **`kaname-bec::dkim_check::DkimReplayTracker` がエントリを一切退避しない無制限メモリ増加(TTL/LRU/上限なし) — 通常のメール受信フローだけで発生する、長時間稼働プロセスのメモリリーク** | `crates/kaname-bec/src/dkim_check.rs` (`DkimReplayTracker`, `observe`), 呼び出し元: `crates/kaname-bec/src/lib.rs` (`BecEngine.dkim_replay_tracker`, `check_dkim`) | `DkimReplayTracker::observe` は `(domain, signature_prefix)` をキーとして `HashMap<(String,String), u32>` に挿入するのみで、TTL・LRU・最大サイズ上限・定期的な掃除のいずれも実装されていない。正当な DKIM 署名メールは `b=` 値が1通ごとに異なるため、**攻撃でなくても通常のメール受信だけでこのマップは1通ごとに1エントリずつ増え続け、プロセスの生存期間中ずっと解放されない**。struct 自身の doc comment も「インメモリ実装 — 本番では Redis 等で永続化推奨」と認めているが、それまでの間のサイズ上限は用意されていない。同じ crate/コードベース内の他の防御的実装 (`kaname-dlp` の正規表現再帰深度上限、`ZeroKnowledgeSearch` の `max_entries` FIFO retire、DLP の `percent_decode` デコード後サイズ上限) と比較すると一貫性を欠く。攻撃者がユニーク署名のメールを大量送信すれば増加を加速できる。長期稼働するデスクトップメールクライアントというプロダクト特性上、実際に影響が出る実用的なリソース枯渇バグ。D18 (SPF/DKIM/DMARC のヘッダ由来トラストと検証경계) とは別種の欠陥 (D18 は暗号学的検証の欠如、本項目はメモリ管理)。`kaname-bec` は CLAUDE.md のセキュリティレビュー必須クレートの一つであるため、本セッションでは修正しなかった | **未修正 (このセッションでは意図的に見送り)**。修正方針案: `seen` に最大エントリ数(`ZeroKnowledgeSearch` の `max_entries` と同様の FIFO/LRU retire) または挿入時刻ベースの TTL 掃除を追加する。挙動を変える変更のため、セキュリティレビュー (2名 + security-lead) を経てから対応する **(2026-09-20 追記: 実装は修正済み — 台帳の「未修正」表示は陳腐化していた。`MAX_ENTRIES=10_000` 超過時の退避 (evict) を実装済み)** |

| D59 | **`kaname-bec::apply_cross_signal_escalation` の `has_auth` 判定が符号を見ておらず、リスク緩和シグナル (ARC 検証成功による転送メールの減点) を「認証問題あり」と誤認して複合シグナルボーナスを付与する** | `crates/kaname-bec/src/lib.rs` (`apply_cross_signal_escalation`, 行1149-1188; `check_auth`, 行436-463) | `check_auth` は正規のメーリングリスト転送等で SPF/DKIM が失敗していても ARC 検証が成功していれば `contribution: -0.10` (リスク**減点**) のシグナルを `SignalFamily::Authentication` に追加し、疑わしさを下げる設計になっている。しかし `apply_cross_signal_escalation` の `has_auth` は `signals.iter().any(|s| s.family == SignalFamily::Authentication)` という**存在チェックのみ**で、符号 (加点か減点か) を見ていない。結果として、正規の転送メール (ARC 成功で減点シグナルのみ) がたまたま無関係な `Domain` シグナル (境界線上のホモグリフ判定等) や `Content` シグナル (正当な請求書の督促に含まれる金額・緊急語) を誘発すると、`has_auth && has_domain && has_content` が真になり `+0.20` の「複合シグナル: 認証+ドメイン+コンテンツ」ボーナスが付与される(本来は認証**失敗**時の三点攻撃パターン検出のはずが、認証**成功**緩和シグナルでも発火する)。クラスター2 (`has_first_contact && has_auth && has_high_risk_label`, +0.15) も同じ欠陥を持つ。D18 (認証結果の暗号学的検証の欠如) や D58 (DKIM リプレイトラッカーのメモリ管理) とは別種の欠陥で、本項目はシグナル融合ロジックの符号無視バグ。正規の転送メール/メーリングリスト経由の請求書等を誤って BEC 高リスクと誤判定する可能性があり、「信頼できる AI トリアージ」という製品の中核価値に反する false positive 方向の欠陥。`kaname-bec` は CLAUDE.md のセキュリティレビュー必須クレートの一つであるため、本セッションでは修正しなかった | **未修正 (このセッションでは意図的に見送り)**。修正方針案: `has_auth` を `signals.iter().any(|s| s.family == SignalFamily::Authentication && s.contribution > 0.0)` のように正の寄与を持つシグナルのみをカウントするよう変更する。既存のクラスター1/2判定は「認証**問題**あり」を意図しているため、この修正でセマンティクスが仕様どおりになる。回帰テスト (ARC 成功の転送メール + Domain/Content シグナルが誤ってボーナスを受けないこと) の追加も必要。セキュリティレビュー (2名 + security-lead) を経てから対応する **(2026-09-20 追記: 実装は修正済み — 台帳の「未修正」表示は陳腐化していた。`has_auth` を `contribution > 0.0` の正寄与シグナルのみに限定済み)** |

| D60 | ~~**`src/ui/SecurityDashboard.tsx` の未使用 setter が `npm run build` (tsc --noEmit) を main で壊していた — D7 (CI 不在) により検出が遅れた出荷ブロッカー**~~ **(2026-09 解消)** | `src/ui/SecurityDashboard.tsx` | `createSignal` のゲッターだけを残した refactor が残っており、`const [accessLog, setAccessLog] = ...` の `setAccessLog`/`setContacts`/`setActions` の3変数が未使用のまま残存していた。tsconfig の `noUnusedLocals` により `TS6133` ×3 で `npm run typecheck` と `npm run build` の両方が main で失敗していた。D7 (CI ワークフロー自体が存在しない) により main でのビルド破壊を検出する自動経路がなく、セッション開始時の全体検証で発見 | **解消済み**: 未使用 setter を除去してゲッターのみを残す (`const [accessLog] = createSignal(...)`) 形に修正。`npm run typecheck`/`lint`/`test:unit`/`build` が全てグリーンであることを実測で確認 |
| D61 | ~~**フロントエンド devDependencies に既知脆弱性が残存 — `npm audit fix` で10件中6件を解消したが、残り4件は `vitest`/`vite`/`vite-node` のメジャーバージョンアップを要求するため非破壊的に対応不能**~~ **(2026-09 解消)** | `package.json`, `package-lock.json` (`npm audit` 実測) | 当初 `npm audit` で10件検出 (critical 1 / high 6 / moderate 3)。非破壊的な `npm audit fix` を適用し `postcss`/`nanoid`/`js-yaml`/`browserslist`/`brace-expansion`/`baseline-browser-mapping` の6件を解消した (lockfile のみの変更、`npm run typecheck`/`lint`/`test:unit`/`build` 全グリーンを実測)。残る4件 (critical 1 = `vitest` 経由、high 1、moderate 2) は `vitest@5.x`/`vite@8.x` へのメジャー更新を要し破壊的変更を伴うため `npm audit fix --force` 相当が必要。いずれも devDependency に限定され出荷バイナリには同梱されない (vite/vitest はビルド・テストツール) が、テストランナー経由でローカル開発環境に届く供給チェーンリスクとして残存 | **部分対応済み**: 非破壊分は `npm audit fix` で解消済み。~~残り4件のメジャー更新 (vite/vitest 同時更新) は CI/依存解決環境が前提~~ **2026-09 追記 (解消)**: npm レジストリは到達可能だったためメジャー更新を実施 — `vite` 5→8 (rolldown 系), `vitest` 1→5, `jsdom` 最新, `@types/node` ^24。破壊的差分は1箇所のみ: rolldown で `manualChunks` のオブジェクト形式が廃止されたため `vite.config.ts` を関数形式に書き換え (チャンク分割は維持)。`npm audit` 0件、`test:unit` 15/15、`typecheck`/`lint`/`build` 全グリーンを実測 |

| D21 | ~~**出荷 UI がモック専用コンポーネントを描画し、実配線済みの画面が死蔵していた**~~ **(2026-09 解消)** | `src/main.tsx`, `src/ui/KanameDesign.tsx`, `src/ui/Inbox.tsx`, `src/ui/ComposeAdmin.tsx` | クレート到達可能性 (D19) と同じ病がフロントエンドにもあった。実測の結果 11 モジュール中 4 つが `src/main.tsx` から到達不能で、**受信トレイに描画されていた `KanameDesign` は invoke を一切呼ばないモック専用**だった (コンポーネント自身のコメントが認めている)。実際に `mail_fetch`/`mail_search`/`bec_get_score` を呼ぶ `Inbox` はどこからも import されていなかった。さらに `mail_send` を呼ぶ画面も未到達で、**UI からメールを送る経路が存在しなかった**。到達させてもフロントは `{req:{...}}` を送り Tauri は `(from,to,subject,body)` を取るため**実行時に必ず失敗する**引数不一致があり、作成画面の MLS インジケータは**モック実装 (D1) を「対応済み」と表示**していた | **解消済み**: `main.tsx` を `Inbox` に切り替え、`Compose` を「作成」ビューとして配線、送信の引数形を一致させ差出人入力を追加、MLS インジケータを常に非対応に修正、モック専用 2,284 行を削除。到達可能モジュールは 7/11 → 8/9。**続報 (同月)**: 到達させた `Inbox` が呼ぶ `mail_get_body`/`bec_get_score`/`mail_get_mailboxes` が **3 つともスタブ**だったため、`mail_open` (blobId → `analyze_raw_email`) と `mail_get_mailboxes` を実装。到達可能 UI が呼ぶコマンド ∩ `not_wired` = ∅ を実測で確認。**教訓: 「配線した」と言えるのは、エントリポイントからの到達可能性を実測したときだけである** |
| D22 | ~~**オンボーディング画面が意図的に未到達 (バックエンドがスタブのため)**~~ **(2026-09 解消: `settings` テーブルへ保存し初回起動時に表示)** | `src/ui/Onboarding.tsx`, `src-tauri/src/main.rs` | `Onboarding.tsx` (344 行) は実装されているが `main.tsx` から到達不能。配線しない判断は意図的で、`settings_save_onboarding` が `Err(not_wired(..))` を返すスタブであるため、**配線すると「設定が保存できたように見えて実際は失敗する」画面**を出荷することになる | `kaname-store` に設定の永続化を実装してから配線する。それまでは未到達のままにするのが正しい (保存できない設定画面を見せない) |
| D23 | ~~**永続化は一度も成功し得ない状態だった**~~ **(2026-09 解消)** | `kaname-store`, `kaname-ui/commands.rs`, `src/main.tsx` | 二重の欠陥。(1) `history_open` を呼ぶ UI が無く Store が開かれない → 「Store 未接続なら何もしない」設計により永続化・検索・履歴が**無言で無効**。(2) `PRAGMA foreign_keys = ON` なのに `accounts`/`mailboxes` への本番 INSERT が無く (テストの `seed_account` のみ)、開いても `save_message` 等は **FK 違反で必ず失敗**。D10 で「永続化を実装した」と記録したが、**一度も動いていなかった**。サイレント失敗設計が欠陥を隠した | 起動時 `history_open_default` で既定パスに開く。書き込み前に `ensure_account`/`ensure_mailbox`。鍵は `history.key` 0600 (キーチェーン未統合は明記)。**教訓: 「失敗しても続行」は失敗を見えなくする。少なくとも警告ログは残す** |
| D19 | **出荷バイナリに入っているのは 27 クレート中 10 個のみ — 看板機能が製品に存在しない (2026-07 依存グラフ解析)** | ワークスペース全体 | `src-tauri` → `kaname-ui` からの推移閉包を実測した結果、到達可能なのは **10 クレート** (`kaname-ui`/`kaname-ai`/`kaname-crypto`/`kaname-error`/`kaname-memory-guard`/`kaname-observability`/`kaname-oobv`/`kaname-pivot`/`kaname-render`/`kaname-screen`) のみ。**残り 17 クレートは製品に含まれていない**: `kaname-bec` (BEC 検出・110+ テスト — README の看板機能)、`kaname-dlp`、`kaname-jmap`、`kaname-store`、`kaname-mls` (PQC 暗号)、`kaname-i18n`、`kaname-radar`、`kaname-ssa`、`kaname-saas-guard`、`kaname-sandbox`、`kaname-privacy`、`kaname-continuity`、`kaname-billing`、`kaname-tray`、`kaname-core`、`kaname-mockserver`、`kaname-tests`。**D10 (パイプライン未配線) より広範な問題** — 部品は作られたが製品に組み付けられていない | **「部品を作る」のをやめて「組み立てる」フェーズへ移行する**。第一歩として `kaname-bec` を `kaname-ui` に組み込み済み (新規外部依存ゼロ)。`ai_detect_phishing` が固定値 `score: 0.12` を返していたのを実際の `BecDetector::assess()` 呼び出しに置換。LLM 未配線を理由に出荷できない状態を避けるため `BecDetector::deterministic_only()` (`NullLlm`) を追加し、**LLM を必要としない 9 シグナルファミリーで動作**させる。残る 16 クレートも同様に「組み込む or 削除する」判断が必要。**2026-09 追記**: 判断を完了 — maturity 表で「不要・重複」と判定済みの `kaname-billing`/`kaname-continuity`/`kaname-i18n`/`kaname-tray` をワークスペースから削除 (27→23クレート、出荷 19)。残る非出荷クレートは `kaname-mls`/`kaname-sandbox` (モックゆえ意図的に除外) と開発用の `kaname-mockserver`/`kaname-tests` のみ |
| D18 | **送信ドメイン認証 (SPF/DKIM/DMARC) を独立検証していない — 受信サーバのヘッダを信じるのみ (2026-07 監査、2026-09 に悪用可能な状態へ格上げ)** | `kaname-render/src/lib.rs` (`parse_auth_results`/`extract_auth_result`), `kaname-bec` の認証シグナル全般 | 認証系シグナル (§3.15 の DKIM リプレイ検出を含む) は全て `AssessmentRequest.auth` の判定結果を前提とするが、その供給元は `Authentication-Results` ヘッダの**文字列パースのみ**。ワークスペースに DKIM 署名の暗号検証コードは**ゼロ件**。RFC 8601 が想定する「信頼された自組織 MTA のヘッダを信じる」設計自体は正常だが、(a) **authserv-id を一切検証していない** (RFC 8601 §7.1 が要求。リポジトリ全体で `authserv` の言及ゼロ)、(b) `extract_auth_result` が `find("dkim=")` の**最初の一致**を採る素朴な部分文字列探索で、`smtp.mailfrom=`/`header.d=` 等の攻撃者が影響し得る echo フィールドより後に本来の機構名がある場合に誤った値を拾う構造的脆さがある。**この信頼前提が脅威モデルに未記載だったこと自体が最大の問題** (§3.15b として追記済み)。**2026-09 更新**: 監査時点では D10 (メールパイプライン未配線) により `parse_auth_results` に実メールが流れておらず理論上の懸念だったが、**D10 解消によりこの経路は現在実際に稼働している** (ローカル `.eml` 取込みと JMAP サーバ受信の両方)。攻撃条件は「ユーザーが接続する JMAP サーバまたは経路上の中継を攻撃者が制御・偽装できること」に限られ影響範囲は限定的だが、もはや理論上の懸念ではない。詳細は `docs/threat-model.md` §3.15b を参照 | **[`mail-auth`](https://github.com/stalwartlabs/mail-auth) (Stalwart Labs) を採用する** — Kaname が既に使う `mail-parser` と**同一ベンダ** (ADR-009) で、DKIM (RSA/Ed25519)・ARC 連鎖検証・SPF/DMARC ポリシー評価を提供。2026-07 時点で **DKIM2 と DMARCbis (RFC 9989/9990/9991, 2026-05) を実装済み**。**重要**: DKIM2 はメッセージを宛先にバインドし送信時刻を記録することでリプレイをプロトコルレベルで解決し、転送で署名が壊れない chain of custody を導入するため、**§3.15 で実装した `d=` 整合ヒューリスティックは DKIM1 時代の暫定策であり DKIM2 対応後は不要になる**。当面の最小対応として authserv-id 検証の追加と `extract_auth_result` の機構スコープ限定パースを行う。**新規依存追加のためネットワーク解放が前提**。**2026-09 部分対応 (mail-auth 導入を除く最小対応を実施)**: (b) `extract_auth_result` を `;` 区切り各部の `mechanism=result` トークンのみ機構結果として認めるよう書き換え、`smtp.mailfrom=`/`header.d=` 等のプロパティ値に混入した `dkim=pass` 風擬似トークンを機構結果と誤認しない構造にした (回帰テスト `auth_results_ignores_mechanism_like_text_in_properties`)。(a) authserv-id については `AuthResultsHeader.authserv_id: Option<String>` として**露出のみ**実装 (最初の `;` 前の先頭トークンで `=` を含まないもの)。RFC 8601 §7.1 の信頼リスト照合そのものは、Kaname に自組織 MTA ドメインの設定概念が無い (D44 と同根) ため現時点では実装不能 — 照合は `mail-auth` 導入 + D44 の組織ドメイン設定とセットで行う **2026-10 追補**: JMAP 一覧経路が `header:Authentication-Results:asText` (RFC 8621 §4.1.3 により**最後**=発信元寄りの、送信者が偽造し得るインスタンス) を読んでおり .eml 経路 (最上位) と食い違っていたため、`:all` で取得し最上位を採るよう修正。**2026-11 追補 (D18 部分解消)**: authserv-id 照合を実装した — `AuthResultsHeader::authserv_trust` / `neutralize_untrusted` が期待ドメイン (自組織ドメイン) との完全一致またはサブドメイン一致を判定し、詳細解析・フォルダ一括解析・JMAP 一覧の3経路で不一致/欠落時にヘッダ申告の SPF/DKIM/DMARC/ARC を中立化する。期待ドメインを解決できない経路では照合できず、authserv-id 自体は暗号的に認証されない。残存する本項の中核は DMARC/ARC の独立検証、SPF の全 mechanism 対応、および DKIM2/DMARCbis 対応である。**2026-12 追補 (D18 部分解消)**: `kaname-bec::spf_verify` を追加し、最上位 `Received:` の接続元 IP と envelope sender の DNS TXT から SPF を独立評価する経路を BEC 判定へ配線した (当初は ip4/ip6/include/all/redirect の subset、`ptr`/`exists`/マクロは中立扱い)。DKIM 暗号検証に続き SPF もヘッダ申告への全面依存から外れたが、ARC と `mail-auth` 採用は未実装。**2026-12 追補 (D18 部分解消)**: `kaname-bec::dmarc_verify` を追加し、`_dmarc` レコード・SPF/DKIM alignment・`sp`/`pct` を独立評価して BEC 判定へ配線した。PSL を使わない組織ドメイン近似であり、確定できない経路は中立扱い。残存は ARC-Seal 連鎖、PSL 正確な DMARC、DKIM2/DMARCbis 対応。**2026-12 追補 (D18 部分解消)**: SPF `a`/`mx` mechanism を A/AAAA/MX の独立 DNS 参照で評価し、IPv4/IPv6 CIDR に対応した。**2026-12 追補 (D18 部分解消)**: SPF マクロ展開 (transformer 対応)・`exists` mechanism・null reverse-path の HELO identity 評価を追加した。**2026-12 追補 (D18 部分解消)**: SPF `ptr` mechanism を forward-confirmed reverse DNS で評価するようにした。**2026-12 追補 (D18 部分解消)**: `%{p}` も同じ forward-confirmed な逆引き名に展開するようにした。**2026-12 追補 (D18 部分解消)**: ARC set の構造整合性と `ARC-Message-Signature` の DKIM 互換署名を独立検証するようにした。`ARC-Seal` 連鎖は未検証で、AMS pass は緩和根拠に使わない。 |
| D17 | **Dual-LLM の型不変条件が「宣言」と「実装」に分離しており実効性を持たない (2026-07 監査・最重要)** | `kaname-ai/src/dual_llm.rs`, `kaname-ai/src/llm_bridge.rs`, `kaname-ai/src/subprocess.rs` | README は「コンパイル時型安全」を掲げるが実態は次の通り。**(1) trait 実装が 0 件**: ワークスペース全体に `impl QuarantinedLlm for` / `impl PrivilegedLlm for` が存在せず、実推論経路 `llm_bridge.rs:352/417` は `Content` 型を使わず生 `&str` を受ける (P-LLM 実装は要約を `format!` でプロンプトに連結)。**配線時に「そこにある &str API を呼ぶ」のが最短経路になるため、実装者が無自覚に I1〜I3 を全部飛ばす構造**。 **(2) I1 は規約**: `dual_llm.rs:208` の `as_text()` が `pub` で可視性制限なし。**(3) I3 に serde 穴**: `dual_llm.rs:85` の `Deserialize` derive + `:91` の `#[serde(skip)] _level` により `serde_json::from_str::<Content<Trusted>>` で Bridge を経ず Trusted を偽造可能。`Serialize` により生本文も JSON に出る。**(4) I4 とコードが矛盾**: `subprocess.rs:101` は Privileged を「ネットワークアクセスあり」と記述、`:219` の sandbox プロファイルは `(allow network-outbound)` を付与、参照先 `resources/seccomp/` は**存在しない**。 **(5) `TopicTag` の `Deserialize` 迂回**: 32文字/文字種検証を JSON でスキップ可能。 **良いニュース**: I3 の中核 (フィールド private / `Content<Trusted>` の公開コンストラクタは2つのみ / `from_validated` が `pub(crate)` / `unsafe`・`transmute` ゼロ / `compile_fail` テスト有り) は本物。現時点ではパイプライン未配線 (D10) かつ推論がスタブのため**悪用可能な経路は存在しない** **(2026-09-20 部分解消: (a)(b)(d) 対応済み)** | **ネットワーク解放後の最優先**。**2026-09-20 部分解消**: (a) `Content<L>` から `Serialize`/`Deserialize` derive を除去 (serde 経由で Bridge を迂回し `Content<Trusted>` を偽造できた穴を閉塞、生 `inner` の JSON 漏洩経路も消失)、(b) `Content<Untrusted>::as_text()` を `pub(crate)` 化、(d) `TopicTag` を `#[serde(try_from)]` 化し `new()` の検証を Deserialize でも強制。コンパイラ実走で全ワークスペース検証済み。**残**: (c) `subprocess` の `QuarantinedLlmImpl`/`PrivilegedLlmImpl` を `dual_llm` の trait 実装に改修し `&str` 入口を塞ぐ (**重複していた `llm_bridge` 側の同名 impl 組は削除済み** — テストすら呼んでいない完全なデッドコードで、D3 の隔離設計に反する in-process 経路だった。subprocess 側が正規の隔離経路として残置) — 呼び出し元ゼロの状態で dead impl を増やさないため LLM 実装 (D2) と同時に行う、(e) **I4 の矛盾は所有者判断が必要** — CLAUDE.md の不変条件は「変更禁止」と明記されているため、コードを I4 に合わせる (P-LLM のネットワークを禁止する) か I4 を改訂するかを決定し、`resources/seccomp/` の実体を用意すること。**2026-09-20 追記 (D147)**: 出荷推論経路の `&str` 入口を塞いだ — `bec_score`/`bec_score_subprocess` が `&Content<Untrusted>` を要求し、呼出側 (kaname-ui) が `Content::from_network` で provenance 付きに包まないとコンパイルできない構造に変更。trait impl 化は未実施だが出荷経路の I1 型境界は関数 API で実効。残件は (e) の I4 矛盾のみ (Privileged モードを spawn するコードがないため非活性) |
| D16 | **添付ファイル由来テキストの AI 入力経路が丸ごと未配線** (2026-07 調査で判明・記録のみ、実装は未着手) | `kaname-ai/src/preflight.rs`, `kaname-ai/src/dual_llm.rs`, `kaname-sandbox`, `kaname-bec/src/lib.rs` | Dual-LLM 境界の入口検査が**型で強制されておらず、実際に呼ばれていない**: (1) `preflight_untrusted()` (`kaname-ai/src/preflight.rs:73`) は PromptScreener + Bidi/ゼロ幅を正しく実装しているが**プロダクション呼び出し元が0件** (テストのみ) — 「呼び忘れ」がコンパイル時に検出できない、(2) `Content::<Untrusted>::from_attachment()` (`dual_llm.rs:180`) も実利用ゼロ、(3) `kaname-sandbox` は**どのクレートからも依存されておらず** `RenderResult.extracted_text` (`sandbox/src/lib.rs:309`) の消費者が存在しない、(4) `AssessmentRequest` (`bec/src/lib.rs:58-88`) に添付テキストのフィールドが無く、**本文のみスクリーニングされ添付は BEC/LLM 解析に入らない**非対称がある。現時点では添付テキストが AI に届く経路自体が無いため実害は無いが、**D10 の配線時にこれらを同時に入れないと初めて穴になる** | 配線時の統合ポイント3点: (a) `sandbox/src/lib.rs:189` の 10MB キャップ直後で `Content::<Untrusted>::from_attachment()` に包む、(b) `preflight_untrusted` を任意呼び出しにせず Q-LLM 呼び出しの唯一の入口内部で必ず通す (型強制)、(c) `AssessmentRequest` に `attachment_texts` を追加し `check_llm` (`bec/src/lib.rs:889`) のスクリーニングを本文と同様に適用。**D10 と同時に実施すること** |
| D11 | `AiAccessController` が未配線 + `SensitivityLabel` 供給元が存在しない | `kaname-ai::threat_intel`, `kaname-dlp` | DLPラベルでAI処理をブロックする `AiAccessController` (HMAC監査チェーン付き) は完全実装済みだが、`dual_llm`/`preflight`/UI のどこからも呼ばれない。さらに入力の `SensitivityLabel` (Public〜LegalPrivilege) を生成するコードが皆無 — `DlpResult` は `Action` (Allow/Warn/Block) しか出力しない。ドキュメント上は「DLP分類→AI処理ブロック」設計だが配線が欠落 | `DlpResult`/`ClassifierId` から `SensitivityLabel` を導出する変換アダプターを追加し、`QuarantinedLlm::analyze()` 前段で `check_and_record()` を呼ぶ |
| D12 | ~~`kaname-ssa` (送信者文体認証) が孤島クレート~~ **(2026-07 解消)** | `kaname-ssa` | `assess_self_send_anomaly` (AiTMアカウント乗っ取り検出) 等は実装・テスト済みだが、ワークスペース全体のどこからも呼ばれない。`kaname-ui`/`kaname-bec` の依存にも含まれない | 送信フローへの統合。`contains_financial_request` 判定は `kaname-oobv::OobvRecommender` の既存ロジックと重複するため共有化も検討。警告UX (いつ・どう出すか) の設計が必要 |
| D13 | ~~`kaname-saas-guard` がどこからも依存されない孤立クレート~~ **(2026-07 解消)** | `kaname-saas-guard` | フェーズ3でプロンプト注入検査を追加したが、クレート自体がワークスペース中どのクレートからも `path` 依存されておらず、メール受信パイプラインで一度も実行されない | メール受信フロー (D10のバックエンド統合) にSaaSリンク検査を組み込む統合ポイント設計が必要 |
| D14 | ~~`kaname-mls` の Commit 処理でメンバーシップ変更が常に空配列~~ **(2026-12-02 解消)** | `kaname-mls` | `process_incoming` の Commit 分岐が `MembershipChange { added: vec![], removed: vec![] }` をハードコードで返し、誰が追加/削除されたか呼び出し側に伝わらなかった。UI は常に「追加 0 名、削除 0 名」と表示していた | 解消済み。`Envelope` の wire schema は変えず、検証済み Commit 適用前後の openmls メンバー集合を比較して added/removed を導出し、受信側の `mls_conversations.members_json` 帳簿も更新する。追加・削除それぞれの実 openmls 回帰テストを持つ |

## 2026-07-13 に実施した依存不要の改善 (D1〜D9とは別枠、実施済み)

このセッションでネットワーク制限下でも実装可能だった、ワークスペース内
依存のみで完結する改善を3フェーズで実施 (全てコミット・プッシュ済み):

| フェーズ | 内容 | クレート | コミット |
|---|---|---|---|
| 1 | quishing.rs: blob:/data:/javascript:スキーム検出、分割QR (`assess_multi_qr`)、ASCIIアートQR (`detect_ascii_qr`) | `kaname-render` | `d3c9bb5`, `959e70d` |
| 2 | calendar_guard.rs: CalPhishing自動登録永続化検出 (`AutoRegistrationAbuse`)、`kaname-screen`統合によるプロンプト注入検査 (`PromptInjectionAttempt`) | `kaname-render` | `d3c9bb5`, `8eb2fa8` |
| 3 | SaaSリンクのクエリパラメータに対する`kaname-screen`統合プロンプト注入検査 | `kaname-saas-guard` | `8976a3b` |
| 4 | Ultracode 3エージェント並列監査で発見した純ロジックバグ3件: 数字始まりメールのPII漏洩 (`kaname-observability`)、unknown:バケット集計バグ (`kaname-radar`)、開始者側エポック初期化漏れ (`kaname-mls`) | 各クレート | `55aac4a` |
| 4 | SQLCipher鍵を含むPRAGMA/ATTACH文のゼロ化 (`Zeroizing<String>`) | `kaname-store` | `8804430` |
| 5 | 全角/ゼロ幅文字によるキーワード回避を防ぐ正規化 (`kaname-memory-guard::normalize_for_matching` を pub 化して横展開) | `kaname-oobv` | `48cfb32` |
| 5 | SSRFセーフリダイレクトポリシーをHTTPクライアントに適用 (DNSリバインディング対策) | `kaname-jmap` | `e71e795` |
| 5 | pivot(チャネル誘導)とscreen(注入検出)をBEC検出器に統合 | `kaname-bec` | `48586c9` |

**検討したが見送った統合**: `kaname-dlp` への `kaname-screen` 統合。
DLPは送信メールのPII漏洩防止 (outbound) が目的で、外部attacker由来の
命令注入という脅威モデルに合致しないため、無理な統合はスコープミスマッチ
と判断し実施しなかった。

**このカテゴリで残る改善は、大規模配線または設計判断が必要な D10-D14 のみ**:
2026-07-13 の Ultracode 徹底監査 (3エージェント並列、全27クレート) により、
上表のフェーズ4・5の8項目を追加実施した。これで「1-2箇所の局所修正 or
確立パターンの横展開」で済む依存不要改善は出尽くした。残る D10-D14 は
バックエンド統合・データモデル変更・UX設計を伴うため、ネットワーク解放後に
実データモデル設計込みで着手する (上記 D10-D14 の表を参照)。

## 過剰 (不要・重複・到達不能だった — 2026-07セッションで発見し既に削除/修正済み)

「あるのに使われていない/害になっている」コード。全て解決済みだが、
再発防止のためのチェックリストとして記録する。

| # | 内容 | 場所 | 状態 |
|---|---|---|---|
| E1 | 参照されないバイナリエントリポイント | `src-tauri/src/legacy_main.rs` | 削除済み。`[[bin]]` からもコードからも参照されないデッドコードだった |
| E2 | 実体のない `.tsx` の重複 `.jsx` ファイル群 | `src/ui/*.jsx` (`KanameApp.jsx`, `KanameDesign.jsx` 等 8 ファイル + `main.jsx`) | 削除済み。`index.html` の実エントリポイントは `main.tsx` のみで、`.jsx` 群はどこからも読み込まれないデッドコードだった |
| E3 | 存在しないビューへの参照 | `src/main.tsx` の `./ui/KanameAppleV5` インポート | 削除済み。未実装のデモビュー「V5デモ」への参照がビルドエラーの原因になっていた |
| E4 | Tauri 2.x スキーマに存在しない設定フィールド | `src-tauri/tauri.conf.json` の `windows[0].vibrancy`、`bundle.linux.depends`/`desktopTemplate`、`bundle.updater` | 削除済み。いずれも現行スキーマに存在せず `cargo check --workspace` を exit 101 で失敗させていた。`bundle.updater` は `active:true` + `pubkey:""` (空の署名鍵) という危険な設定でもあった |
| E5 | 非推奨API呼び出し | `src-tauri/src/main.rs` の `TrayIconBuilder::menu_on_left_click` | 修正済み。`show_menu_on_left_click` に置換 (`-D warnings` ビルドを阻害していた) |
| E6 | 起動時パニックの温床 | `src-tauri/src/main.rs` の `.icon(...unwrap())` | 修正済み。アイコン取得失敗時にアプリ全体がクラッシュする設計だった。`if let Some(icon) = ...` に変更し、失敗時は警告ログのみで継続するよう修正 |
| E7 | 外部参照ゼロのモジュール・API 群 (関数レベルデッドコード掃除) | `kaname-store/login_limiter.rs` (522行)、`kaname-core/app_state.rs` (525行)、`kaname-render/zip_guard.rs` + `header_sanitize.rs` (354行)、`kaname-observability` の `Metrics`/`LatencyTimer`/`TelemetryConfig`/`hash_email` (~330行)、`kaname-core/ux_features.rs` の Screener/Snooze/SendLater/SafeSummary 群 (~550行) | 削除済み (2026-09)。呼び出し元が存在しない基盤は「配線する価値があるなら削除履歴から復元」できるため、棚卸しせず全削除。`verify_audit_chain` のみ意味のある改ざん検出機能として `history_open` に警告配線を残した |
| E8 | 第2走査: ライブクレート内のデッド機能群 | `kaname-privacy::ZeroKnowledgeSearch` 群 (SearchResult/MatchedField/parse_search_query、~215行 — D40 解消)、`kaname-saas-guard::oauth_state` + `jwt_inspect` モジュール (513行)、`kaname-radar` の `DnsResolver`/`SystemDnsResolver`/`StaticDnsResolver` 群 (~225行)、`kaname-ssa` の `OrgStyleBaseline` + `assess_with_fallback` (~160行) | 削除済み (2026-09)。型名が外部ファイルに一度も現れず到達不能。ZK 検索は doc コメント自身が「実際の検索は `kaname_store::search_messages` でこちらに置き換える価値なし (D40)」と記述していた未配線機能 |
| E9 | フロントエンド i18n 基盤 | `src/i18n.ts` (222行) + `src/locales/{ja,en}.json` (158行) | 削除済み (2026-09)。`t()`/`useT()`/`setLanguage()`/`detectLanguage()`/`listLanguages()`/`validateTranslations()` の実呼び出しはゼロ — UI コンポーネントは全てハードコード文字列で、`initI18n()` が起動時にカタログを読むだけの空転基盤だった。kaname-i18n クレート削除 (D19) に続きフロント側も除去。将来多言語化する場合は git 履歴から復元 |
| E11 | 呼び出し元ゼロの IPC コマンド層 (登録済みだが UI から一度も invoke されないエンドポイント) | `crates/kaname-ui/src/commands.rs` + `src-tauri/src/main.rs` | 削除済み (2026-09)。static-check の「UI 未呼出」WARN 16件分を削除: (a) 「未実装」Err を返すだけの `ai_summarize_email`/`ai_smart_reply` (+ `SafeSummary`/`SmartReplyCandidate` 型)、(b) 呼び手の無い汎用 KV `settings_get`/`settings_set`、(c) エージェント監視 UI が製品に存在しない8件 (`screen_user_input`/`audit_ai_output`/`check_action_risk`/`check_memory_trust`/`check_rule_of_two`/`validate_tool_argument`/`record_agent_step`/`reset_trajectory` + `kaname_observability::trajectory` モジュール262行)、(d) 解析経路に内製済みの薄いラッパー `pivot_analyze`/`deepfake_evaluate` (+ `V02AppState.pivot_history`)、(e) `history_close` + `history_open` の IPC 登録 (`history_open` は `history_open_default` の内部ヘルパーとして残置)。併せて kaname-ui の kaname-ai/kaname-screen/kaname-pivot 依存辺と、呼び出し対象が消えた破壊済みテスト3件・自明リテラル契約テスト2件を削除。`oobv_start`/`oobv_verify`/`oobv_recommend` は看板機能のため削除せず UI 配線へ |
| E10 | 宣言のみで使用されない依存クレート | 15クレートの `[dependencies]`、計 48 件 | 削除済み (2026-09)。`serde`/`tokio`/`tracing`/`kaname-error` 等が `use` も derive 参照も無いまま宣言されていた (E7/E8 のコード削除に伴い不要化したものが大半)。kaname-privacy は依存ゼロに、kaname-core は serde のみ残して 9 件除去。各クレートのソースをトークン検査で全件検証済み |
| E10 | 宣言のみで使用されない依存クレート | 15クレートの `[dependencies]` + workspace 宣言 + src-tauri + package.json、計 61 件 | 削除済み (2026-09)。`serde`/`tokio`/`tracing`/`kaname-error` 等が `use` も derive 参照も無いまま宣言されていた (E7/E8 のコード削除に伴い不要化したものが大半)。kaname-privacy は依存ゼロに、kaname-core は serde のみ残して 9 件除去。workspace ルートの未使用宣言 10 件 (anyhow/tower/aes-gcm/ed25519-dalek/x25519-dalek/scraper/criterion/tokio-test/mockito/futures-util)、kaname-jmap/ui の dev-dep `mockito`/`tokio-test` 3件、src-tauri の `serde`/`serde_json` 2件、npm の `@tauri-apps/plugin-shell` 1件も除去 |

## 到達不能だった機能 (不足でも過剰でもない第三のカテゴリ)

コードは実装済みなのに、UIから辿り着けなかった機能。バグとして扱うべきだが
「削除すべき過剰」でも「未実装の不足」でもないため区別する。

| # | 内容 | 場所 | 状態 |
|---|---|---|---|
| U1 | Paper Trail (HEY風) フィルター機能 | `src/ui/KanameDesign.tsx` の `"paper_trail"` view state | 修正済み。フィルタロジック自体は実装済みだったが、対応するナビゲーション項目 (`navItems`) が存在せず永久に到達不能だった。ナビ項目・型定義・ラベルマップを追加して結線 |

## 2026-09-20 cargo 初実走監査 (macOS 環境 — D20 一部解除を確認)

組織ポリシー上の crates.io 遮断 (D20) は本環境では適用されておらず、
`cargo +stable check`/`test`/`clippy` が実走可能だった。初実走で発覚した
潜伏問題とその処置を記録する (全て PR #161/#162/#163 に反映済み)。

### 発見・修正済み

| # | 内容 | 状態 |
|---|---|---|
| C1 | **main が `cargo check` でコンパイル不能** (kaname-dlp E0597 ×2、kaname-ui 残骸 `#[instrument]`/存在しない `is_mls_envelope`/E0382/`mail_mark_read`/`mail_trash` 未定義) — 検証不能環境 (D20) で蓄積 | PR #161 で修正済み。検証環境不在の間に入った4コミットが全てコンパイル非検証だった |
| C2 | **kaname-saas-guard 偽装ドメイン素通り** (セキュリティ退行): `identify_platform` のドット境界厳格化後、`evaluate()` が `notdocusign.com`/`mail.google.com.evil.com` で早期 `None` 返却し警告ゼロ。`find_impersonated_platform` で検査継続するよう復旧 | PR #161 |
| C3 | **Cargo.lock 破損**: ワークスペース crate version が 0.5.0 のまま (マニフェスト 0.7.1)、`is-wsl` が version/checksum 不一致の手編集痕跡 | cargo 再生成で修復 (PR #161) |
| C4 | **rust-toolchain.toml の 1.94.1 ピンが本 macOS 環境で rustup 解決不能** (component rename 衝突)。`+stable` (1.98.1) で検証 | 環境依存事項として記録。toolchain ファイル自体は変更せず |
| C5 | `.cargo/config.toml` の `fmt` エイリアスが自己再帰 (`fmt -> fmt`) で `cargo fmt` 起動不能 | PR #161 で削除 |
| C6 | clippy --all-targets 未実走による警告エラー多数 (map_unwrap_or/sort_by/repeat_n/doc_lazy_continuation/unused_async_trait_impl/テストモジュールの unwrap_used) | PR #161 で全解消 |
| C7 | テスト失敗2件: kaname-ui `phishing_score_in_range` (削除済み偽データ前提) → 未接続 Err 契約テストに置換; jmap の non-snake-case 関数名 → リネーム | PR #161 |
| C8 | **クローズ済み未マージ PR 2件の取りこぼし**: e2e-rescue (D8 解消の IPC モック E2E + a11y 修正、実走グリーン) と rescue-sweep (E7/E8/D48/E10 のデッドコード削除 ~5,200行) が main に未反映のまま放置 | リベース・残留エラー修正のうえ PR #162/#163 として再提出 |

### 新規・未解決

| # | 内容 | 優先度 | 備考 |
|---|---|---|---|
| D62 | ~~**rustfmt ドリフト**: `cargo fmt --check` で 1,610 箇所の差分 (64ファイル)。コードベース全体が rustfmt 非準拠~~ **(2026-09-20 解消確認)** | P2 | sweep PR 群で解消済み: `cargo +stable fmt --all --check` が差分ゼロで通過するのを実測 |
| D63 | **CI テンプレートが未配置**: `ci-templates/` に ci.yml 等があるが `.github/workflows/` が存在せず CI が実際に動いていない (D7 と同一根因) | P0 (権限必要) | `cp ci-templates/*.yml .github/workflows/` ではなく、テンプレートのブランチ/ジョブ定義をレビューしてから配置する人間作業が必要 |
| D64 | `cargo-nextest` 未インストール (Makefile/CLAUDE.md は nextest 前提だが環境に無し) | P3 | `cargo test` で代替可能だが CI 想定時は `cargo install cargo-nextest` が必要 |
| D65 | ~~**BEC 評価への連絡先・Reply-To・Return-Path が未配線**: 全3経路で `known_contacts`=`Vec::new()`、`reply_to`/`return_path`=`None` 固定 — 実装済みの Reply-To 詐称・連絡先詐称検出が本番で一度も発火していなかった~~ **(2026-09-20 解消)** | P1 | kaname-render の `Envelope` に `reply_to`/`return_path` を追加、kaname-jmap の `Email/get` に `replyTo` を要求、kaname-store に `list_contacts` を追加し kaname-ui の全経路で配線。nextest 439 pass 実測 |
| D66 | ~~**runbook が存在しない `kaname-cli` を参照**: `docs/runbook/bec-alert.md` の5箇所が未実装の CLI を前提にしている~~ **(2026-09-20 解消)** | P3 | 実在手段に書き換え: UI の BEC シグナル表示・`mail_search`・`history_mark_verified` (確認済み化)、組織横断検索はローカルファースト設計上存在しない旨を明記 (JMAP サーバ管理者への依頼に誘導)。`forensics export` は原本 .eml 保全の依頼に |
| D68 | ~~**`audit_log` が本番で一度も書き込まれていない**: `Store::audit()`・不変トリガー・ハッシュチェーン・`verify_audit_chain` は実装・テスト済みだが呼び出し元ゼロ — フォレンジック証跡が実質存在しなかった~~ **(2026-09-20 解消)** | P1 | kaname-ui に `audit_event` ヘルパー (best-effort) を追加し STORE_OPEN/MAIL_CONNECT/MAIL_DISCONNECT/SENDER_VERIFIED/ATTACHMENT_DOWNLOAD/MAIL_SEND/DLP_BLOCK/MAIL_IMPORT/FOLDER_SCAN を記録。ペイロードは PII 最小限 (件名・本文・トークン・パスは書かない)。併せて `attachments` テーブル (`scan_verdict`/`blob_path` 列を持つが INSERT 経路ゼロの死んだスキーマ) を `Store::record_attachment_scan` + `mail_download_attachment` で実在化 |
| D69 | **`mls_conversations`/`dlp_rules` テーブルが空のまま**: MLS は D1 (モック段階)、DLP カスタムルールは D57 (プロダクト判断待ち) の範囲 — 設計済みだが機能未実装のため意図的に残置 | P5 | D1/D57 の実装時に自然解消。スキーマ削除は既存インストールに orphan を残すだけで利益がないため行わない |
| D67 | ~~**BEC 評価へのスレッド文脈・DKIM 署名が未配線**: 全3経路で `thread_context`=`None`、`past_thread_bodies`=`&[]`、`dkim_signature_header`=`None` 固定 — 実装済みのスレッド乗っ取り・口座差し替え・DKIM `l=` 乱用/リプレイ検出が本番で一度も発火していなかった~~ **(2026-09-20 解消)** | P1 | kaname-render の `Envelope` に `in_reply_to`/`references`/`dkim_signature` を追加、kaname-jmap の `Email/get` に `messageId`/`inReplyTo`/`references`/`header:DKIM-Signature:asText` を要求、kaname-store の `messages` に `message_id`/`thread_id` 永続化 + `list_thread_messages`/`list_messages_by_message_ids` 追加、kaname-ui 全経路で配線 (kaname-bec `detect_language` を pub 化 — 要 security-lead 承認)。一覧経路の Authentication-Results (SPF/DKIM/DMARC) も `header:Authentication-Results:asText` で実値化 (kaname-render `parse_auth_results_str` 公開)。nextest 1,183 pass 実測 |
| D68b | ~~**メール一覧にページネーションが無い**: `mail_fetch`/`mail_list_stored` は `position=0` 固定・先頭 `limit` (≤500) 件のみ — 受信箱に51通目以降のメールを表示する経路がない (UI に「もっと読む」も無い)~~ **(2026-09-20 解消)** | P3 | `list_messages`/`search_messages` に `offset` 引数追加 (`LIMIT ?3 OFFSET ?4`)、`mail_fetch`/`mail_list_stored`/`mail_search` の Tauri コマンドに `offset` パラメータ追加 (JMAP 側は `query_emails` の `position` 実在を利用)。Inbox に「さらに読み込む」ボタンを追加 — 通常/オフライン/検索結果の3状態すべてで `offset = 現在の表示件数` で次ページを末尾連結 (id 重複排除)。`hasMore` は「直近ページが満杯」の判定 |
| D70 | **オンボーディングの通知/テレメトリトグルが書き込み専用**: `settings_save_onboarding` は `notifications`/`telemetry` を `settings` テーブルへ永続化するが、読み出すコードパスが存在しない (通知送信・テレメトリ送信の機能自体が未実装)。ユーザーは「通知を有効にした」が通知は一切来ない placebo 状態 | P4 | 機能実装時に `get_setting` で読み出して利用する。現状は設定値が inert データである旨をここに明記 (偽装ではなく先行収集だが、ユーザー期待との乖離はある) |
| D73 | ~~**static-check.sh 検査6/7 に同型の字句解析欠陥が残置**~~ **(2026-09-20 解消)** | P1 | PR #209 は検査2/4 のみ状態機械化しており、検査6 の `strip_comments_and_strings` (正規表現カスケード) と検査7 の `strip_ts_noise` は未修正だった。実証した実害2種: (a) doc コメント内の孤立 `"` が後続文字列とペア化して**本番 .unwrap() を見逃す** (合成 p1 で検出行なし)、(b) `strip_single_test_fns` のパターン `[^\]]*\]?\s*\n` が `[^\]]*` に改行を許すため `#[test]` から文末までを「属性」として貪欲消費し、**テスト関数除去が一度も機能していなかった** (テスト内 unwrap が本番扱いで誤 NG)。さらに検査6/検査内の mod 検出は生ソースでブレース対応を取っており `"}"`/`'}'` で早期閉じしうる、検査7 は Rust の `r#` パターンを TS に誤持込 + テンプレート `${}` 内の式 (型参照を含みうる) を丸ごと抹消していた。修正: 検査6は属性テキスト保持の単一パス字句解析 (`strip_strings_comments`) + mask 済みテキストでのブレース対応、検査7は単一パス + `${}` 内再帰除去に置き換え、引用符は import 文識別のため残す。合成回帰3件 (孤立"後の本番 unwrap 検出・テスト内 unwrap 非検出・文字列内 unwrap 非検出) を実測確認 |
| D74 | ~~**[workspace.lints] が死んだ設定**: root Cargo.toml に `await_holding_lock`/`await_holding_refcell_ref` を deny と明記しているが、24 パッケージ全てが `[lints] workspace = true` 未宣言で誰にも継承されていなかった — 「P0/Concurrency の静的検出」は一度も発火していなかった~~ **(2026-09-20 解消)** | P1 | 全24 Cargo.toml に `[lints] workspace = true` を追記して継承有効化。`cargo +stable clippy --workspace --all-targets` 既存コード 0 違反、合成違反 (MutexGuard を .await 跨ぎで保持) で `-D clippy::await-holding-lock` の発火を実測確認 |

| D75 | ~~**「暗号化ローカルストア」が一度も暗号化されていなかった**: workspace の rusqlite が `features = ["bundled"]` (素の SQLite3) で、`SqlCipherParams::apply` の `PRAGMA key`/`cipher_*` は全て no-op。DB ファイルは平文で保存されていた~~ **(2026-09-20 解消)** | P0 | 実測証明: `PRAGMA cipher_version` が存在せず、DB 本文に `CREATE TABLE`/既知文字列が平文残存。`bundled` → `bundled-sqlcipher` に変更後、`cipher_version = 4.5.3 community` + 本文にマーカー非出現を実測確認。**既存の平文 history.db は移行措置なしのため旧環境では開けなくなる** (プレリリース・ローカル実データ前提のため許容判断、要レビュー)。恒久回帰テスト `dbファイルは暗号化され既知文字列が平文で残らない` を追加 — feature を戻すと検知される。コメントの「0.32/sqlcipher」記述も実態 (0.31/bundled-sqlcipher) に訂正 |
| D94 | ~~**送信メッセージが RFC 5322/2047 非準拠**: `send_email` は件名を生文字列のまま `Subject:` に書き、本文も生 UTF-8 で `Content-Transfer-Encoding`/`MIME-Version` なし — 日本語件名は SMTPUTF8 非対応経路で文字化け、日本語本文は 7bit MTA で破壊されうる。日本語優先プロダクトで最も基本的な経路が規格非準拠~~ **(2026-09-20 解消)** | P2 | 件名は `encode_header_utf8` で RFC 2047 `=?UTF-8?B?` (45B チャンク分割、word ≤75 字)、本文は base64 + `MIME-Version: 1.0`/`Content-Transfer-Encoding: base64` に。base64 は `.` を含まないため SMTP 終端シーケンスの構造的起因も消去。`build_raw_message`/`base64_encode`/`wrap76` を抽出し合成テスト3件 (既知値・word 上限・ヘッダ ASCII 性) で固定 |
| D95 | ~~**`send_email` の `draft_id` が常に `None` の死んだパラメータ**: 唯一の呼び出し元 (`mail_send_real`) が `None` 固定で、下書き削除の分岐は到達不能 — 下書きを作るコマンド自体が存在しない~~ **(2026-09-20 解消)** | P4 | パラメータと「送信後に下書き削除」分岐を削除。下書き機能の実装時に git 履歴から復元可能 |

| D98 | ~~**fuzz ターゲット 3本中2本がコンパイル不能**: `use kaname_render::mime`/`::sanitize` はモジュールリネームで消滅していた。`fuzz/` は workspace `exclude` のため `cargo check/test/clippy` が一切届かず、`npm run fuzz:*` も実行時に即失敗 — 「堅牢性ファジング」は一度も走れない状態だった~~ **(2026-09-20 解消)** | P2 | 現行 API に修正 (`kaname_render::parse`, `kaname_render::sanitize_html(&RawHtml::new(..))`)。修復後の初実行で**ハーネス自身**が誤検知した件も併せて修正: `onerror=` 部分一致がエスケープ済み属性値内の不活性テキスト (`title="&lt;img src=x onerror=alert(1)&gt;"`) を捕捉 — 属性コンテキストを走査する小さなスキャナ `tag_attrs` に置換 (D73 と同型の「素朴な部分文字列照合」欠陥が検査器側にも存在した)。実走検証: mime_parser 609k exec・html_sanitizer 25k exec・prompt_injection 1.2M exec いずれもクラッシュなし。再発防止として static-check.sh に検査9 (fuzz ターゲットの `use kaname_*::` が対象 lib.rs の pub 宣言に実在するかの照合) を追加し、合成違反で検知を実測。残課題: `fuzz/corpus/` の `aitm_urls`/`calendar_phishing`/`ssa_bypass` には対応ターゲット未定義 (孤児コーパス)


| D102 | ~~**AiTM スコアが契約上限を超過**: `AitmRisk.score` は doc 上 0-100 のはずが無上限加算で、出荷済みコーパス種 (tycoon-auth.net URL) で実測 130+ — verdict 閾値には影響しないが契約虚偽~~ **(2026-09-20 解消)** | P4 | `score.min(100)` クランプ + doc 閾値訂正 (80+ → 50+) |
| D112 | ~~**SSA 文体認証が再起動ごとに学習全消去で永久不発だった**~~ **(2026-09-20 解消 — main 直接コミット bdfac06)** | kaname-ui / kaname-ssa / kaname-store | 送信者文体プロファイル (`SenderStyleProfile`, 警告発火に ≥10 サンプル必要) がプロセス内 `HashMap` のみに保持され、**Store への永続化経路が皆無** — アプリ再起動のたびに `sample_count` が 0 に戻り、実運用では永久に `InsufficientData` で一度も警告が出ない機能だった (README 看板機能「アカウント乗っ取り検出」の実効性ゼロ)。settings テーブル (暗号化 DB 内、`style_profile:<sender>` キー) に JSON 永続化し、インメモリ Map はキャッシュ化。併せて送信者空文字のプロファイル帰属を早期 return で遮断。「10 サンプル集まれば動く」は**永続化があって初めて真**になる — 学習系機能に揮発性メモリは設計として成立しない |
| D103 | ~~**fuzz コーパス3件が孤立**: `aitm_urls`/`calendar_phishing`/`ssa_bypass` に種ファイルが存在するが対応ターゲット未定義で一度も実行不能~~ **(2026-09-20 解消)** | P4 | 3ターゲットを不変条件付きで実装し全コーパス消化可能に。実走で aitm が D102 を即座に検出 — 孤立コーパスの存在が本来の検証価値を果たしていなかった証左 |
| D104 | ~~**受信側 DLP が構造的に空 + 誤配検出の主入力が常に空**: (a) 既定ルール全5件が `Direction::Outbound` のため `Direction::Inbound` で評価する `scan_dlp_inbound` は常に所見ゼロ — UI の「機微情報の検出 (DLP)」表示が死んでいた。(b) `outbound_dlp_eval` の `known_recipient_domains` が常に空でタイポドメイン誤配検出 (`misdirected_recipient` の主検査) が不発~~ **(2026-09-20 解消)** | P3 | (a) Inbound 既定ルール3件追加 (受信マイナンバー/カード番号/機密マーカー → Warn)。(b) 連絡先履歴から既知宛先ドメインを供給。端到端回帰テストでタイポ宛+機微 → Block エスカレーションを固定。**kaname-dlp 変更のため security-lead 承認要** |
| D105 | ~~**static-check 検査9 が空転**: heredoc stdin 実行では `__file__ = "<stdin>"` となり `abspath→dirname×2` が repo の親 dir に chdir → glob が0件ヒットで常に OK。D98 で導入した検査が一度も中身を見ていなかった (D73 と同型: 検査器自身の欠陥)~~ **(2026-09-20 解消)** | P3 | chdir 除去 (シェル冒頭の `cd` に一本化) + 合成違反で検知を実測。併せて検査10 (corpus↔target↔bin 対応) を新設し D103 再発を機械防止 |

| D100 | ~~**詳細解析・フォルダ一括解析に送信者履歴が供給されず一覧と詳細で BEC 判定が食い違う**: `analyze_raw_email`/`mail_scan_folder` は `AssessmentRequest.sender_history` に `None` 固定 — 「検証済み差出人」(-0.20)・初回連絡・悪意報告等の履歴シグナルは一覧評価 (assess_listing) にのみ発火。検証済み送信者のメールを開くと一覧より高スコアで表示されていた~~ **(2026-09-20 解消)** | P2 | `lookup_sender_history` を両経路に配線 + 検証済み送信者で「検証済み差出人」シグナルが出る回帰テスト |
| D101 | ~~**CLAUDE.md のクレート依存グラフが実装と不一致**: 「kaname-error → observability/privacy/screen → crypto/store → …」の層構造は設計意図の記述で、実測ではほぼ全層が乖離 (kaname-error は被依存ゼロの孤立、実際は bec→screen/pivot/memory-guard・oobv→crypto/memory-guard 等、13クレートが葉)~~ **(2026-09-20 修正)** | P5 | Cargo.toml 実測のグラフに書き換え。循環依存は Cargo がコンパイル時に検出する旨を明記 |

### 完了判定の変更

初の全検証実走により:「ビルド不可 (C1)」は P0 級の完成阻害だったが解消。
テスト 1,290 合格 / clippy 0 エラー / 静的検査 8/8 / TS 系全グリーン。
残る P0 は D63 (CI 未配置 — 人間権限) のみ。

**2026-09-20 (追記・安全網の再監査)**: 「静的検査 8/8」の裏で検査6/7 の
字句解析は同型欠陥を残したままだった (D73 — PR #209 が検査2/4 のみ修正)。
`strip_single_test_fns` に至ってはパターンの貪欲消費で**一度も機能してい
なかった**。さらに `[workspace.lints]` は member crate 未継承の死んだ
設定だった (D74)。「書いてある検査が効いている」は毎回合成テストで
証明するまで信用しない、がこのドキュメントの方針。D62 は解消確認済み。

**2026-09-20 (追記・中核の約束)**: 「SQLite + SQLCipher 暗号化ストア」は
`bundled` (素の SQLite3) でビルドされており `PRAGMA key` は no-op、
DB は平文だった (D75)。丁寧なパラメータ定義・鍵検証・Zeroizing まで
全て実装済みだったが、依存 feature 一つの違いで中核の約束が成立して
いなかった。「実装が丁寧」は「機能している」の証拠にならない ——
出力物 (ファイルの実バイト) を見るまで確かにならない。

**2026-09-20 (追記・ワイヤ上の規格準拠)**: `send_email` が組み立てる
生メッセージは RFC 5322 非準拠だった (D94) — 日本語件名を生 UTF-8
ヘッダで、日本語本文を 7bit 無保証のまま送出する。「テストが通る」
は「規格に適合する」ではない — 出力バイト列を RFC と対照するまで
確かにならない。併せて常に None の `draft_id` 死んだパラメータも
削除した (D95)。

## Opus/Sonnet への申し送り事項

- D1〜D6 (モック/スタブ) は外部クレート統合が必須。crates.io 遮断は環境依存
  (2026-09-20 確認: 遮断の無い macOS 環境が存在する)。実走可能な環境で着手する。
- D7 (CI) は権限の問題であり、コード変更では解決しない。人間の管理者操作が必要。
  (ci-templates → .github/workflows 配置、D63 参照)
- D8 (E2E検証) は **解消済み** (PR #163): Tauri IPC モック注入で mockserver/
  Tauri バックエンド不要の実走に切替、62 pass / 1 skip を実測済み。
- E1〜E6・U1 は全て解決済み。再スキャンは不要だが、同種の
  「重複ファイル」「未参照コード」「非推奨API」「unwrap起因のパニック」は
  他のクレートにも潜んでいる可能性があるため、次回監査時のチェック観点として残す。
- 判断に迷う場合 (例: D6のRedis要否、D1のopenmlsバージョン選定など)
  アーキテクチャ判断が要る項目は Opus に、決まった手順の実装 (プラグイン導入・
  ファイル移動・依存追加等) は Sonnet に割り振るのが効率的。

### D91 — 同名添付があるとダウンロードが常に最後の blob を取る (修正済み・第19ラウンド)

- **症状**: `Inbox.tsx` は `mail_list_attachment_blobs` の結果を
  `map[r.filename] = { blobId, mime }` でファイル名キーの辞書に入れる。
  同一メールに同名添付が2件あれば後者で上書きされ、**どちらの
  添付のボタンを押しても後者の blob が降りる**。添付の検査表示
  (`AttachmentScan`) は両方出るのにダウンロードは一つに潰れる。
- **修正**: `AttachmentRef` に `size` を追加し、突き合わせキーを
  `filename::declared_mime::size` の三つ組に変更。完全に同一の
  三つ組は実質 byte-identical な添付なのでどちらを取っても同じ。
- **教訓**: 「名前で辞書化」は一意性の前提を黙って置く。添付名は
  攻撃者が制御する値であり、重複は自然にも悪意的にも起きる。
  キーを組むときは「そのキーが本当に一意か」を確認すること。

---

## 2026-09-20 (追記・取りこぼし救出セッション)

main の履歴再構築と PR のマージ期限切れにより、監査済み修正の一部が
クローズ済み未マージ PR として孤児化していた (C8 の再来 — これは
2回目の大規模取りこぼしで、**修正の発見→実装→PR 起票→マージ**
のパイプラインの最終段が制度的に欠落していることが再確認された)。

孤児コミット群 (~116件) を `git cherry main` + シンボル grep の
二段検証で仕分けし、patch-id 一致で「存在するが実は着弾済み」の
偽陽性を除外した上で、**真に欠落していた修正を救出した**:

| # | 内容 | 状態 |
|---|---|---|
| D76 | `tauri-plugin-shell` (呼び出し経路ゼロ) を src-tauri から削除 | 救出 |
| D77 | `mail_mark_read`/`mail_trash` がローカル DB に反映されず再起動で巻き戻る | 救出 |
| D78 | Compose の未使用 `reply_to` prop 削除 | 救出 |
| D79 | JMAP Email/set 系応答の notCreated/notUpdated/notDestroyed 未検査 | 救出 |
| D80 | サーバで消えたメールがローカルに永久残存 → `reconcile_mailbox` (is_deleted tombstone) | 救出 |
| D82 | downloadUrl/uploadUrl の URI テンプレート変数を未エンコードで置換 | 救出 |
| D83 | セッション応答 URL のオリジン検証欠如 → 悪意ある JMAP サーバがトークンを別オリジンへ誘導しうる経路を閉塞 | 救出 |
| D84 | `max_retries` が宣言だけで一度も発火しなかった → 冪等メソッド限定リトライ実装 | 救出 |
| D85/D86 | kaname-error (被依存ゼロの孤立クレート) 削除 + `hasAttachment` dead fetch 除去 | 救出 |
| D87/D88 | 添付の同名上書き + OOBV セレモニー無制限蓄積 | 救出 |
| D89 | 履歴 DB 鍵の非アトミック書き込み + 壊鍵時の黙殺再生成 (DB が復号不能になる経路を閉塞、平文 DB への親切な誘導文) | 救出 |
| D90 | To/From アドレスのヘッダ内構文注入 (`<`/`>`/`,`/CRLF) を除去 | 救出 |
| D92 | 「AI生成フィッシング検出」の虚偽表示を永久エラー UI から削除 | 救出 |
| D93 | `get_email_body` が読み手ゼロの bodyValues (最大 ~1MB/通) を毎回転送 | 救出 |
| D96 | ログのフルパス出力を葉名に (I5) | 救出 |
| D97 | `EmailRow.triage` dead 出力 + kaname-core クレート削除 | 救出 |
| D100 | 詳細解析/フォルダ走査に送信者履歴が供給されず一覧と詳細で BEC 判定が食い違う | 救出 |
| D101 | CLAUDE.md の依存グラフを実測に修正 | 救出 |
| D103/D105 | static-check 検査9 の空転修正 + 検査10 (corpus↔target↔bin 対応) | 救出 |
| D104 | 受信側 DLP ルール追加 + 誤配検出の既知宛先ドメイン供給 | 救出 |
| D106/D107 | 一覧経路に Return-Path 配線 + e2e モック欠落3コマンド補完 | 救出 |
| D108 | 一括経路の contacts/account_id 解決を行ごと→一覧1回に hoist | 救出 |
| D109 | `org_domain` 設定を接続時に永続化 (読み取り分岐が実効化) | 救出 |
| D110 | オンボーディング完了画面の虚偽機能表示2件を削除 | 救出 |
| D111 | `record_received` に件名を `topic_summary` として保存 →「話題急変」シグナルの構造的誤発火を閉塞 | 救出 |

**既に着弾していたため再適用を見送ったもの** (patch-id のみでは検出
不能で、シンボル grep で確認): D81 (jmap_id), D91, D99 (Continuity
トグル), その他旧系統の修正群。

### 新規・未解決

| # | 内容 | 優先度 | 備考 |
|---|---|---|---|
| D115 | ~~**kaname-ui の async テストが共有グローバル (`STORE`/`JMAP_SESSION`/`STYLE_PROFILES`) を並行に触り不定失敗**~~ **(2026-09-20 解消)** | P3 | `#[tokio::test]` 群が OnceLock グローバルを共有するため、ストアを開くテスト同士が実行順で互いの状態を破壊し、`persist_org_domain_if_unset`/`文体プロファイル`/`outbound_dlp_eval_は既知宛先のタイポドメイン`/`analyze_raw_email_uses_verified_sender_history` が断続的に失敗していた (同じコードで1回目 4 件失敗・2回目全パスを確認)。`test_serial()` (tokio Mutex) を新設し全18 async テストの先頭でロック取得。3連続実行で全パス確認 |
| D113 | ~~**cargo-machete 検出の未使用依存 44件削除が未適用**~~ **(2026-09-20 解消)** | P3 | ~~孤児コミット 20b8ca2 は移動済み Cargo.toml 群に広く衝突し救出不能。修復は古い差分の移植ではなく `cargo machete` の fresh 実行で再導出すべき (依存宣言は時価)~~ **追記**: `cargo-machete v0.9.2` を fresh 実行したところ **未使用依存ゼロ** ("didn't find any unused dependencies")。kaname-core/kaname-error 削除等の救出作業で既に依存宣言は整合済みだった — 44件は当時の古いツリーに対する計測で、現在は適用すべき差分が存在しない |
| D116 | ~~**`is_mls` が構造的に永遠に false — E2E バッジが死んだ UI**~~ **(2026-09-20 解消)** | P4 | `BodyDto.is_mls`/`EmailRow.is_mls` は全生成箇所で `false` 固定で、`kaname-jmap::BodyPart::is_mls_envelope` はテストからしか呼ばれず実検出経路が無かった。JMAP 一覧は `EmailListItem` が body_structure を持たず判別不能 (コメントで正直に明記済み) だが、EML インポート経路は生バイト列を持つため検出可能だった。`kaname_render::is_mls_message()` を新設し全 MIME パート (ルート含む) の `application/mls-envelope+cbor` を検査、`mail_analyze_bytes` の `BodyDto.is_mls` に配線。一覧側は従来通り判別不能=false を維持 |
| D117 | ~~**e2e モックが未登録コマンドをサイレント成功させ、登録消滅コマンドの残留ケースを含んでいた**~~ **(2026-09-20 解消)** | P3 | `e2e/tauri-mock.ts` の `default:` が `return null` で、存在しないコマンドを呼ぶ spec がモック上だけ緑になる偽陽性経路だった。実在しない `ai_detect_phishing` のモックケースも残留。登録27コマンド ↔ フロント呼出 ↔ モック網羅を照合し、`default:` を本物の Tauri と同じくエラー化 + 残留ケース削除。厳格化後も e2e 18/18 パス |
| D118 | ~~**performance-history.md にベンチコードが存在しない5項目の「実測値」が記載**~~ **(2026-09-20 訂正)** | P2 | v0.1.0/v0.1.4 表の AI summary (Dual-LLM — D2 で未実装)・MLS Welcome (D1 XOR モック)・SQLCipher・JMAP・HTML sanitize は対応する criterion ベンチがリポジトリに一度も存在せず (削除履歴なし)、再現不能な数値だった。core_bench は9系のみ。「全項目で HIG 目標を満たす」所見も取り消し線で訂正。数値は目標として読むべきもので測定ではない |
| D119 | ~~**release.sh が「CI が自動ビルド・リリース」と主張 + `--bench '*'` が無効指定**~~ **(2026-09-20 解消)** | P3 | D38 で SETUP.md は訂正済みだったが release.sh のタグ注釈とヘッダが「CI が自動的にビルドしリリースを作成します」のまま残存 — D7 (CI 不在) によりタグ push は何も起こさない。`cargo bench --bench '*'` も glob 非対応でベンチが走らない。タグ注釈を手動配布の指示に訂正、`--bench core_bench` に修正。**追記 (同日)**: 同じ `--bench '*'` バグが ci-templates/ci.yml にも残存していた (perf.yml は `cargo criterion --bench core_bench` で正しかった) — こちらも修正 |
| D120 | ~~**Store 未接続時に監査イベントが無言で破棄される**~~ **(2026-09-20 解消)** | P3 | `audit_event` は Store が None のとき warn も出さずに return — DLP_BLOCK のような最重要証跡が起動時オープン失敗などの経路で無記録になり得た。D23 の教訓 (サイレント失敗は欠陥を隠す) と同型。Store 不在時も `warn!` を出すよう修正 |
| D114 | **修正 PR の取りこぼしが2回発生したプロセス欠陥** | P1 | 「修正した」は PR がマージされるまで成立しない。クローズ済み未マージ PR を一覧する定期検査 (例: `gh pr list --state closed --json mergedAt` で mergedAt=null) を static-check か運用手順に組み込むべき。人間がマージするワークフローの限界 |
| D121 | ~~**BEC の LLM スコアリングが不信メール本文をインプロセスで処理し、Q-LLM サブプロセス分離 (I1) が出荷経路に未配線**~~ | ~~P1~~ | **(2026-09-20 解消)**: kaname-ui の `LLM_RUNNER` (インプロセス `LocalLlmRunner`) を `LLM_SUBPROCESS` (`Arc<LlmSubprocess>`) に置き換え、`ai_llm_start` が `kaname-llm-runner` ワーカーを Quarantined モードで spawn (macOS: sandbox-exec `deny network*` / Linux: seccomp)。`bec_score_subprocess` を追加 — `bec_score` と同じトランケーション・パース・`(0.0)` 安全側フォールバックを共有 (`bec_user_message`/`parse_bec_output` 抽出)。Ready ゲートでモック起動を抑止 (spawn の spawn_mock フォールバックが「起動したが固定応答」になるのを防ぐ) + `healthcheck` でモデルロード失敗の即終了を検出。不信本文はホストプロセスの llama.cpp に入らない。**配布物への同梱は未設定** — `externalBin` はバイナリ不在時に cargo ビルド自体を失敗させるため登録を見送り (`runner_program` は実行ファイル隣接 → PATH の順で解決済み); リリース時に `src-tauri/binaries/kaname-llm-runner-<triple>` を配置して `externalBin` を有効化する手順が必要 | 実機検証は `KANAME_TEST_MODEL` + 実モデル環境が必要 (本 VM にはモデルなし)。リリース同梱手順と Linux 側 `resources/seccomp/*.json` 実体は残存課題 (D17(e) 参照) |
| D122 | ~~**`seen_welcomes` (Welcome リプレイ防止) がパース失敗でも記録され、攻撃者が不正 Welcome で (conv_id, epoch) スロットを燃やして正規 Welcome を DoS 拒否できた**~~ **(D1 Phase 1 にて解消)** | P2 | openmls 化した Welcome 経路で、記録を `into_group` 成功後に移動。回帰テスト `welcome_不正なものはスロットを燃やさない` で検証 — 同一キーの不正 Welcome → 正規 Welcome の順でも参加成功する |
| D123 | ~~**`Envelope::to_cbor`/`from_cbor` と MIME タイプ `application/mls-envelope+cbor` が CBOR を名乗りながら実装は serde_json だった**~~ **(解消済み)** | P3 | `ciborium` で実 CBOR 化。serde_json では `wire_bytes`/`welcome` の `Vec<u8>` が数値配列化してワイヤが ~4 倍に膨張していた (kaname-tests の `envelope_のcbor変換` で実ラウンドトリップ検証済み) |
| D126 | ~~**MLS パート抽出に個数上限がなく、1 通のメールで無制限の暗号演算を強制できる CPU DoS**~~ **(解消済み)** | P2 | `extract_mls_envelopes`/`extract_mls_key_packages` が MIME ツリー内の同種パートをすべて収集し、`process_mls_envelopes` が各エンベロープに `Envelope::from_cbor` + `process_incoming` (Welcome なら `into_group` 実暗号処理)、`process_mls_key_packages` が各 KP に `validate_key_package` (TLS デシリアライズ + 署名検証) を実行 — しかも `mls_slot` Mutex をループ全体で保持するため、大量パートのメール1通が全 MLS 操作をブロックした。`extract_parts_by_media_type` に `MAX_MATCHING_PARTS = 32` を追加し収集時に打ち切り (正規メールで同種パートが 32 を超えることはない)。回帰テスト `extract_mls_envelopes_はパート数上限を強制する` で両パート種の打ち切りを検証 |
| D128 | ~~**Q-LLM のサンドボックス分離が Linux/Windows で「主張のみ・実装なし」**~~ **(解消済み — フェイルクローズ化)** | P1 | subprocess.rs のコメントは「seccomp でシステムコールをフィルタリング」「Windows: Job Object によるリソース制限」と主張していたが実測では: Linux は親が `--seccomp <path>` を渡すだけで runner 側は「適用は親側の責務」として無視 (相互に無責任なすれ違い)、プロファイル JSON (`resources/seccomp/*.json`) 自体も不存在、Windows ブランチもコメントだけで実適用ゼロ。不信本文を無サンドボックスで処理するのは「サンドボックスを主張する」より危険なため、`SubprocessError::SandboxUnavailable` を新設して Linux/Windows はフェイルクローズに変更 (LLM 不在のフォールバック設計と整合 — 製品は動き続ける)。macOS の sandbox-exec は実適用を確認済み。**残存**: Linux は seccompiler/libseccomp による runner 側適用 + プロファイル作成、Windows は Job Object/WFP の実装が必要 — 実装されるまで両 OS では LLM 機能が利用不可 (正しい挙動) |
| D127 | ~~**`ContactIntelligenceEngine` の contacts マップと兄弟フィールドが無制限** (D124-126 と同型)~~ **(解消済み)** | P2 | `contacts: HashMap<String, ContactStats>` は送信者アドレスをキーに無制限に挿入 (偽装 From フラッドでメモリ DoS)。さらに `interaction_unix_times` だけ `MAX_TRACKED_INTERACTIONS` キャップがあったのに対し、兄弟フィールド `response_times`/`send_hours` は無制限に push — ラウンド45 の教訓どおり「単位あたりの上限があっても別次元が無制限」。`MAX_CONTACTS = 10_000` で新規コンタクト学習を停止、両 Vec を VecDeque 化して同じ上限を適用。なお本モジュールは呼び出し元ゼロの未配線コード (IPC/UI から到達不能) — 接続する際は利用側で送信者数のスロットリングも検討すること |
| D136 | ~~**STYLE_PROFILES がユニーク送信者数で無制限増大 (settings 永続化も)**~~ **(解消済み)** | P2 | `evaluate_sender_style` は送信者文字列 (攻撃者制御) をキーにプロセス内 HashMap へ挿入し、`style_profile:{sender}` キーで settings テーブルにも永続化する — 使い捨てアドレスからのメール攻勢でメモリと DB が無制限に膨らんだ (D134/D135 と同型の「累積する正当イベント」)。`MAX_STYLE_PROFILES = 1_000` で新規プロファイル作成を打ち切り (既知送信者の更新は制限なし)。上限超過の新規送信者は評価不能として警告なしを返す — 偽の「安全」表示にはならない (警告の不在は評価不能を意味する設計と整合) |
| D132 | **監査ログは不変トリガーで削除不可 + 保持期間なし — 無制限のディスク増大が構造的に実装不能** | P3 | `audit_log` は BEFORE UPDATE/DELETE トリガーで不変 (改ざん防止の仕様) だが、保持期限・ローテーション機構がないため全イベントが永久に蓄積する。行を削除するとハッシュチェーンが破綻するため安易な DELETE も不可。**設計が必要な大物**: epoch ローテーション (一定行数で `audit_log_N` テーブルへ切替 + 新チェーンの genesis 行に旧チェーンの最終 hash を記録して鎖を継続) か、署名付き要約行で区切る checkpoint 方式が必要。イベント駆動で増加は緩慢なため緊急度は低いが、長期運用ではディスク圧迫になる |
| D130 | ~~**MIME `message/rfc822` の再帰収集に深度上限がなく、極端な入れ子でスタック枯渇の可能性**~~ **(解消済み)** | P2 | `extract_parts_by_media_type` の `collect` は `PartType::Message` を再帰的に潜るが深度制限がなかった (D126 の個数上限は収集数のみ)。パーサの内部制限に依存せず `MAX_NESTED_DEPTH = 16` で自前打ち切り — 100 段入れ子でもクラッシュせず浅い層のパートは正常抽出 (回帰テスト `extract_mls_envelopes_は入れ子深度で打ち切る`) |
| D139 | ~~**`threat_intel` モジュール全体が呼出元ゼロ + maturity 表が実装を誤帰属**~~ **(解消済み)** | P2 | 1482行の `kaname-ai::threat_intel` (AiPhishingDetector・AiAccessController・ContactIntelligenceEngine・ActionExtractor) は**全て呼出元ゼロ** — 実装済みの同名機能 (kaname-store の contacts/audit_log、kaname-bec の検出器) と重複する死んだ設計シーム。maturity.md は「監査ログ (HMAC-SHA256 鍵付きハッシュチェーン)」をこの dead モジュールに帰属 — 出荷側 (kaname-store) は実際には**無鍵 SHA-256** で、DB 書込み攻撃者はチェーンを再計算可能 (改ざん検知は外部アンカー依存)。モジュール削除 (E11 の先例) + maturity 帰属を kaname-store に修正 + 無鍵である旨を正直化。**残存**: store 側チェーンの鍵付き HMAC 化または外部アンカー (signed checkpoint) は改善余地 — D132 の epoch ローテーション設計と併せて扱うこと |
| D140 | ~~**rule_of_two・tiered_risk・subprocess の型付き Impl ペアが全て呼出元ゼロ**~~ **(解消済み)** | P3 | `rule_of_two.rs` (189行)・`tiered_risk.rs` (243行) はテストからすら参照ゼロ、subprocess.rs の `PrivilegedLlmImpl`/`QuarantinedLlmImpl`/`spawn_both` (約120行) は出荷経路 (`LlmSubprocess::spawn` + `bec_score_subprocess` 直接利用) を持たない型付きペア API — 削除。`dual_llm` (Content<Untrusted> 型境界) と `preflight` は kaname-tests の敵対的ハーネスが利用中のため維持 — 型境界が本番で未強制なのは D17 の記載どおり |
| D141 | ~~**実 LLM 経路が PromptScreener/OutputAuditor を迂回 — 不信本文が無検査で Q-LLM に入る**~~ **(解消済み)** | P1 | D30/E11 で「守るべき LLM 呼出経路が製品内に無い」ことを根拠に未配線だった kaname-screen — だが D2/D121 で `bec_score_subprocess` 経由の**実 Q-LLM 呼出が実在**し、件名/本文/context が注入スクリーニングも出力監査も**無し**で LLM に流れていた。メール本文の注入フレーズでスコア誘導・出力への判定詐称混入が可能だった。`bec_score`/`bec_score_subprocess` の両アダプタに `screen_bec_input` (Blocked→推論スキップ・Suspicious は通過+debug ログ) と `audit_bec_output` (safe_to_display=false→0寄与) を配線 — いずれも失敗は安全側 0 寄与。kaname-ai→kaname-screen 依存辺は既存 |
| D143 | ~~**kaname-crypto の「PQC ハイブリッド」trait 面が全て呼出元ゼロ**~~ **(解消済み)** | P3 | 1398行のクレートのうち実利用は `ct_eq`/`ct_eq_ascii_ci` (kaname-oobv の確認コード照合) のみ — `AlgId`/`SharedSecret`/`Kem` trait・`combine_kem_secrets`・`validate_x25519_output`・鍵生成/カプセル化 API と MockKem・KAT テスト群は全て dead。D47 の「実バックエンド皆無」に加えて trait 面自体に利用者ゼロだった。クレートを ~88 行の定数時間比較ユーティリティに縮小 (依存 6 件削除)。実 PQ ハイブリッドは `kaname-mls` (openmls X-Wing)、ストア暗号化は `kaname-store` (SQLCipher) に既に存在 |
| D144 | ~~**kaname-radar の infra 解決・ユーザー報告経路が構造的に dead**~~ **(解消済み)** | P2 | `register_domain`/`resolve_infra`/`domain_to_infra`: 「本番では DNS A/AAAA ルックアップ」と記述された解決経路に DNS 実装も注入呼出元も無く `infra_keys` は恒久的に空 → analyze の infra 分岐 (マッチング + 新規グループ) は死んだ経路だった。`report_email_malicious`/`is_email_in_reported_campaign`/`ReportImpact`/`user_reported_count`/`had_effect`/`is_user_reported` (ユーザー報告→キャンペーン横展開) も UI/IPC 経路ゼロ。`with_retention`/`group_count`/`seen_email_count`/`extract_sld`/`all_domains` も合わせて削除し `EmailMetadata` の未読フィールド (return_path_domain/dkim_domain/link_domains/received_at) と commands.rs の link_domains 抽出・`url_host` も除去。残存実経路: `unknown:<domain>` バケット + `pattern:auth_fail:subject_*` クラスタのみ (alertable_groups→UI 表示は実動作)。併せて UI ラベルを「共有インフラ」→「共通パターン」に修正し内部キーを `describe_campaign_key` で人間可読化 |
| D145 | ~~**残クレートの zero-caller `pub` API 一括掃討**~~ **(解消済み)** | P3 | 全クレート横断スキャンで残存した呼出元ゼロの公開項目を削除: `SaasGuardError` (どの関数も返さないエラー enum)、`PivotError` (同)、`deepfake_advisory::i18n_key` (i18n 基盤は E9/D19 で削除済みのため dead)、`Session::KANAME_MLS` (未使用 capability URN)、`BecDetector::deterministic_only`/`with_thresholds` (D2 配線後に不使用)、`Content::from_system`/`Bridge::validate_report` (dual_llm の未使用 API)。saas-guard/pivot の thiserror 依存も除去 |
| D146 | ~~**オンボーディングの通知・テレメトリ設定が write-only**~~ **(解消済み)** | P3 | Onboarding の権限ステップで収集していた `notifications`/`telemetry` 設定キーはどこからも読まれず、対応する機能 (システム通知発行・テレメトリ送信) がコードベースに存在しなかった — 機能しない選択をユーザーに求める虚偽 UI。テレメトリのプライバシー説明リンク (kaname.app/privacy/telemetry) も 404。権限ステップごと削除し `settings_save_onboarding` を `onboarding_done` 記録のみに簡素化。併せて Principles の「MLS 未実装」stale 注記を除去し、D1 実装済みの E2E 暗号化説明を Kaname 間会話限定で復元 |
| D149 | ~~**`mail_scan_folder` がサブフォルダ内の .eml を黙って全無視 + 走査件数無制限**~~ **(解消済み)** | P2 | フォルダ一括解析は `read_dir` 一段のみ — メールボックスのエクスポートは通常フォルダ単位でネストするため、親フォルダを選んだ場合は大部分のメールが「解析完了 N 件」表示の裏で未走査だった。件数上限もなく巨大フォルダで無制限の走査時間。明示スタックで深さ優先の再帰走査に変更 (`MAX_SCAN_DEPTH=8`・`MAX_SCAN_FILES=5000`、file_type は symlink を辿らないためループなし)、上限超過・サブフォルダ open 失敗は `failed` に理由付きで表出。列挙順の OS 依存を `eml_paths.sort()` で決定的に。回帰テストで2段ネストの .eml が解析対象に入ることを固定 | 「フォルダをスキャンする」は再帰を含意する — 一段だけの走査は主張と実装の不一致。黙って無視するより「走査しなかった範囲」を報告するのが誠実 |
| D148 | ~~**MLS 復号本文が全検出器を素通り + `subject\x00body` が分割されず生表示**~~ **(解消済み)** | P1 | `analyze_raw_email` は MLS エンベロープを復号していたが、BEC/SSA/DLP/OOBV/リンク評価・金銭要求検出のすべてが**外側の固定カバー文** (「このメールは Kaname MLS で E2E 暗号化されています…」) を採点していた — E2E メールの内容は一切検査されず、認証済み通信路を通る内容は検査バイパス経路だった。また `subject\x00body` ペイロードが分割されず `件名\x00本文` の連結が UI に生表示され、表示件名も外側カバー「(暗号化メッセージ)」だった。修正: 解析前に復号・分割し、解析対象本文と表示件名を内側ペイロードに差し替え (auth/from は配送層属性のため外側のまま)。表示用 srcdoc は外側本文を維持し、復号本文は `mls_plaintexts` 枠に分割後の本文のみを表示 |
| D154 | ~~**SaaS リンク検査のリダイレクトパラメータ検査がパーセントエンコードを復号せず素通り**~~ **(解消済み)** | P2 | `extract_redirect_param_domain` は `?redirect=`/`?next=` 等の値を `starts_with("http")` で生文字列判定していたため、`?next=https%3A%2F%2Fevil.com` のようなエンコード済みリダイレクト先を一度も検査しなかった — ブラウザは復号して遷移するため実害あり (正規 SaaS ドメインを装った誘導)。修正: `percent_decode` でクエリ値を復号後に判定。回帰テスト: エンコード済み悪意ドメインが Block、非 URL 値を誤検知しないことを固定 |
| D152 | ~~**text/plain 本文が HTML としてパースされ、プレーンメールにクリック可能リンクが注入できる**~~ **(解消済み)** | P2 | `analyze_raw_email` は HTML 本文が無い場合 `sanitize_html(&RawHtml::new(body_text))` に渡していた — ammonia は text/plain 本文中の `<a href>` `<div>` 等を「HTML として書かれた本文」として解釈し、許可タグはそのまま保持。「プレーンテキストのメール」のはずが送信者制御の HTML が描画され、フィッシングリンクがクリック可能だった (text/plain の意味論は「文字列をそのまま表示」)。修正: HTML 不在時は空の RawHtml を渡し `to_srcdoc` の text_fallback (HTML エスケープ済み pre-wrap) 経路にフォールバック。回帰テスト `analyze_raw_email_はプレーン本文中のhtmlをリンク化しない` で `<a ` 不在と `&lt;a ` エスケープ表示を固定 |
| D157 | ~~**kaname-pivot の信頼スコア層全体が呼出元ゼロの dead 層**~~ **(解消済み)** | P3 | `PivotHistory` (new/add_phone/add_url/has_seen)・`trust_score`・`trust_score_with_bec_context` — 「過去30日の既知チャネル加点・BEC 複合減点」として設計された評価層に外部呼出元が皆無で、実利用は `analyze`/`is_high_risk`/`channel_name` のみだった。設計上の連携 (履歴参照による誤検知防止・BEC 複合スコア) が配線されないまま層だけが残存。層ごと削除 (要求側のみ実装・供給側欠落の系譜 D100/D104b/D106/D109/D153 に続く7件目)。将来履歴連携を入れるなら git 履歴から復元可能 | 「設計に存在する機能」は「製品に存在する機能」ではない — 呼出元ゼロの層は検査対象にもならないまま腐る |
| D160 | ~~**HTML のみメールでは本文解析の入力が空になり全検出器を素通り + hidden text salting 未対策**~~ **(解消済み)** | P1 | `analyze_raw_email`/`mail_scan_folder` は解析対象を `Envelope::text_body` (text/plain) のみから取得 — text/html のみのメールでは解析入力が空文字列になり BEC・金銭・DLP・OOBV・リンク・文体の全検査が素通り。multipart/alternative の text/plain デコイ + text/html 攻撃文の「パート不一致」回避も同じ穴。修正: `kaname_render::html_to_text` を新設し、表示側 (HTML) からもテキスト抽出して併合解析。`display:none`/`font-size:0`/`opacity:0`/`mso-hide:all`/`color:transparent`/負 `text-indent`/`hidden` 属性の非表示サブツリーは丸ごと落とし hidden text salting (Cisco Talos 2025) の語分断を復元。実体参照 (数値参照の難読化含む) 復号、`<a href>` 宛先は末尾付加でリンク検査へ供給。32字以上の隠しテキストを落とした場合は `hidden_content` → `render_risks` に兆候報告 | 「X を解析する」の X は攻撃者ではなくユーザーが解釈する側 — 複数の等価表現があるとき解析対象は「見える側」を優先し、迷ったら両方採る。隠蔽系回避は「見えないものを捨てる」でなく「見えるものだけを残す」と書くと新種の指定にも安全側に倒れる |
| D162 | ~~**アンカーテキストが URL 形で実リンク先とドメインが異なる (URL 偽装) を検査していない**~~ **(解消済み)** | P1 | `<a href="https://evil.example">https://paypal.com/login</a>` のような表示 URL と実リンク先の不一致を一切比較していなかった — href 宛先の評判判定はあるが「見せている URL」と「飛び先」のずれは検査対象外 (APWG/Unit 42 等が報告するフィッシング基礎手口。表示名詐称と同型の二面性)。修正: `html_to_text` で可視アンカーテキストを収集し URL 形ドメイン (scheme/www/裸ドメイン) を抽出、`registrable_domain` (2 階層 TLD は末尾 3 ラベル、IP は全体) で比較、不一致を `link_mismatches` → `render_risks` に兆候報告。userinfo 攻撃・IP リテラル・未閉タグ・非表示アンカー内テキストの取り扱いも整備 | 二つの等価表現がある場所 (表示名/実アドレス、アンカー/href、text-plain/html) では「一致」を検査する — ずらしは恒久的な攻撃構造 |
| D164 | ~~**From ヘッダの複数アドレスと Sender 不整合 (parser differential なりすまし) が未検出**~~ **(解消済み)** | P2 | 解析・表示・BEC 判定の全経路が `env.from.first()` で From ヘッダの最初の 1 アドレスのみを評価 — `From: ceo@corp.example, attacker@evil.example` の複数 From で 2 番目以降の混入アドレスは全チェックを素通り。RFC 5322 §3.6.2 は複数 From に Sender 必須とするが、クライアントが表示に採用するアドレスは実装差があり (先頭/末尾/連結)、「検査側が見る差出人」と「ユーザーが見る差出人」を別物にできる parser differential 型なりすましの手段だった。修正: `Envelope::sender` 新設で `Sender:` をパース保持、`kaname-ui` の `from_header_anomalies` で 3 段判定 → `render_risks` に兆候報告 (複数 From + Sender なし = RFC 違反、Sender が From 群に不一致 = RFC 違反、Sender 一致 = 軽い兆候)。誤検出対策: 単一 From + Sender ドメイン不一致は委任送信の正常形として非報告 | コレクションの「先頭を取る」は残りを「ない」と読むことと同じ — `first()` は後続要素を攻撃者の自由記述として残す。プロトコルの「複数許すがその場合 X が必須」という条件付き形式では、X の不在自体が検出信号になる |
| D166 | ~~**添付危険拡張子リストに exe/com/jar とコンテナ形式 (iso/img/vhd/vhdx) が欠落 + ファイル名 RTLO 制御文字が未検査**~~ **(解消済み)** | P2 | `is_dangerous_windows_attachment` は lnk/scr/docm 等を収録しながら最も基本的な `exe`/`com`/`jar` 直接実行形式が欠けており `.exe` 添付が拡張子チェックを素通り。`.iso`/`.img`/`.vhd`/`.vhdx` コンテナ形式も未収録 — コンテナ内ファイルは MOTW を継承しないため展開後の実行で警告が減る MOTW bypass 配送経路 (2023 年 Office マクロ既定ブロック以降の主流ベクター、Mandiant/Sekoia 報告)。さらにファイル名の双方向テキスト制御文字 (U+202E RTLO 等) が未検査で、`invoice\u{202E}gpj.exe` が「invoiceexe.jpg」のように表示反転して実行ファイルを安全な文書・画像に見せかける表示偽装が可能だった。修正: 拡張子リストに exe/com/jar + iso/img/vhd/vhdx 追加、`has_bidi_override_filename` (制御 9 文字) 新設で `scan_attachment_bytes` に配線 — RTLO 時は表示反転の旨を risks 報告。zip/rar/7z 通常アーカイブは区別して非対象 | 危険リストは「見つかった攻撃」の履歴であって「危険の定義」ではない — 追加のたびに自明ケースの収録を点検する。表示側の騙し (RTLO・同形・打ち切り) は検査側の正しさを無効化するため、表示される識別子は表示偽装経路も検査対象に含める |
| D173 | ~~**URL スキーム難読化 (hxxp / バックスラッシュ区切り / Cyrillic 見せかけスキーム) でリンク評価を素通り**~~ **(解消済み)** | P1 | 本文 URL 抽出は `http://`/`https://` 始まりのみ — `hxxp://` (defanged、フィッシングキット定形)、`http:\evil.example`・`https:/\evil.example` (WHATWG 特殊スキームのセパレータ緩和: ブラウザは `\` を `/` として受理するため移動は成功するが抽出を通らない)、`httр://` (Cyrillic р U+0440 の見せかけスキーム) の 3 系統が評判判定・不一致検査の両方を素通り (PhishLabs/Kaspersky 系で観測のフィルタ回避定形)。修正: `kaname_render::find_obfuscated_url_tokens` を新設、defanged/バックスラッシュは正規化 URL 復元で評価 URL に併記、見せかけスキームは兆候報告 | 「X を抽出する」は「X 形のものを全部集める」ではない — 抽出の手掛かり (プレフィックス) が攻撃者の自由に変えられる部分を含むなら手掛かり自体を疑う |
| D174 | ~~**List-Unsubscribe ヘッダー内リンクがリンク評価の対象外**~~ **(解消済み)** | P2 | ワンクリック配信解除 (`List-Unsubscribe: <https://…>`) の URL はヘッダー内のみに存在し本文 URL 抽出を通らない — 解除リンク装いのフィッシング誘導・メアド生存確認は定形手口。修正: `Envelope::list_unsubscribe` 新設で生値保持、`<…>` 内の http リンクを `urls` に併記して `evaluate_link_risks`/`evaluate_saas_links` に載せる | 「ユーザーの行動につながる文字列」は出現場所 (本文・ヘッダー) と見た目の両軸で網羅する — 場所を限定した抽出は別の場所を攻撃者の自由空間として残す |
| D237 | ~~**`href="tel:"` 電話番号リンク (コールバックフィッシング) が未検査**~~ **(解消済み)** | P2 | `<a href="tel:+…">` リンクは「クリック不要・電話をかけさせる」誘導経路 — 国際番号・有料番号詐取や BazaCall 型コールバックフィッシングの配送手段として観測されるが、`http(s)` のみの URL 抽出を素通り。修正: `has_tel_link` 新設で `<a href="tel:`/`'tel:` を検出、`tel_link` → `render_risks` 兆候報告 | 「ユーザーの行動につながる文字列」は出現場所と行為経路の両軸で網羅する — 「リンクを踏む」行為前提の抽出は別の行為経路を攻撃者の自由空間として残す |
| D238 | ~~**`Content-Disposition: inline` で危険拡張子添付が未検査**~~ **(解消済み)** | P2 | `inline` 宣言は「ユーザーに見せる」の意味 — その宣言のまま実行形式を埋め込むと「見せるものが実行される」偽装になるが、宣言型と拡張子の組合せは未検査だった。修正: `has_inline_dangerous_attachment` 新設で生ヘッダ走査 (inline + filename 近接) → `inline_dangerous_attachment` → `render_risks` 兆候報告 | 「宣言」は「意図」を示す — `inline` は「見せる」の宣言であり、その意図に沿うなら危険物を埋め込まない。宣言と実体の不一致を問うと偽装の兆候になる |
| D239 | ~~**疑似署名添付 (`signature.asc`/`smime.p7s` 等) が未検査**~~ **(解消済み)** | P2 | `signature.asc`/`signature.p7s`/`smime.p7s` 等は「署名済み」の体裁を持つ — 検証機構なしの表示では「信頼できる」に見えるため、体裁だけで信頼を獲得しつつ実行形式を内包し得る。正当な署名付きメールは `multipart/signed` 型で届くため、単独添付の署名ファイルは体裁のみの偽装。修正: `is_pseudo_signature_attachment` 新設で `scan_attachment_bytes` に配線 | 「信頼の体裁」は検証機構の不在を前提に作れる — 体裁だけを検査しても「正当な出現経路」を問わなければ偽装を正当と誤認する |
| D279 | ~~**multipart 宣言なのに `boundary=` パラメータがない**~~ **(解消済み)** | P2 | 区切りを定義しない解析不能な宣言。修正: `has_missing_boundary_param` → `Envelope.missing_boundary_param` → `render_risks` 報告 | 宣言の必須部品を問え |
| D280 | ~~**`Content-Type:` ヘッダの欠落が未検査**~~ **(解消済み)** | P2 | 型を名乗らない手作り生成品。修正: `has_missing_content_type` → `Envelope.missing_content_type` → `render_risks` 報告 | 形の欠落は独立した兆候 |
| D281 | ~~**`Return-Path:` が `<` を含まない不正値が未検査**~~ **(解消済み)** | P2 | RFC 5321 の `<addr>`/`<>` 形を欠く手作り生成品。修正: `has_malformed_return_path` → `Envelope.malformed_return_path` → `render_risks` 報告 | 規格の形を欠く値は生成経路を裏切る |
| D327 | ~~**`Complaints-To:`/`X-Report-Abuse:` 等の abuse 報告先自称が未検査**~~ **(解消済み)** | P2 | 「監視あり」の体裁を自署する兆候だが未検査だった。修正: `has_abuse_headers` で検出、`abuse_headers` → `render_risks` 兆候報告 | 窓口は運用者の肩書き — 監視の体裁を問え |
| D328 | ~~**`X-MS-Has-Attach:`/`X-Has-Attach:` 添付存在自称が未検査**~~ **(解消済み)** | P2 | 輸送系が付ける添付印を送信側が自称する兆候だが未検査だった。修正: `has_attach_claim` で検出、`has_attach_claim` → `render_risks` 兆候報告 | 存在は機械が数える — 内容側の存在宣言は第 2 の宣言として問え |
| D329 | ~~**`Feedback-ID:`/`X-Feedback-ID:` FBL 識別子自称が未検査**~~ **(解消済み)** | P2 | ISP 苦情ループ登録の体裁を自署する兆候だが未検査だった。修正: `has_feedback_id` で検出、`feedback_id` → `render_risks` 兆候報告 | 共有の印は相手が見ている — 名乗るだけの共有を問え |
| D363 | ~~**`X-Spam-Report:`/`X-Spam-Details:`/`X-Spam-Hits:`/`X-Spam-Tests:`/`X-Spam-Probability:`/`X-Spam-Rating:` 等の SA 詳細判定値自称が未検査**~~ **(解消済み)** | P2 | SA 判定内訳を送信側が自称する兆候だが未検査だった。修正: `has_spam_detail_marks` で検出、`spam_detail_marks` → `render_risks` 兆候報告 | 内訳は判定機が記す — 詳細印の自署を問え |
| D364 | ~~**`X-DCC-*`/`X-DCC:` 等の DCC チェックサム印自称が未検査**~~ **(解消済み)** | P2 | DCC 照合基盤の印を送信側が自称する兆候だが未検査だった。修正: `has_dcc_marks` で検出、`dcc_marks` → `render_risks` 兆候報告 | 照合は照合機が記す — DCC 印の自署を問え |
| D365 | ~~**`X-Autogenerated*`/`X-Autoresponder:`/`X-Autoresponse-From:`/`X-Vacation:` 等の自動生成印自称が未検査**~~ **(解消済み)** | P2 | 「自動生成である」表示を送信側が書く兆候だが未検査だった。修正: `has_autogen_marks` で検出、`autogen_marks` → `render_risks` 兆候報告 | 自動であるは応答機が記す — 自動印の自署を問え |
| D378 | ~~**`X-SparkPost-*`/`X-MSYS-API`/`X-MailChannels-*`/`X-SMTP2GO-*`/`X-SendPulse-*`/`X-SMTPCom-*` 等の ESP 印 (第二群) 自称が未検査**~~ **(解消済み)** | P2 | 配信基盤の印を送信側が自称する兆候だが未検査だった。修正: `has_esp2_stamps` で検出、`esp2_stamps` → `render_risks` 兆候報告 | 発送の記録は配信基盤が記す — 第二群の基盤印を問え |
| D379 | ~~**`X-Abuse-Info:`/`X-Antiabuse:`/`X-Abuse-Contact:`/`X-Complaints-Info:`/`X-Abuse-Report:`/`X-Anti-Abuse:` 等の abuse 情報印自称が未検査**~~ **(解消済み)** | P2 | 「監視窓口あり」体裁を送信側が自称する兆候だが未検査だった。修正: `has_abuseinfo_marks` で検出、`abuseinfo_marks` → `render_risks` 兆候報告 | 窓口の記録は窓口が記す — abuse 情報印の自署を問え |
| D380 | ~~**`X-Spam-Notice:`/`X-Virus-Notice:`/`X-Message-Status:`/`X-Message-Flag:`/`X-Antispam-Result:`/`X-Bulk:`/`X-Notice:` 等の通知・状態印自称が未検査**~~ **(解消済み)** | P2 | 判定機の通知・状態を送信側が自称する兆候だが未検査だった。修正: `has_notice_marks` で検出、`notice_marks` → `render_risks` 兆候報告 | 状態の記録は判定機が記す — 状態印の自署を問え |
| D408 | ~~**`X-Barracuda-*`/`X-Fortimail-*`/`X-Securence-*`/`X-MailRoute-*`/`X-Abaca-*` 等のアプライアンス印自称 (第三群) が未検査**~~ **(解消済み)** | P2 | 機器ブランドの記録を送信側が自称する兆候だが未検査だった。修正: `has_appliance3_marks` で検出、`appliance3_marks` → `render_risks` 兆候報告 | 機器の記録は機器が記す — アプライアンス印の自署を問え |
| D409 | ~~**`X-Final-Recipient:`/`X-Intended-Recipient:`/`X-Orig-Rcpt-*`/`X-MDRcpt-*`/`X-Rcpt-Info:`/`X-Final-To:` 等の最終宛先記録印自称が未検査**~~ **(解消済み)** | P2 | 配送機の宛先記録を送信側が自称する兆候だが未検査だった。修正: `has_finalrcpt_marks` で検出、`finalrcpt_marks` → `render_risks` 兆候報告 | 宛先の記録は配送機が記す — 最終宛先印の自署を問え |
| D410 | ~~**`X-Hash-*`/`X-Checksum-*`/`X-MD5-*`/`X-SHA1-*`/`X-SHA256-*`/`X-Digest-*` 等の整合性・ハッシュ印自称が未検査**~~ **(解消済み)** | P2 | 照合機の記録を送信側が自称する兆候だが未検査だった。修正: `has_hash_marks` で検出、`hash_marks` → `render_risks` 兆候報告 | 照合の記録は照合機が記す — ハッシュ印の自署を問え |
| D414 | ~~**`X-MSFBL`/`X-Campaign-*`/`X-Mailing-*`/`X-Newsletter-*`/`X-Bulk-Mailer`/`X-Mailout-*` 等のバルク配信印自称が未検査**~~ **(解消済み)** | P2 | バルク配信基盤の記録を送信側が自称する兆候だが未検査だった。修正: `has_bulk_marks` で検出、`bulk_marks` → `render_risks` 兆候報告 | 配信の記録は基盤が記す — バルク印の自署を問え |
| D415 | ~~**`X-SmartFilter-*`/`X-ClearMail-*`/`X-NetQ-*`/`X-Intego-*`/`X-MailControl-*`/`X-SecLil-*` 等のフィルタ印自称 (第四群) が未検査**~~ **(解消済み)** | P2 | フィルタ機の記録を送信側が自称する兆候だが未検査だった。修正: `has_filter4_marks` で検出、`filter4_marks` → `render_risks` 兆候報告 | フィルタの記録はフィルタ機が記す — フィルタ印の自署を問え |
| D416 | ~~**`X-Prev-*`/`X-Next-*`/`X-Continuation-*`/`X-Fragment-*`/`X-Partial-*`/`X-Segment-*` 等の断片・継続印自称が未検査**~~ **(解消済み)** | P2 | 断片化機の記録を送信側が自称する兆候だが未検査だった。修正: `has_frag_marks` で検出、`frag_marks` → `render_risks` 兆候報告 | 断片の記録は分割機が記す — 断片印の自署を問え |
| D426 | ~~**`X-OCN-*`/`X-Biglobe-*`/`X-Nifty-*`/`X-MYASP-*`/`X-TERRACE-*`/`X-DTI-*` 等の日本 ISP・ホスティング印自称が未検査**~~ **(解消済み)** | P2 | 国内プロバイダの判定記録 (`X-OCN-SPAM-CHECK`/`X-Biglobe-spamcheck`/`X-Nifty-SrcIP`/`X-DTI-Spam-Flag` 等) を送信側が自称する兆候だが未検査だった。修正: `has_jp_provider_marks` で検出、`jp_provider_marks` → `render_risks` 兆候報告 | 判定の記録はプロバイダが記す — 国内プロバイダ印の自署を問え |
| D427 | ~~**`ARC-Seal:`/`ARC-Message-Signature:`/`ARC-Authentication-Results:`/`X-ARC-*`/`BIMI-Location:`/`BIMI-Indicator:`/`BIMI-Logo-Preference:`/`X-BIMI-*` 等の受領鎖・ブランド印自称が未検査**~~ **(解消済み)** | P2 | ARC Set は中継 ADMD が seal する受領鎖 (RFC 8617) で、BIMI-Location/BIMI-Indicator は検証後に受信 MTA が挿入するヘッダ (BIMI 仕様上送信者は設定禁止) — 送信側がこれらを書くのは「受領鎖・ブランド認証済み」体裁の自称であり、ARC 偽装による DMARC 迂回は実測研究 (CCS 2022) でも報告されているが未検査だった。修正: `has_arc_bimi_marks` で検出、`arc_bimi_marks` → `render_risks` 兆候報告 | 受領鎖の seal は中継機が記す — ARC/BIMI 印の自署を問え |
| D428 | ~~**`Resent-From:`/`Resent-Sender:`/`Resent-To:`/`Resent-Cc:`/`Resent-Bcc:`/`Resent-Date:`/`Resent-Message-ID:` 等の再送印自称が未検査**~~ **(解消済み)** | P2 | `Resent-*` はメッセージを輸送系に再投入した再送者が残す経路記録 (RFC 5322 §3.6.6) で、From と Resent-From のどちらを表示差出人とするかの実装差は表示偽装の素地になる (CERT/CC VU#517845 は送信者欄解釈の曖昧性による spoof を報告) が未検査だった。修正: `has_resent_marks` で検出、`resent_marks` → `render_risks` 兆候報告 | 再送の記録は再送者が記す — 再送印の自署を問え |
| D429 | ~~**`X-QQ-*`/`X-Coremail-*`/`X-CM-*`/`X-Alimail-*`/`X-Sina-*` 等の中国・東アジア系プロバイダ印自称が未検査**~~ **(解消済み)** | P2 | 中国系メールプロバイダ (Tencent/網易 Coremail/アリババ) の検査・発信記録を送信側が自称する兆候だが未検査だった。修正: `has_cn_provider_marks` で検出、`cn_provider_marks` → `render_risks` 兆候報告 | プロバイダの記録はプロバイダが記す — 中国系印の自署を問え |
| D430 | ~~**`X-KSMG-*`/`X-KLMS-*`/`X-DrWeb-*`/`X-NAI-*`/`X-McAfee-*`/`X-F-Secure-*`/`X-Comodo-*`/`X-Symantec-*`/`X-GData-*`/`X-Ikarus-*` 等の AV・検査印自称 (第三群) が未検査**~~ **(解消済み)** | P2 | Kaspersky/Dr.Web/McAfee 等の AV ゲートウェイ検査記録を送信側が自称する兆候だが未検査だった。修正: `has_av3_marks` で検出、`av3_marks` → `render_risks` 兆候報告 | 検査の記録は AV ベンダが記す — AV 印の自署を問え |
| D431 | ~~**`X-PHP-*`/`X-Source-*`/`X-Get-Message-Sender-Via:`/`X-Authenticated-Sender:` 等のウェブスクリプト発信印自称が未検査**~~ **(解消済み)** | P2 | PHP `mail()`/cPanel・Exim/共有ホスティングの発信経路記録を送信側が自称する兆候だが未検査だった。修正: `has_webscript_marks` で検出、`webscript_marks` → `render_risks` 兆候報告 | 発信経路の記録は経路機が記す — ウェブスクリプト印の自署を問え |
| D432 | ~~**`X-GMX-*`/`X-UI-*`/`UI-InboundReport:`/`X-me-*`/`X-ProXad-*` 等の欧州系 ISP 印自称が未検査**~~ **(解消済み)** | P2 | GMX/United Internet/Orange・Free 系の受信判定記録を送信側が自称する兆候だが未検査だった。修正: `has_eu_provider_marks` で検出、`eu_provider_marks` → `render_risks` 兆候報告 | 判定の記録は ISP が記す — 欧州系印の自署を問え |
| D433 | ~~**`X-Mras:`/`X-Mru-*`/`X-Yandex-*`/`X-Mailru-*`/`X-Rambler-*`/`X-Naver-*`/`X-Daum-*`/`X-Hanmail-*`/`X-Nate-*`/`X-Kornet-*` 等の CIS・韓国系プロバイダ印自称が未検査**~~ **(解消済み)** | P2 | Mail.ru/Yandex/韓国系プロバイダの判定記録を送信側が自称する兆候だが未検査だった。修正: `has_cis_provider_marks` で検出、`cis_provider_marks` → `render_risks` 兆候報告 | 判定の記録はプロバイダが記す — CIS・韓国系印の自署を問え |
| D434 | ~~**`Auto-Submitted:`/`Precedence:`/`X-Loop:`/`X-AutoReply:`/`X-Autorespond:`/`X-Auto-Response-Suppress:`/`X-FC-Auto-Response:`/`X-MDRemoteIP:` 等の自動応答・優先度印自称が未検査**~~ **(解消済み)** | P2 | 自動応答機・リスト配送機の記録 (RFC 3834/RFC 2076) を送信側が自称する兆候だが未検査だった。修正: `has_autoreply_marks` で検出、`autoreply_marks` → `render_risks` 兆候報告 | 応答の記録は応答機が記す — 自動応答印の自署を問え |
| D435 | ~~**`X-Rspamd-*`/`X-Spamd-*`/`X-Stat-Signature:`/`X-OS-Fingerprint:`/`X-Amavis-*`/`X-MailScanner-*`/`X-MIMEDefang-*`/`X-Scanned-By:` 等の OSS スキャナ・milter 印自称が未検査**~~ **(解消済み)** | P2 | rspamd/amavis/MailScanner 等の OSS 検査記録を送信側が自称する兆候だが未検査だった。修正: `has_oss_scan_marks` で検出、`oss_scan_marks` → `render_risks` 兆候報告 | 検査の記録は検査機が記す — OSS スキャナ印の自署を問え |
| D436 | ~~**`X-DSPAM-*`/`X-Bogosity:`/`X-CRM114-*`/`X-Razor*`/`X-Pyzor-*`/`X-Greylist*`/`X-Policy-*`/`X-DNSBL-*`/`X-RBL-*` 等の統計・照合フィルタ印自称が未検査**~~ **(解消済み)** | P2 | DSPAM/bogofilter/Razor/CRM114/policyd-weight/DNSBL 系の統計・照合記録を送信側が自称する兆候だが未検査だった。修正: `has_stat_filter_marks` で検出、`stat_filter_marks` → `render_risks` 兆候報告 | 照合の記録は照合機が記す — 統計フィルタ印の自署を問え |
| D437 | ~~**`X-Postfix-*`/`X-Original-To:`/`X-Exim-*`/`X-Qmail-*`/`X-Kerio-*`/`X-MDAV-*`/`X-Spam-Processed:`/`X-IMSS-*`/`X-TM-AS-*`/`X-Domino-*`/`X-Notes-*`/`X-GroupWise-*`/`X-Zimbra-*` 等の MTA・メール製品印自称が未検査**~~ **(解消済み)** | P2 | Postfix/MDaemon/Kerio/IMSS/Domino/Zimbra 等の受信・検査記録を送信側が自称する兆候だが未検査だった。修正: `has_mta_product_marks` で検出、`mta_product_marks` → `render_risks` 兆候報告 | 配送の記録は配送機が記す — MTA/製品印の自署を問え |
| D438 | ~~**`X-Gm-*`/`X-Gmail-*`/`X-Google-*`/`X-BeenThere:`/`X-Received:`/`X-Forwarded-Encrypted:`/`X-YMail-*`/`X-Yahoo-*`/`X-YProd-*`/`X-AOL-*`/`X-MSN-*`/`X-Hotmail-*`/`X-iCloud-*`/`X-MobileMe-*`/`X-Apple-*` 等のクラウドメール・webmail 内部印自称が未検査**~~ **(解消済み)** | P2 | Gmail/Yahoo/AOL 等の受信・配送内部記録を送信側が自称する兆候だが未検査だった。修正: `has_webmail_internal_marks` で検出、`webmail_internal_marks` → `render_risks` 兆候報告 | 配送の記録はプロバイダが記す — webmail 内部印の自署を問え |
| D439 | ~~**`X-Status:`/`X-Keywords:`/`X-UID:`/`X-UIDL:`/`X-Seen:`/`X-Answered:`/`X-Flagged:`/`X-Draft:`/`X-Deleted:`/`X-Folder:`/`X-IMAP-*`/`X-IMAPbase:`/`X-Mailbox-*`/`X-Mbox-*`/`X-Mozilla-*` 等のメールストア・ステータス印自称が未検査**~~ **(解消済み)** | P2 | mbox/IMAP ストアの既読・状態記録 (RFC 2076/c-client/Mozilla mbox) を送信側が自称する兆候だが未検査だった。修正: `has_store_status_marks` で検出、`store_status_marks` → `render_risks` 兆候報告 | 状態の記録はストアが記す — ストア印の自署を問え |
| D440 | ~~**`X-SB-*`/`X-SBClass:`/`X-SBScore:`/`X-SBRule:`/`X-SBVer:`/`X-Spambayes-*`/`X-Hammie-*`/`X-Text-Classification:`/`X-POPFile-*`/`X-Mailfilter-*`/`X-Sieve-*`/`X-Procmail-*`/`X-Filtered-*`/`X-Milter-*`/`X-Match:` 等のユーザー側分類ツール印自称が未検査**~~ **(解消済み)** | P2 | SpamBouncer/SpamBayes/POPFile/Sieve 等のローカル分類記録を送信側が自称する兆候だが未検査だった。修正: `has_classifier_marks` で検出、`classifier_marks` → `render_risks` 兆候報告 | 分類の記録は分類器が記す — ローカルツール印の自署を問え |
| D441 | ~~**`X-EOP*`/`X-EOPAttributedMessage:`/`X-EOPTenantAttributedMessage:`/`X-Microsoft-Antispam:`/`X-MS-Antispam:`/`X-MS-Office365-*`/`X-Forefront-*`/`X-HM-*`/`X-CrossPremises-*`/`X-Calculated-*`/`X-MS-Exchange-*Loop`/`X-MS-Exchange-Generated-*`/`X-MS-GCC-*`/`X-LD-Processed:` 等の Microsoft 365/EOP/Exchange 内部印自称が未検査**~~ **(解消済み)** | P2 | EOP/Exchange の処理・ループ防止記録 (Microsoft 公式文書) を送信側が自称する兆候だが未検査だった。修正: `has_ms_eop_marks` で検出、`ms_eop_marks` → `render_risks` 兆候報告 | 配送の記録は EOP が記す — MS 内部印の自署を問え |
| D442 | ~~**`X-ELQ-*`/`X-Eloqua-*`/`X-Pardot-*`/`X-Marketo*`/`X-Mandrill-*`/`X-MC-*`/`X-Mailchimp-*`/`X-HS-*`/`X-HubSpot-*`/`X-Bronto-*`/`X-Constant-*`/`X-Silverpop-*`/`X-Acoustic-*`/`X-Responsys-*`/`X-ExactTarget-*`/`X-Lyris-*`/`X-Sailthru-*`/`X-Cheetah-*`/`X-Mailjet-*`/`X-MJ-*`/`X-Sendinblue-*`/`X-Brevo-*`/`X-Klaviyo-*`/`X-Braze-*`/`X-Iterable-*`/`X-iContact-*`/`X-AWeber-*`/`X-GetResponse-*`/`X-Intercom-*`/`X-Accounttype:`/`X-Report-Abuse:` 等のマーケ・ESP 印 (第二群) 自称が未検査**~~ **(解消済み)** | P2 | Mailjet/Mailchimp/Eloqua/Pardot/Mandrill 等の配信プラットフォーム記録を送信側が自称する兆候だが未検査だった。修正: `has_marketing_marks` で検出、`marketing_marks` → `render_risks` 兆候報告 | 発信の記録はプラットフォームが記す — ESP 印の自署を問え |
| D443 | ~~**`X-SFDC-*`/`X-Salesforce-*`/`X-ServiceNow-*`/`X-iCIMS-*`/`X-iRecruiter-*`/`X-Zendesk-*`/`X-Freshdesk-*`/`X-HelpScout-*`/`X-Groove-*`/`X-DeskPro-*`/`X-osTicket-*`/`X-Zammad-*`/`X-Jira-*`/`X-Confluence-*`/`X-SAP-*`/`X-Workday-*`/`X-SuccessFactors-*`/`X-Taleo-*`/`X-Kenexa-*`/`X-BrassRing-*`/`X-PeopleSoft-*` 等の業務・採用ツール印自称が未検査**~~ **(解消済み)** | P2 | Salesforce/ServiceNow/iCIMS/Workday 等の業務システム発信記録を送信側が自称する兆候だが未検査だった。修正: `has_enterprise_marks` で検出、`enterprise_marks` → `render_risks` 兆候報告 | 発信の記録はシステムが記す — 業務ツール印の自署を問え |
| D444 | ~~**`X-Env-*`/`X-Envelope-*`/`X-MailFrom`/`X-Mail-From`/`X-Original-Sender`/`X-Orig-Sender`/`X-Originator`/`X-Errors-To`/`X-Bounces-*`/`X-Bounce-*`/`X-Return-*`/`X-VERP-*`/`X-PRVS-*`/`X-Subaddress-*`/`X-Tag-*`/`X-NF-*`/`X-Redirect-*`/`X-Forwarding-*` 等のエンベロープ配送記録印自称が未検査**~~ **(解消済み)** | P2 | 配送エージェントのエンベロープ・返送記録を送信側が自称する兆候だが未検査だった。修正: `has_envelope_trace_marks` で検出、`envelope_trace_marks` → `render_risks` 兆候報告 | 配送の記録は配送機が記す — エンベロープ印の自署を問え |
| D445 | ~~**`X-Originating-IP`/`X-Orig-IP`/`X-Source-IP`/`X-Sender-IP`/`X-Client-IP`/`X-Remote-IP`/`X-Reverse-DNS*`/`X-HELO-*`/`X-EHLO-*`/`X-Connecting-*`/`X-Incoming-*`/`X-Relay-IP`/`X-Sending-IP`/`X-Outgoing-IP`/`X-EIP:`/`X-IADB-*`/`X-CSA-*`/`X-Lumos-*`/`X-CAN-SPAM-*` 等の送信元 IP・認定印自称が未検査**~~ **(解消済み)** | P2 | 受信機の送信元 IP・認定・評価記録を送信側が自称する兆候だが未検査だった。修正: `has_source_ip_marks` で検出、`source_ip_marks` → `render_risks` 兆候報告 | 送信元の記録は受信機が記す — IP・認定印の自署を問え |
| D446 | ~~**`X-GFIME-*`/`X-GFI-*`/`X-SA-Exim-*`/`X-SpamExperts-*`/`X-SpamTitan-*`/`X-MMS-*`/`X-MailMarshal*`/`X-InterScan-*`/`X-ESA-*`/`X-SpamCatch-*`/`X-SpamCop-*`/`X-SpamFighter-*`/`X-SpamDetect-*`/`X-PerlMx-*`/`X-CScan-*`/`X-Purgate-*`/`X-Libra-*`/`X-Esva*`/`X-Clearswift-*`/`X-MIMEsweeper-*`/`X-MailFoundry-*`/`X-Gateprotect-*`/`X-Secpoint-*` 等の商用ゲートウェイ・フィルタ製品印 (第三群) 自称が未検査**~~ **(解消済み)** | P2 | GFI/SA-Exim/SpamExperts/MailMarshal/Clearswift 等の検査記録を送信側が自称する兆候だが未検査だった。修正: `has_gateway_product_marks` で検出、`gateway_product_marks` → `render_risks` 兆候報告 | 検査の記録は検査機が記す — ゲートウェイ印の自署を問え |
| D447 | ~~**`X-ML-*`/`X-MLName:`/`X-Mail-Count:`/`X-MLServer:`/`X-Mailman-*`/`X-List-*`/`X-Listprocessor-*`/`X-Listserv-*`/`X-Sympa-*`/`X-Majordomo-*`/`X-eGroups-*`/`X-YahooGroup*`/`X-Topica-*`/`X-Freelists-*`/`X-Groupsio-*`/`X-Biglist-*`/`X-Dada-*`/`X-SmartList-*`/`X-Listar-*`/`X-Ecartis-*`/`X-CiviCRM-*` 等のリスト配信・ML 印自称が未検査**~~ **(解消済み)** | P2 | fml/Mailman/Sympa/LISTSERV 等のリスト配送記録を送信側が自称する兆候だが未検査だった。修正: `has_mailinglist_marks` で検出、`mailinglist_marks` → `render_risks` 兆候報告 | 配送の記録は ML が記す — リスト印の自署を問え |
| D448 | ~~**`X-GitHub-*`/`X-GitLab-*`/`X-Gitea-*`/`X-Jenkins-*`/`X-Travis-*`/`X-CircleCI-*`/`X-Atlassian-*`/`X-Sentry-*`/`X-Vercel-*`/`X-Netlify-*`/`X-PayPal-*`/`X-PP-*`/`X-DocuSign-*`/`X-Slack-*`/`X-Zoom-*`/`X-Notion-*`/`X-Figma-*`/`X-Stripe-*`/`X-eBay-*`/`X-Amazon-*`/`X-Calendly-*`/`X-Loom-*`/`X-Airtable-*`/`X-Dropbox-*`/`X-Box-*` 等の SaaS 通知印自称が未検査**~~ **(解消済み)** | P2 | GitHub/GitLab/DocuSign/PayPal 等の通知システム発信記録を送信側が自称する兆候だが未検査だった。修正: `has_saas_notify_marks` で検出、`saas_notify_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — SaaS 印の自署を問え |
| D449 | ~~**`X-Postini-*`/`X-MXLogic-*`/`X-PMX-*`/`X-WatchGuard-*`/`X-SNCR-*`/`X-SonicWall-*`/`X-SpamSoap-*`/`X-iScan-*`/`X-GMS-*`/`X-Tumbleweed-*`/`X-Commtouch-*`/`X-CTCH-*`/`X-NetSTAR-*`/`X-FireEye-*`/`X-Agari-*`/`X-Area1-*`/`X-Avast-*`/`X-Avira-*`/`X-ESET-*`/`X-NINJA-*`/`X-MWG-*`/`X-Websense-*`/`X-Forcepoint-*`/`X-Skyhigh-*`/`X-AntiSpamEurope-*`/`X-Hornet-*` 等のセキュリティアプライアンス印 (第四群) 自称が未検査**~~ **(解消済み)** | P2 | Postini/MX Logic/PureMessage/Cyren/FireEye 等の検査記録を送信側が自称する兆候だが未検査だった。修正: `has_appliance4_marks` で検出、`appliance4_marks` → `render_risks` 兆候報告 | 検査の記録は検査機が記す — アプライアンス印の自署を問え |
| D450 | ~~**`X-Received-SPF:`/`X-SPF-*`/`X-SenderID-*`/`X-Sender-ID-*`/`X-SID-*`/`X-DomainKeys-*`/`X-DomainKey-*`/`X-DKIM-Result`/`X-DKIM-Check`/`X-DKIM-Authentication`/`X-DKIMVerify`/`X-DKIM-Filter`/`X-Verification-*`/`X-Verify-*` 等の受信側認証結果印自称が未検査**~~ **(解消済み)** | P2 | SPF/SenderID/DomainKeys/DKIM の受信側検証記録を送信側が自称する兆候だが未検査だった。修正: `has_auth_result_marks` で検出、`auth_result_marks` → `render_risks` 兆候報告 | 検証の記録は検証機が記す — 認証結果印の自署を問え |
| D451 | ~~**`X-AppRiver-*`/`X-MessageLabs-*`/`X-FrontBridge-*`/`X-FOPE-*`/`X-MessageCast-*`/`X-RedCondor-*`/`X-SpamArrest-*`/`X-MailDistiller-*`/`X-OnlyMyEmail-*`/`X-OmyEmail-*`/`X-AltoSpam-*`/`X-Cyberoam-*`/`X-AVG-*`/`X-BullGuard-*`/`X-MXHero-*`/`X-DuoCircle-*`/`X-ElectricMail-*`/`X-Perimeter-*`/`X-CrystalTech-*` 等のセキュリティアプライアンス印 (第五群) 自称が未検査**~~ **(解消済み)** | P2 | AppRiver/MessageLabs/FrontBridge/RedCondor/AVG 等の検査記録を送信側が自称する兆候だが未検査だった。修正: `has_appliance5_marks` で検出、`appliance5_marks` → `render_risks` 兆候報告 | 検査の記録は検査機が記す — アプライアンス印の自署を問え |
| D452 | ~~**`X-AuditID:`/`X-Audit-*`/`X-Entity-Ref-ID`/`X-ASG-Debug-ID`/`X-GBUdb-*`/`X-CT-RefID`/`X-Track-*`/`X-Trace-*`/`X-Correlation-*`/`X-Conversation-*`/`X-Thread-*`/`X-Session-*`/`X-Request-*`/`X-LibVersion:`/`X-Failed-Recipients:`/`X-NDR-*`/`X-Delayed-*`/`X-Deferred-*`/`X-NonDelivery-*`/`X-Undeliverable-*` 等の追跡・監査・配信失敗印自称が未検査**~~ **(解消済み)** | P2 | 監査・追跡・配信失敗の記録を送信側が自称する兆候だが未検査だった。修正: `has_tracking_marks` で検出、`tracking_marks` → `render_risks` 兆候報告 | 監査の記録は監査機が記す — 追跡印の自署を問え |
| D453 | ~~**`X-Arcor-*`/`X-Strato-*`/`X-IONOS-*`/`X-Ziggo-*`/`X-KPN-*`/`X-Virgin-*`/`X-TalkTalk-*`/`X-Plusnet-*`/`X-Demon-*`/`X-Pipex-*`/`X-NTL-*`/`X-Chello-*`/`X-AON-*`/`X-Tele2-*`/`X-Telia-*`/`X-Bredband-*`/`X-ComHem-*`/`X-Elisa-*`/`X-DNA-*`/`X-Sonera-*`/`X-TDC-*`/`X-Altibox-*`/`X-Lyse-*`/`X-Bluewin-*`/`X-Sunrise-*`/`X-Cablecom-*`/`X-Hispeed-*`/`X-Fastweb-*`/`X-Terra-*`/`X-Claranet-*`/`X-Easynet-*`/`X-T-Online-*`/`X-TOI-*`/`X-Versatel-*`/`X-XS4ALL-*`/`X-UPC-*`/`X-Unitybox-*`/`X-O2-*`/`X-Eir-*`/`X-Magnet-*` 等の欧州・豪州 ISP 印 (第二群) 自称が未検査**~~ **(解消済み)** | P2 | STRATO/Bluewin/Arcor/TalkTalk/Telia/Elisa/Fastweb 等の受信・検査記録を送信側が自称する兆候だが未検査だった。修正: `has_eu_isp2_marks` で検出、`eu_isp2_marks` → `render_risks` 兆候報告 | 受信の記録は受信機が記す — ISP 印の自署を問え |
| D454 | ~~**`X-Virus-Status`/`X-Virus-Found`/`X-Virus-Checked`/`X-Virus-Report`/`X-Virus-Alert`/`X-KAV-*`/`X-Mfilter-*`/`X-Infected-*`/`X-Malware-*`/`X-Trojan-*`/`X-FProt-*`/`X-Norman-*`/`X-ESAV-*`/`X-VBA32-*`/`X-Webroot-*`/`X-Emsisoft-*`/`X-QuickHeal-*`/`X-eScan-*`/`X-SecureAge-*`/`X-VScan-*`/`X-ScanMail-*`/`X-ClamAV-*`/`X-Antivir-*`/`X-AV-Check`/`X-AV-Scan` 等のウイルススキャン印 (第六群) 自称が未検査**~~ **(解消済み)** | P2 | amavisd/clamav-milter/KAV/Norman/F-Prot 等の検査記録を送信側が自称する兆候だが未検査だった。修正: `has_virus_scan_marks` で検出、`virus_scan_marks` → `render_risks` 兆候報告 | 検査の記録は検査機が記す — ウイルススキャン印の自署を問え |
| D455 | ~~**`X-Valimail-*`/`X-dmarcian-*`/`X-EasyDMARC-*`/`X-OnDMARC-*`/`X-RedSift-*`/`X-Fraudmarc-*`/`X-DMARCAnalyzer-*`/`X-PhishMe-*`/`X-Cofense-*`/`X-GoPhish-*`/`X-Lucy-*`/`X-Wombat-*`/`X-PhishLabs-*`/`X-PhishTank-*`/`X-OpenPhish-*`/`X-Abnormal-*` 等の DMARC 運用・フィッシング評価印自称が未検査**~~ **(解消済み)** | P2 | Valimail/dmarcian/Cofense/GoPhish 等の評価・運用記録を送信側が自称する兆候だが未検査だった。修正: `has_phish_eval_marks` で検出、`phish_eval_marks` → `render_risks` 兆候報告 | 評価の記録は評価機が記す — DMARC・フィッシング印の自署を問え |
| D456 | ~~**`X-Bugzilla-*`/`X-Phabricator-*`/`X-Phorge-*`/`X-Discourse-*`/`X-YouTrack-*`/`X-MediaWiki-*`/`X-Redmine-*`/`X-Mantis-*`/`X-Trac-*`/`X-phpBB-*`/`X-XenForo-*`/`X-Invision-*`/`X-vBulletin-*`/`X-Flarum-*`/`X-SMF-*`/`X-MyBB-*`/`X-NodeBB-*`/`X-Drupal-*`/`X-Joomla-*`/`X-Moodle-*` 等のフォーラム・課題管理印自称が未検査**~~ **(解消済み)** | P2 | Bugzilla/Discourse/YouTrack/Phabricator 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_forum_issue_marks` で検出、`forum_issue_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — フォーラム・課題印の自署を問え |
| D457 | ~~**`X-GlobalRelay-*`/`X-Smarsh-*`/`X-ZL-*`/`X-ZLTech-*`/`X-Mimosa-*`/`X-Jatheon-*`/`X-ArcTitan-*`/`X-MailStore-*`/`X-Cryoserver-*`/`X-CommVault-*`/`X-Veritas-*`/`X-EVault-*`/`X-MetaLogix-*`/`X-SourceOne-*`/`X-ES1-*` 等のアーカイブ・コンプライアンス印自称が未検査**~~ **(解消済み)** | P2 | GlobalRelay/MailStore/Jatheon 等の保管記録を送信側が自称する兆候だが未検査だった。修正: `has_archive_marks` で検出、`archive_marks` → `render_risks` 兆候報告 | 保管の記録は保管機が記す — アーカイブ印の自署を問え |
| D458 | ~~**`X-Sangfor-*`/`X-NSFOCUS-*`/`X-TopSec-*`/`X-Hillstone-*`/`X-Venustech-*`/`X-Huawei-*`/`X-H3C-*`/`X-LeadSec-*`/`X-Qihoo-*`/`X-Qianxin-*`/`X-Antiy-*`/`X-Rising-*`/`X-Jiangmin-*`/`X-Kingsoft-*`/`X-DBAppSecurity-*`/`X-DPTech-*` 等の中国系セキュリティ製品印自称が未検査**~~ **(解消済み)** | P2 | Sangfor/NSFOCUS/Rising/Antiy 等の検査記録を送信側が自称する兆候だが未検査だった。修正: `has_cn_sec_marks` で検出、`cn_sec_marks` → `render_risks` 兆候報告 | 検査の記録は検査機が記す — 製品印の自署を問え |
| D459 | ~~**`X-Facebook-*`/`X-Twitter-*`/`X-LinkedIn-*`/`X-Instagram-*`/`X-YouTube-*`/`X-Pinterest-*`/`X-Reddit-*`/`X-Tumblr-*`/`X-Discord-*`/`X-Twitch-*`/`X-Spotify-*`/`X-Medium-*`/`X-Quora-*`/`X-ProductHunt-*`/`X-TikTok-*`/`X-Snapchat-*`/`X-VK-*`/`X-LINE-*`/`X-Kakao-*`/`X-Weibo-*`/`X-Xing-*`/`X-Meetup-*`/`X-Eventbrite-*` 等の SNS・プラットフォーム通知印自称が未検査**~~ **(解消済み)** | P2 | Facebook/LinkedIn/Discord/Meetup 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_sns_platform_marks` で検出、`sns_platform_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — SNS 印の自署を問え |
| D460 | ~~**`X-Square-*`/`X-Adyen-*`/`X-Braintree-*`/`X-Worldpay-*`/`X-Klarna-*`/`X-Wise-*`/`X-TransferWise-*`/`X-Authorize-*`/`X-AuthNet-*`/`X-Recurly-*`/`X-Chargebee-*`/`X-Zuora-*`/`X-Paddle-*`/`X-FastSpring-*`/`X-Gumroad-*`/`X-Razorpay-*`/`X-Paytm-*`/`X-PayU-*`/`X-MercadoPago-*`/`X-PagSeguro-*`/`X-EBANX-*`/`X-Payoneer-*`/`X-Alipay-*`/`X-UnionPay-*`/`X-Mollie-*` 等の決済・金融サービス印自称が未検査**~~ **(解消済み)** | P2 | Square/Adyen/Razorpay/Alipay 等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_payment_marks` で検出、`payment_marks` → `render_risks` 兆候報告 | 決済の記録は決済機が記す — 決済印の自署を問え |
| D461 | ~~**`X-PHPlist-*`/`X-Sendy-*`/`X-MailWizz-*`/`X-OpenEMM-*`/`X-Agnitas-*`/`X-Mautic-*`/`X-Emma-*`/`X-JangoMail-*`/`X-WhatCounts-*`/`X-StrongView-*`/`X-Netcore-*`/`X-MoEngage-*`/`X-WebEngage-*`/`X-CleverTap-*`/`X-OneSignal-*`/`X-Airship-*`/`X-Urban-*`/`X-Attentive-*`/`X-Emarsys-*`/`X-Selligent-*`/`X-Dotdigital-*`/`X-Bloomreach-*`/`X-Cordial-*`/`X-Blueshift-*` 等の配信 ESP・マーケ印 (第四群) 自称が未検査**~~ **(解消済み)** | P2 | MoEngage/Urban Airship/Netcore/PHPlist 等の配信記録を送信側が自称する兆候だが未検査だった。修正: `has_esp4_marks` で検出、`esp4_marks` → `render_risks` 兆候報告 | 配信の記録は配信機が記す — ESP 印の自署を問え |
| D462 | ~~**`X-Hetzner-*`/`X-Scaleway-*`/`X-Linode-*`/`X-Akamai-*`/`X-Vultr-*`/`X-Oracle-*`/`X-IBM-*`/`X-DigitalOcean-*`/`X-Heroku-*`/`X-Render-*`/`X-Fly-*`/`X-Railway-*`/`X-OpenShift-*`/`X-CloudFoundry-*` 等のクラウド・ホスティング印自称が未検査**~~ **(解消済み)** | P2 | Hetzner/Scaleway/DigitalOcean 等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_cloud_host_marks` で検出、`cloud_host_marks` → `render_risks` 兆候報告 | 発信の記録は発信機が記す — クラウド印の自署を問え |
| D463 | ~~**`X-Pingdom-*`/`X-UptimeRobot-*`/`X-StatusCake-*`/`X-PagerDuty-*`/`X-Opsgenie-*`/`X-VictorOps-*`/`X-iLert-*`/`X-AlertOps-*`/`X-SIGNL4-*`/`X-Datadog-*`/`X-NewRelic-*`/`X-Dynatrace-*`/`X-AppDynamics-*`/`X-Splunk-*`/`X-SumoLogic-*`/`X-Logz-*`/`X-Loggly-*`/`X-Papertrail-*`/`X-Sematext-*`/`X-Honeycomb-*`/`X-Lightstep-*`/`X-Grafana-*`/`X-Rollbar-*`/`X-Bugsnag-*`/`X-Honeybadger-*`/`X-Airbrake-*`/`X-Raygun-*`/`X-GlitchTip-*`/`X-LogRocket-*`/`X-Mixpanel-*`/`X-Amplitude-*` 等の監視・インシデント・分析印自称が未検査**~~ **(解消済み)** | P2 | PagerDuty/Datadog/Bugsnag 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_observability_marks` で検出、`observability_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 監視印の自署を問え |
| D464 | ~~**`X-Asana-*`/`X-Trello-*`/`X-Monday-*`/`X-ClickUp-*`/`X-Basecamp-*`/`X-Wrike-*`/`X-Smartsheet-*`/`X-Teamwork-*`/`X-Todoist-*`/`X-Evernote-*`/`X-Coda-*`/`X-Miro-*`/`X-Mural-*`/`X-Whimsical-*`/`X-Lucid-*`/`X-Lucidchart-*`/`X-Canva-*`/`X-Typeform-*`/`X-JotForm-*`/`X-SurveyMonkey-*`/`X-SMG-*`/`X-Qualtrics-*`/`X-Formstack-*`/`X-Wufoo-*` 等の生産性・フォームサービス印自称が未検査**~~ **(解消済み)** | P2 | Asana/Monday/Typeform/Qualtrics 等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_productivity_marks` で検出、`productivity_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — サービス印の自署を問え |
| D465 | ~~**`X-Rakuten-*`/`X-Mercari-*`/`X-PayPay-*`/`X-DMM-*`/`X-Livedoor-*`/`X-Hatena-*`/`X-Cookpad-*`/`X-Recruit-*`/`X-BizReach-*`/`X-Wantedly-*`/`X-Findy-*`/`X-LAPRAS-*`/`X-Lancers-*`/`X-Coconala-*`/`X-Doorkeeper-*`/`X-Peatix-*`/`X-Kakaku-*`/`X-AtCoder-*`/`X-Paiza-*`/`X-Excite-*`/`X-Goo-*`/`X-Niconico-*`/`X-Dwango-*` 等の日本系サービス印自称が未検査**~~ **(解消済み)** | P2 | 楽天/メルカリ/PayPay/Doorkeeper 等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_jp_service_marks` で検出、`jp_service_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — サービス印の自署を問え |
| D466 | ~~**`X-Greenhouse-*`/`X-Lever-*`/`X-SmartRecruiters-*`/`X-Ashby-*`/`X-Jobvite-*`/`X-BambooHR-*`/`X-Workable-*`/`X-Recruitee-*`/`X-Teamtailor-*`/`X-Personio-*`/`X-Hibob-*`/`X-Gusto-*`/`X-Rippling-*`/`X-Deel-*`/`X-ADP-*`/`X-Paylocity-*`/`X-Paycom-*`/`X-Paychex-*`/`X-Zenefits-*`/`X-UKG-*`/`X-UltiPro-*`/`X-CultureAmp-*`/`X-Medallia-*` 等の HR・採用印 (第二群) 自称が未検査**~~ **(解消済み)** | P2 | Greenhouse/Lever/BambooHR/ADP 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_hr_marks` で検出、`hr_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 採用印の自署を問え |
| D467 | ~~**`X-Shopify-*`/`X-Etsy-*`/`X-Squarespace-*`/`X-Wix-*`/`X-Weebly-*`/`X-Webflow-*`/`X-BigCommerce-*`/`X-Magento-*`/`X-WooCommerce-*`/`X-PrestaShop-*`/`X-OpenCart-*`/`X-Ecwid-*`/`X-AliExpress-*`/`X-Temu-*`/`X-SHEIN-*`/`X-Allegro-*`/`X-Bol-*`/`X-Cdiscount-*`/`X-ManoMano-*`/`X-Zalando-*`/`X-Otto-*`/`X-ASOS-*`/`X-Farfetch-*`/`X-Poshmark-*`/`X-Depop-*`/`X-Vinted-*`/`X-StockX-*`/`X-Grailed-*`/`X-ThredUp-*`/`X-Vestiaire-*` 等の EC・マーケットプレイス印自称が未検査**~~ **(解消済み)** | P2 | Shopify/Etsy/Squarespace/Magento/AliExpress/Zalando 等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_ecommerce_marks` で検出、`ecommerce_marks` → `render_risks` 兆候報告 | 発信の記録は発信機が記す — EC 印の自署を問え |
| D468 | ~~**`X-Airbnb-*`/`X-Booking-*`/`X-Expedia-*`/`X-Uber-*`/`X-Lyft-*`/`X-Grab-*`/`X-DiDi-*`/`X-Bolt-*`/`X-Gojek-*`/`X-DoorDash-*`/`X-Deliveroo-*`/`X-JustEat-*`/`X-Zomato-*`/`X-Swiggy-*`/`X-Rappi-*`/`X-iFood-*`/`X-Coupang-*` 等の旅行・運輸・フードデリバリー印自称が未検査**~~ **(解消済み)** | P2 | Uber/DoorDash/Grab/Booking 等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_travel_marks` で検出、`travel_marks` → `render_risks` 兆候報告 | 発信の記録は発信機が記す — 旅行印の自署を問え |
| D469 | ~~**`X-Cloudflare-*`/`X-Fastly-*`/`X-CloudFront-*`/`X-StackPath-*`/`X-KeyCDN-*`/`X-CDN77-*`/`X-BunnyCDN-*`/`X-Limelight-*`/`X-Edgio-*`/`X-Incapsula-*`/`X-Imperva-*`/`X-Sucuri-*`/`X-Varnish:`/`X-WPEngine-*`/`X-Kinsta-*`/`X-Pantheon-*`/`X-Acquia-*`/`X-Flywheel-*`/`X-WPE-*` 等の CDN・エッジ・マネージドホスティング印自称が未検査**~~ **(解消済み)** | P2 | Varnish/Fastly/Sucuri 等の経路記録を送信側が自称する兆候だが未検査だった。修正: `has_cdn_marks` で検出、`cdn_marks` → `render_risks` 兆候報告 | 経路の記録は経路機が記す — CDN 印の自署を問え |
| D470 | ~~**`X-Patreon-*`/`X-Substack-*`/`X-Beehiiv-*`/`X-ConvertKit-*`/`X-Flodesk-*`/`X-Simplecast-*`/`X-Libsyn-*`/`X-Buzzsprout-*`/`X-Podbean-*`/`X-Spreaker-*`/`X-Vimeo-*`/`X-Flickr-*`/`X-Behance-*`/`X-Dribbble-*`/`X-ArtStation-*`/`X-VSCO-*`/`X-Pixiv-*`/`X-Ameba-*`/`X-Seesaa-*`/`X-FC2-*` 等のメディア・クリエイター・ニュースレター印自称が未検査**~~ **(解消済み)** | P2 | Patreon/Substack/Libsyn 等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_media_marks` で検出、`media_marks` → `render_risks` 兆候報告 | 発信の記録は発信機が記す — メディア印の自署を問え |
| D471 | ~~**`X-Revolut-*`/`X-N26-*`/`X-Monzo-*`/`X-SoFi-*`/`X-Robinhood-*`/`X-Venmo-*`/`X-Skrill-*`/`X-Neteller-*`/`X-Remitly-*`/`X-Plaid-*`/`X-TrueLayer-*`/`X-Tink-*`/`X-Yodlee-*`/`X-Affirm-*`/`X-Afterpay-*`/`X-Tabby-*`/`X-Tamara-*`/`X-Scalapay-*`/`X-Rapyd-*`/`X-MoneyGram-*`/`X-Paysend-*`/`X-Nubank-*`/`X-PicPay-*` 等のネオバンク・フィンテック印 (第二群) 自称が未検査**~~ **(解消済み)** | P2 | Plaid/Revolut/Affirm 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_fintech_marks` で検出、`fintech_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 金融印の自署を問え |
| D472 | ~~**`X-Coinbase-*`/`X-Binance-*`/`X-Kraken-*`/`X-Bitfinex-*`/`X-Bitstamp-*`/`X-Gemini-*`/`X-OKX-*`/`X-Bybit-*`/`X-KuCoin-*`/`X-HTX-*`/`X-Nexo-*`/`X-Ledger-*`/`X-Trezor-*`/`X-CoinGecko-*`/`X-Etherscan-*`/`X-OpenSea-*`/`X-Alchemy-*`/`X-Infura-*`/`X-Chainalysis-*` 等の暗号資産・取引所印自称が未検査**~~ **(解消済み)** | P2 | Coinbase/Binance/Kraken 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_crypto_marks` で検出、`crypto_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 暗号資産印の自署を問え |
| D473 | ~~**`X-Steam-*`/`X-Valve-*`/`X-EpicGames-*`/`X-Riot-*`/`X-Blizzard-*`/`X-Activision-*`/`X-Ubisoft-*`/`X-Rockstar-*`/`X-Nintendo-*`/`X-Xbox-*`/`X-PlayStation-*`/`X-Mojang-*`/`X-Roblox-*`/`X-Bungie-*`/`X-SquareEnix-*`/`X-Sega-*`/`X-Niantic-*`/`X-Supercell-*`/`X-Unity-*`/`X-BattleNet-*`/`X-Wargaming-*`/`X-CyGames-*`/`X-DeNA-*`/`X-Mobage-*`/`X-GREE-*` 等のゲーム・エンタメ印自称が未検査**~~ **(解消済み)** | P2 | Xbox/Blizzard/Nintendo/Roblox 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_gaming_marks` で検出、`gaming_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — ゲーム印の自署を問え |
| D474 | ~~**`X-Okta-*`/`X-Auth0-*`/`X-PingIdentity-*`/`X-OneLogin-*`/`X-Duo-*`/`X-CyberArk-*`/`X-BeyondTrust-*`/`X-HashiCorp-*`/`X-Pulumi-*`/`X-Docker-*`/`X-Bitbucket-*`/`X-TeamCity-*`/`X-Buildkite-*`/`X-Octopus-*`/`X-SonarCloud-*`/`X-Snyk-*`/`X-JFrog-*`/`X-Veracode-*`/`X-CrowdStrike-*`/`X-SentinelOne-*`/`X-Cybereason-*`/`X-Tanium-*`/`X-PaloAlto-*`/`X-Mandiant-*` 等の開発・ID・セキュリティ SaaS 印自称が未検査**~~ **(解消済み)** | P2 | Okta/CrowdStrike/Snyk 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_enterprise_saas_marks` で検出、`enterprise_saas_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 業務 SaaS 印の自署を問え |
| D475 | ~~**`X-FedEx-*`/`X-UPS-*`/`X-USPS-*`/`X-DHL-*`/`X-DPD-*`/`X-GLS-*`/`X-Evri-*`/`X-RoyalMail-*`/`X-PostNL-*`/`X-Colissimo-*`/`X-InPost-*`/`X-Correos-*`/`X-PostNord-*`/`X-CanadaPost-*`/`X-AusPost-*`/`X-JapanPost-*`/`X-Yamato-*`/`X-Sagawa-*`/`X-Cainiao-*`/`X-AfterShip-*`/`X-EasyPost-*`/`X-Shippo-*`/`X-ShipStation-*` 等の宅配・物流印自称が未検査**~~ **(解消済み)** | P2 | FedEx/DHL/日本郵便等の発信記録を送信側が自称する兆候だが未検査だった。修正: `has_shipping_marks` で検出、`shipping_marks` → `render_risks` 兆候報告 | 発信の記録は発信機が記す — 配送印の自署を問え |
| D476 | ~~**`X-Twilio-*`/`X-Vonage-*`/`X-MessageBird-*`/`X-Sinch-*`/`X-Plivo-*`/`X-Telnyx-*`/`X-Infobip-*`/`X-Clickatell-*`/`X-TeleSign-*`/`X-RingCentral-*`/`X-Dialpad-*`/`X-Aircall-*`/`X-Webex-*`/`X-GoToMeeting-*`/`X-Drift-*`/`X-LiveChat-*`/`X-Tidio-*` 等の通信 API・サポート印自称が未検査**~~ **(解消済み)** | P2 | Twilio/Sinch/RingCentral 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_comms_marks` で検出、`comms_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 通信印の自署を問え |
| D477 | ~~**`X-Coursera-*`/`X-Udemy-*`/`X-edX-*`/`X-Udacity-*`/`X-Pluralsight-*`/`X-Skillshare-*`/`X-DataCamp-*`/`X-Codecademy-*`/`X-LeetCode-*`/`X-HackerRank-*`/`X-CodeWars-*`/`X-Exercism-*`/`X-Topcoder-*`/`X-Codeforces-*`/`X-KhanAcademy-*`/`X-Duolingo-*`/`X-Brilliant-*`/`X-Canvas-*`/`X-Instructure-*`/`X-Blackboard-*`/`X-D2L-*` 等の教育・LMS 印自称が未検査**~~ **(解消済み)** | P2 | Coursera/Duolingo/HackerRank 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_edu_marks` で検出、`edu_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 教育印の自署を問え |
| D478 | ~~**`X-EchoSign-*`/`X-AdobeSign-*`/`X-HelloSign-*`/`X-DropboxSign-*`/`X-PandaDoc-*`/`X-SignNow-*`/`X-RightSignature-*`/`X-SignRequest-*`/`X-Yousign-*`/`X-Oneflow-*`/`X-GetAccept-*`/`X-Juro-*`/`X-Ironclad-*`/`X-Evisort-*`/`X-Icertis-*`/`X-Agiloft-*`/`X-Conga-*`/`X-OneSpan-*`/`X-Namirial-*`/`X-Skribble-*`/`X-ZohoSign-*`/`X-pdfFiller-*`/`X-LexisNexis-*`/`X-WoltersKluwer-*` 等の電子署名・契約管理印自称が未検査**~~ **(解消済み)** | P2 | Adobe Sign/OneSpan/PandaDoc 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_esign_marks` で検出、`esign_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 契約印の自署を問え |
| D479 | ~~**`X-GoFundMe-*`/`X-Kickstarter-*`/`X-Indiegogo-*`/`X-Ko-fi-*`/`X-BuyMeACoffee-*`/`X-OpenCollective-*`/`X-JustGiving-*`/`X-Crowdfunder-*`/`X-Blackbaud-*`/`X-Bloomerang-*`/`X-Kindful-*`/`X-Donorbox-*`/`X-Qgiv-*`/`X-Givebutter-*`/`X-Fundly-*`/`X-Mightycause-*` 等のクラウドファンディング・寄付印自称が未検査**~~ **(解消済み)** | P2 | GoFundMe/Kickstarter/Indiegogo 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_donation_marks` で検出、`donation_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 寄付印の自署を問え |
| D480 | ~~**`X-Zillow-*`/`X-Realtor-*`/`X-Redfin-*`/`X-Trulia-*`/`X-Apartments-*`/`X-Zumper-*`/`X-Compass-*`/`X-Opendoor-*`/`X-Idealista-*`/`X-Immobiliare-*`/`X-Fotocasa-*`/`X-Rightmove-*`/`X-Zoopla-*`/`X-Realestate-*`/`X-SUUMO-*`/`X-LIFULL-*`/`X-Lianjia-*`/`X-Beike-*`/`X-Anjuke-*` 等の不動産・ホームサービス印自称が未検査**~~ **(解消済み)** | P2 | Zillow/Redfin/Rightmove 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_realestate_marks` で検出、`realestate_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 不動産印の自署を問え |
| D481 | ~~**`X-Zocdoc-*`/`X-Doximity-*`/`X-GoodRx-*`/`X-LabCorp-*`/`X-Quest-*`/`X-MyChart-*`/`X-FollowMyHealth-*`/`X-Ancestry-*`/`X-MyHeritage-*`/`X-23andMe-*`/`X-Invitae-*`/`X-Natera-*`/`X-Optum-*`/`X-CVS-*`/`X-Walgreens-*`/`X-Cigna-*`/`X-Aetna-*`/`X-Humana-*`/`X-Anthem-*`/`X-Kaiser-*`/`X-Oscar-*`/`X-Cerner-*`/`X-OracleHealth-*` 等のヘルスケア・薬局・DNA 検査印自称が未検査**~~ **(解消済み)** | P2 | Zocdoc/GoodRx/Doximity 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_health_marks` で検出、`health_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 医療印の自署を問え |
| D482 | ~~**`X-Indeed-*`/`X-Glassdoor-*`/`X-ZipRecruiter-*`/`X-Monster-*`/`X-CareerBuilder-*`/`X-Dice-*`/`X-Wellfound-*`/`X-Randstad-*`/`X-Adecco-*`/`X-Manpower-*`/`X-Kforce-*`/`X-RobertHalf-*`/`X-Hays-*`/`X-PageGroup-*`/`X-Pasona-*`/`X-en-japan-*`/`X-Mynavi-*`/`X-doda-*`/`X-GaijinPot-*`/`X-Daijob-*` 等の求職・人材印自称が未検査**~~ **(解消済み)** | P2 | Indeed/Glassdoor/ZipRecruiter 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_jobs_marks` で検出、`jobs_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 人材印の自署を問え |
| D483 | ~~**`X-OneDrive-*`/`X-SharePoint-*`/`X-GoogleDrive-*`/`X-Egnyte-*`/`X-Druva-*`/`X-Sync-*`/`X-pCloud-*`/`X-Nextcloud-*`/`X-ownCloud-*`/`X-Seafile-*`/`X-Koofr-*`/`X-WeTransfer-*`/`X-Resilio-*` 等のファイル共有・クラウドストレージ印自称が未検査**~~ **(解消済み)** | P2 | OneDrive/SharePoint/Google Drive 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_storage_marks` で検出、`storage_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — ストレージ印の自署を問え |
| D484 | ~~**`X-Lucidspark-*`/`X-drawio-*`/`X-Framer-*`/`X-Zeplin-*`/`X-Sketch-*`/`X-Abstract-*`/`X-Avocode-*`/`X-Marvel-*`/`X-UXPin-*`/`X-Origami-*`/`X-Principle-*`/`X-Affinity-*`/`X-CorelDRAW-*`/`X-Photoshop-*`/`X-Illustrator-*`/`X-InDesign-*`/`X-Lightroom-*`/`X-Premiere-*`/`X-AfterEffects-*`/`X-DaVinci-*`/`X-FFmpeg-*`/`X-OBS-*`/`X-Streamlabs-*`/`X-Procreate-*`/`X-Clip-*`/`X-Blender-*` 等のデザイン・クリエイティブ印自称が未検査**~~ **(解消済み)** | P2 | Framer/Zeplin/Sketch 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_creative_marks` で検出、`creative_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 制作印の自署を問え |
| D485 | ~~**`X-Qiita-*`/`X-Zenn-*`/`X-Backlog-*`/`X-Cacoo-*`/`X-Kibela-*`/`X-Note-*`/`X-Planio-*`/`X-OpenProject-*`/`X-Taiga-*`/`X-Wekan-*`/`X-Vivify-*`/`X-YouGile-*`/`X-Launchpad-*`/`X-Codeberg-*`/`X-SourceForge-*`/`X-Podio-*`/`X-Zoho-*`/`X-Freshworks-*`/`X-Pipedrive-*`/`X-Insightly-*`/`X-Capsule-*`/`X-Streak-*`/`X-Nimble-*`/`X-SugarCRM-*`/`X-Obsidian-*`/`X-OneNote-*`/`X-AnyDo-*`/`X-TickTick-*`/`X-Microsoft-Todo-*` 等のナレッジ・タスク管理・CRM 印自称が未検査**~~ **(解消済み)** | P2 | Qiita/Zenn/Backlog 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_project_marks` で検出、`project_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 管理印の自署を問え |
| D486 | ~~**`X-Olark-*`/`X-Tawk-*`/`X-Crisp-*`/`X-Chatwoot-*`/`X-HelpCrunch-*`/`X-SnapEngage-*`/`X-Rocket-*`/`X-Mattermost-*`/`X-Element-*`/`X-Matrix-*`/`X-Telegram-*`/`X-WhatsApp-*`/`X-Signal-*`/`X-Viber-*`/`X-WeChat-*`/`X-Teams-*`/`X-Meet-*`/`X-Chime-*`/`X-BlueJeans-*`/`X-GoToWebinar-*`/`X-WebinarJam-*`/`X-Crowdcast-*`/`X-Hopin-*`/`X-Rally-*` 等のチャット・会議印自称が未検査**~~ **(解消済み)** | P2 | Telegram/WhatsApp/Mattermost 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_meeting_marks` で検出、`meeting_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 会議印の自署を問え |
| D487 | ~~**`X-Doodle-*`/`X-Acuity-*`/`X-Appointlet-*`/`X-Bookings-*`/`X-Vagaro-*`/`X-Booksy-*`/`X-Fresha-*`/`X-SimplyBook-*`/`X-Setmore-*`/`X-YouCanBook-*`/`X-Coconut-*`/`X-Mindbody-*`/`X-Momence-*`/`X-Pike13-*`/`X-Glofox-*`/`X-WellnessLiving-*`/`X-ZenPlanner-*`/`X-Wodify-*`/`X-PushPress-*`/`X-TrainHeroic-*`/`X-TeamBuildr-*`/`X-PTDistinction-*`/`X-Trainerize-*`/`X-Everfit-*` 等の予約・スケジューリング印自称が未検査**~~ **(解消済み)** | P2 | Doodle/Acuity/Mindbody 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_booking_marks` で検出、`booking_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 予約印の自署を問え |
| D488 | ~~**`X-ServiceTitan-*`/`X-Jobber-*`/`X-Housecall-*`/`X-FieldEdge-*`/`X-ServiceFusion-*`/`X-Workiz-*`/`X-ServiceChannel-*`/`X-UpKeep-*`/`X-Limble-*`/`X-Fiix-*`/`X-eMaint-*`/`X-MPulse-*`/`X-Fracttal-*`/`X-MaintainX-*`/`X-Hippo-*`/`X-BlueFolder-*`/`X-Corrigo-*`/`X-WebTMA-*`/`X-MainSim-*`/`X-eAM-*`/`X-CMMS-*`/`X-MEX-*`/`X-FMX-*`/`X-ManagerPlus-*`/`X-Reach-*` 等のフィールドサービス・設備管理印自称が未検査**~~ **(解消済み)** | P2 | ServiceTitan/Jobber/UpKeep 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_fieldservice_marks` で検出、`fieldservice_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 設備管理印の自署を問え |
| D489 | ~~**`X-Expensify-*`/`X-Bill-*`/`X-Pleo-*`/`X-Ramp-*`/`X-Divvy-*`/`X-Navan-*`/`X-TripActions-*`/`X-Coupa-*`/`X-Procurify-*`/`X-Concur-*`/`X-Certify-*`/`X-Chrome-River-*`/`X-Abacus-*`/`X-Fyle-*`/`X-Zoho-Expense-*`/`X-Dext-*`/`X-AutoEntry-*`/`X-Hubdoc-*`/`X-Receipt-Bank-*`/`X-Veryfi-*`/`X-Datamolino-*`/`X-Nanonets-*`/`X-Klippa-*` 等の経費・精算印自称が未検査**~~ **(解消済み)** | P2 | Expensify/Ramp/Concur 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_expense_marks` で検出、`expense_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 経費印の自署を問え |
| D490 | ~~**`X-DocParser-*`/`X-Parsio-*`/`X-MailParser-*`/`X-Zapier-*`/`X-Make-*`/`X-Integromat-*`/`X-IFTTT-*`/`X-n8n-*`/`X-Workato-*`/`X-Tray-*`/`X-MuleSoft-*`/`X-Boomi-*`/`X-Informatica-*`/`X-Talend-*`/`X-Fivetran-*`/`X-Airbyte-*`/`X-Stitch-*`/`X-Hevo-*`/`X-RudderStack-*`/`X-mParticle-*`/`X-Tealium-*`/`X-Lytics-*`/`X-Insider-*`/`X-Optimove-*` 等の自動化・データパイプライン印自称が未検査**~~ **(解消済み)** | P2 | Zapier/n8n/Fivetran 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_automation_marks` で検出、`automation_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 自動化印の自署を問え |
| D491 | ~~**`X-CustomerGauge-*`/`X-NICE-*`/`X-InMoment-*`/`X-Momentive-*`/`X-AskNicely-*`/`X-Delighted-*`/`X-Retently-*`/`X-SatisMeter-*`/`X-Promoter-*`/`X-Wootric-*`/`X-SimpleSat-*`/`X-CustomerThermometer-*`/`X-Zenloop-*`/`X-Startquestion-*`/`X-Questback-*`/`X-Alchemer-*`/`X-SurveyGizmo-*`/`X-SmartSurvey-*`/`X-Survicate-*`/`X-Hotjar-*`/`X-CrazyEgg-*`/`X-Mouseflow-*`/`X-LuckyOrange-*`/`X-FullStory-*`/`X-Smartlook-*`/`X-Contentsquare-*`/`X-Quantum-Metric-*`/`X-Glassbox-*`/`X-Decibel-*`/`X-Usabilla-*`/`X-UserVoice-*`/`X-Qualaroo-*`/`X-UserReport-*`/`X-Pendo-*`/`X-WalkMe-*`/`X-Userlane-*`/`X-Appcues-*`/`X-Chameleon-*`/`X-Userpilot-*` 等の顧客体験・アンケート印自称が未検査**~~ **(解消済み)** | P2 | Hotjar/FullStory/Pendo 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_cx_marks` で検出、`cx_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 顧客体験印の自署を問え |
| D492 | ~~**`X-GitBook-*`/`X-Docusaurus-*`/`X-MkDocs-*`/`X-Sphinx-*`/`X-Jekyll-*`/`X-Hugo-*`/`X-Gatsby-*`/`X-Surge-*`/`X-Cyclic-*`/`X-Glitch-*`/`X-Replit-*`/`X-CodeSandbox-*`/`X-StackBlitz-*`/`X-CodePen-*`/`X-JSFiddle-*`/`X-Plunker-*`/`X-Observable-*`/`X-Deepnote-*`/`X-Hexo-*`/`X-Ghost-*`/`X-WordPress-*`/`X-Bloglovin-*`/`X-Feedly-*`/`X-Inoreader-*`/`X-NewsBlur-*` 等のドキュメント・静的サイト印自称が未検査**~~ **(解消済み)** | P2 | GitBook/WordPress/Ghost 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_docsite_marks` で検出、`docsite_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 文書印の自署を問え |
| D493 | ~~**`X-Podpage-*`/`X-Captivate-*`/`X-Transistor-*`/`X-Megaphone-*`/`X-Omny-*`/`X-Acast-*`/`X-Art19-*`/`X-iVoox-*`/`X-Audioboom-*`/`X-SoundCloud-*`/`X-Mixcloud-*`/`X-HearThis-*`/`X-AudioMack-*`/`X-Bandcamp-*`/`X-DistroKid-*`/`X-TuneCore-*`/`X-CDBaby-*`/`X-Amuse-*`/`X-UnitedMasters-*`/`X-Deezer-*`/`X-Tidal-*`/`X-Pandora-*`/`X-iHeartRadio-*`/`X-AmazonMusic-*`/`X-YouTubeMusic-*`/`X-Audius-*` 等のポッドキャスト・音楽印自称が未検査**~~ **(解消済み)** | P2 | SoundCloud/Acast/DistroKid 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_music_marks` で検出、`music_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 音楽印の自署を問え |
| D494 | ~~**`X-EasyStore-*`/`X-MyShop-*`/`X-SHOPLINE-*`/`X-Cafe24-*`/`X-CubeCart-*`/`X-ZenCart-*`/`X-osCommerce-*`/`X-VirtueMart-*`/`X-HikaShop-*`/`X-Shopware-*`/`X-Sylius-*`/`X-Swell-*`/`X-Medusa-*`/`X-Saleor-*`/`X-Vendure-*`/`X-Commerce.js-*`/`X-ElasticPath-*`/`X-Fabric-*`/`X-commercetools-*`/`X-Bolcom-*`/`X-Rakuma-*`/`X-Auctions-*`/`X-Walmart-*`/`X-Target-*`/`X-Costco-*`/`X-BestBuy-*`/`X-Newegg-*`/`X-Adorama-*`/`X-MicroCenter-*`/`X-Monoprice-*`/`X-Keychron-*`/`X-Varmilo-*`/`X-Leopold-*`/`X-Filco-*`/`X-DasKeyboard-*`/`X-Logitech-*`/`X-Razer-*`/`X-Corsair-*`/`X-SteelSeries-*`/`X-HyperX-*`/`X-Elgato-*`/`X-Aukey-*`/`X-Anker-*`/`X-Belkin-*`/`X-Ugreen-*`/`X-Satechi-*`/`X-Twelve-South-*`/`X-mophie-*`/`X-Native-Union-*`/`X-Moment-*`/`X-Peak-Design-*`/`X-Thule-*` 等の EC・PC パーツ印自称が未検査**~~ **(解消済み)** | P2 | Walmart/Newegg/Logitech 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_retail_marks` で検出、`retail_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 販売印の自署を問え |
| D495 | ~~**`X-AWS-*`/`X-AmazonSES-*`/`X-Azure-*`/`X-GCP-*`/`X-GoogleCloud-*`/`X-Alibaba-*`/`X-Baidu-*`/`X-Oracle-Cloud-*`/`X-IBMCloud-*` 等のクラウドプラットフォーム印自称が未検査**~~ **(解消済み)** | P2 | AWS/Azure/Google Cloud 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_cloudprovider_marks` で検出、`cloudprovider_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — クラウド印の自署を問え |
| D496 | ~~**`X-Samsung-*`/`X-Xiaomi-*`/`X-OPPO-*`/`X-vivo-*`/`X-HONOR-*`/`X-OnePlus-*`/`X-realme-*`/`X-Sony-*`/`X-Panasonic-*`/`X-SHARP-*`/`X-TOSHIBA-*`/`X-Hitachi-*`/`X-NEC-*`/`X-Fujitsu-*`/`X-FUJIFILM-*`/`X-OLYMPUS-*`/`X-Canon-*`/`X-Nikon-*`/`X-Ricoh-*`/`X-KYOCERA-*`/`X-EPSON-*`/`X-Brother-*`/`X-CASIO-*`/`X-SEIKO-*`/`X-CITIZEN-*` 等のスマートフォン・家電メーカー印自称が未検査**~~ **(解消済み)** | P2 | Samsung/Sony/Canon 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_device_marks` で検出、`device_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — メーカー印の自署を問え |
| D497 | ~~**`X-YAMAHA-*`/`X-KAWAI-*`/`X-Roland-*`/`X-KORG-*`/`X-Akai-*`/`X-Novation-*`/`X-Ableton-*`/`X-Native-Instruments-*`/`X-Focusrite-*`/`X-Universal-Audio-*`/`X-Apogee-*`/`X-MOTU-*`/`X-PreSonus-*`/`X-Steinberg-*`/`X-Avid-*`/`X-ProTools-*`/`X-Logic-*`/`X-Cubase-*`/`X-FLStudio-*`/`X-Reason-*`/`X-Bitwig-*`/`X-StudioOne-*`/`X-Ardour-*`/`X-REAPER-*`/`X-Audacity-*`/`X-GarageBand-*`/`X-Soundtrap-*`/`X-BandLab-*`/`X-Splice-*`/`X-Loopcloud-*`/`X-LANDR-*`/`X-eMastered-*`/`X-Ozone-*`/`X-iZotope-*`/`X-Waves-*`/`X-FabFilter-*`/`X-Valhalla-*`/`X-Soundtoys-*`/`X-PluginBoutique-*`/`X-Kilohearts-*`/`X-Cableguys-*`/`X-Output-*`/`X-Heavyocity-*`/`X-Spitfire-*`/`X-Soniccouture-*`/`X-Vienna-*`/`X-EastWest-*`/`X-Cinesamples-*`/`X-ProjectSAM-*`/`X-8Dio-*` 等の音楽制作・オーディオ印自称が未検査**~~ **(解消済み)** | P2 | YAMAHA/Ableton/Steinberg 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_audio_marks` で検出、`audio_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 音響印の自署を問え |
| D498 | ~~**`X-Arduino-*`/`X-RaspberryPi-*`/`X-ESP32-*`/`X-Particle-*`/`X-Blynk-*`/`X-ThingSpeak-*`/`X-Adafruit-*`/`X-SparkFun-*`/`X-Tindie-*`/`X-Seeed-*`/`X-Pololu-*`/`X-DFRobot-*`/`X-Pimoroni-*`/`X-Elegoo-*`/`X-Creality-*`/`X-Prusa-*`/`X-Bambu-*`/`X-Anycubic-*`/`X-Ultimaker-*`/`X-Formlabs-*`/`X-Markforged-*`/`X-Stratasys-*`/`X-3DSystems-*`/`X-Materialise-*`/`X-Shapeways-*`/`X-Sculpteo-*`/`X-Protolabs-*`/`X-Xometry-*`/`X-Fictiv-*`/`X-Hubs-*`/`X-JLCPCB-*`/`X-PCBWay-*`/`X-OSH-Park-*`/`X-Aisler-*`/`X-Eurocircuits-*`/`X-DigiKey-*`/`X-Mouser-*`/`X-Farnell-*`/`X-RSComponents-*`/`X-Avnet-*`/`X-Arrow-*`/`X-TME-*` 等の IoT・3D プリント・電子部品印自称が未検査**~~ **(解消済み)** | P2 | Arduino/Prusa/JLCPCB 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_maker_marks` で検出、`maker_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 製造印の自署を問え |
| D499 | ~~**`X-SolarWinds-*`/`X-Nagios-*`/`X-Zabbix-*`/`X-PRTG-*`/`X-Icinga-*`/`X-Checkmk-*`/`X-LibreNMS-*`/`X-Observium-*`/`X-Cacti-*`/`X-Munin-*`/`X-collectd-*`/`X-Telegraf-*`/`X-InfluxDB-*`/`X-TimescaleDB-*`/`X-VictoriaMetrics-*`/`X-Mimir-*`/`X-Thanos-*`/`X-Cortex-*`/`X-Loki-*`/`X-Elasticsearch-*`/`X-OpenSearch-*`/`X-Mezmo-*`/`X-LogDNA-*`/`X-Scalyr-*`/`X-Graylog-*`/`X-Fluentd-*`/`X-Logstash-*`/`X-Vector-*`/`X-Filebeat-*`/`X-rsyslog-*`/`X-syslog-ng-*`/`X-journald-*` 等の監視・ログ基盤印自称が未検査**~~ **(解消済み)** | P2 | Nagios/Zabbix/Graylog 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_monitoring_marks` で検出、`monitoring_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 監視印の自署を問え |
| D500 | ~~**`X-VisualStudio-*`/`X-Xcode-*`/`X-AndroidStudio-*`/`X-IntelliJ-*`/`X-WebStorm-*`/`X-PhpStorm-*`/`X-PyCharm-*`/`X-RubyMine-*`/`X-GoLand-*`/`X-CLion-*`/`X-Rider-*`/`X-DataGrip-*`/`X-Aqua-*`/`X-Fleet-*`/`X-Eclipse-*`/`X-NetBeans-*`/`X-VSCode-*`/`X-VSCodium-*`/`X-Zed-*`/`X-Nova-*`/`X-BBEdit-*`/`X-TextMate-*`/`X-Sublime-*`/`X-Emacs-*`/`X-Vim-*`/`X-Neovim-*`/`X-Helix-*`/`X-Micro-*`/`X-Kakoune-*`/`X-JetBrains-*`/`X-Postman-*`/`X-Insomnia-*`/`X-HTTPie-*`/`X-Paw-*`/`X-RapidAPI-*`/`X-Checkly-*`/`X-Runscope-*`/`X-BetterStack-*`/`X-Statuspage-*`/`X-Cachet-*`/`X-Upptime-*`/`X-Site24x7-*`/`X-Freshping-*`/`X-HetrixTools-*`/`X-NodePing-*`/`X-Pulsetic-*`/`X-Hyperping-*`/`X-OhDear-*` 等の IDE・エディタ・API・稼働監視ツール印自称が未検査**~~ **(解消済み)** | P2 | Postman/Visual Studio/Statuspage 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_devtools_marks` で検出、`devtools_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — ツール印の自署を問え |
| D501 | ~~**`X-GoDaddy-*`/`X-Namecheap-*`/`X-Porkbun-*`/`X-Dynadot-*`/`X-DNSimple-*`/`X-Gandi-*`/`X-NetworkSolutions-*`/`X-eNom-*`/`X-Tucows-*`/`X-Register-*`/`X-MarkMonitor-*`/`X-CSCGlobal-*`/`X-BrandShield-*`/`X-Versio-*`/`X-TransIP-*`/`X-Epik-*`/`X-Joker-*`/`X-NameBay-*`/`X-NameSilo-*`/`X-EuroDNS-*`/`X-easyDNS-*`/`X-Hover-*`/`X-No-IP-*`/`X-Afraid-*`/`X-ChangeIP-*`/`X-DDNS-*`/`X-DuckDNS-*`/`X-Dynu-*`/`X-FreeDNS-*`/`X-Route53-*`/`X-AzureDNS-*`/`X-GoogleDomains-*`/`X-CloudflareDNS-*` 等の DNS・ドメイン・DDNS 印自称が未検査**~~ **(解消済み)** | P2 | GoDaddy/Namecheap/DNSimple 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_domain_marks` で検出、`domain_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 名簿印の自署を問え |
| D502 | ~~**`X-DreamHost-*`/`X-Bluehost-*`/`X-HostGator-*`/`X-SiteGround-*`/`X-A2Hosting-*`/`X-InMotion-*`/`X-Hostinger-*`/`X-HostPapa-*`/`X-GreenGeeks-*`/`X-NearlyFreeSpeech-*`/`X-Hostwinds-*`/`X-LiquidWeb-*`/`X-Nexcess-*`/`X-Flywheel-*`/`X-Cloudways-*`/`X-Pressable-*`/`X-Interserver-*`/`X-NameHero-*`/`X-Verpex-*`/`X-ChemiCloud-*`/`X-ScalaHosting-*`/`X-TMDHosting-*`/`X-AccuWeb-*`/`X-MilesWeb-*`/`X-BigRock-*`/`X-ResellerClub-*` 等のウェブホスティング印自称が未検査**~~ **(解消済み)** | P2 | DreamHost/Bluehost/HostGator 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_webhost_marks` で検出、`webhost_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 宿印の自署を問え |
| D503 | ~~**`X-Proton-*`/`X-ProtonMail-*`/`X-Tutanota-*`/`X-Tuta-*`/`X-Runbox-*`/`X-Posteo-*`/`X-Migadu-*`/`X-Purelymail-*`/`X-Fastmail-*`/`X-Hushmail-*`/`X-Countermail-*`/`X-Mailfence-*`/`X-StartMail-*`/`X-Disroot-*`/`X-Systemli-*`/`X-Autistici-*`/`X-Riseup-*`/`X-Pobox-*`/`X-Hey-*`/`X-Cock-*`/`X-Lavabit-*` 等のプライバシーメール印自称が未検査**~~ **(解消済み)** | P2 | Proton/Tutanota/Fastmail 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_mailprivacy_marks` で検出、`mailprivacy_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 秘匿印の自署を問え |
| D504 | ~~**`X-Semaphore-*`/`X-Drone-*`/`X-Woodpecker-*`/`X-Concourse-*`/`X-GoCD-*`/`X-Bamboo-*`/`X-AppVeyor-*`/`X-AzurePipelines-*`/`X-AzureDevOps-*`/`X-Bitbucket-Pipelines-*`/`X-Bitrise-*`/`X-Codemagic-*`/`X-fastlane-*`/`X-Gradle-*`/`X-Maven-*`/`X-sbt-*`/`X-CMake-*`/`X-Bazel-*`/`X-Buck-*`/`X-Pants-*`/`X-Nx-*`/`X-Turborepo-*`/`X-Lerna-*`/`X-Rush-*`/`X-esbuild-*`/`X-SWC-*`/`X-Vite-*`/`X-Rollup-*`/`X-Webpack-*`/`X-Parcel-*`/`X-Snowpack-*`/`X-Rome-*`/`X-Biome-*`/`X-OXC-*`/`X-dprint-*`/`X-Prettier-*`/`X-ESLint-*`/`X-Stylelint-*` 等の CI/CD・ビルド・バンドラ印自称が未検査**~~ **(解消済み)** | P2 | Drone/Concourse/Bazel 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_ci_marks` で検出、`ci_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 構築印の自署を問え |
| D505 | ~~**`X-CodeQL-*`/`X-Codacy-*`/`X-CodeClimate-*`/`X-DeepSource-*`/`X-Coverity-*`/`X-Fortify-*`/`X-Mend-*`/`X-WhiteSource-*`/`X-Dependabot-*`/`X-Renovate-*`/`X-Trivy-*`/`X-Grype-*`/`X-Syft-*`/`X-Clair-*`/`X-Twistlock-*`/`X-Prisma-*`/`X-Wiz-*`/`X-Orca-*`/`X-Lacework-*`/`X-Sysdig-*`/`X-Falco-*`/`X-Semgrep-*` 等のコード品質・依存・コンテナセキュリティ印自称が未検査**~~ **(解消済み)** | P2 | CodeQL/Dependabot/Trivy 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_codequality_marks` で検出、`codequality_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 検査印の自署を問え |
| D506 | ~~**`X-npmjs-*`/`X-PyPI-*`/`X-RubyGems-*`/`X-NuGet-*`/`X-Packagist-*`/`X-Homebrew-*`/`X-Chocolatey-*`/`X-Scoop-*`/`X-winget-*`/`X-Flatpak-*`/`X-Snapcraft-*`/`X-AppImage-*`/`X-Nixpkgs-*`/`X-Conda-*`/`X-Anaconda-*`/`X-Docker-Hub-*`/`X-DockerHub-*`/`X-Quay-*`/`X-GHCR-*`/`X-Harbor-*`/`X-Nexus-*`/`X-Verdaccio-*`/`X-Yarn-*`/`X-pnpm-*`/`X-Composer-*`/`X-Poetry-*`/`X-Pipenv-*`/`X-CocoaPods-*`/`X-Carthage-*`/`X-SPM-*`/`X-pub-*`/`X-Hex-*`/`X-CPAN-*`/`X-CRAN-*`/`X-Clojars-*`/`X-vcpkg-*`/`X-Conan-*` 等のパッケージ・レジストリ印自称が未検査**~~ **(解消済み)** | P2 | npm/PyPI/Docker Hub 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_package_marks` で検出、`package_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 庫印の自署を問え |
| D507 | ~~**`X-Logseq-*`/`X-Foam-*`/`X-Dendron-*`/`X-Trilium-*`/`X-Joplin-*`/`X-Simplenote-*`/`X-StandardNotes-*`/`X-Bear-*`/`X-Ulysses-*`/`X-iAWriter-*`/`X-Inkdrop-*`/`X-Zettlr-*`/`X-MarkText-*`/`X-Typora-*`/`X-BoostNote-*`/`X-HackMD-*`/`X-HedgeDoc-*`/`X-CodiMD-*`/`X-Etherpad-*`/`X-CryptPad-*`/`X-SiYuan-*`/`X-Anytype-*`/`X-Capacities-*`/`X-Tana-*`/`X-RemNote-*`/`X-Amplenote-*`/`X-Notejoy-*`/`X-Notability-*`/`X-GoodNotes-*`/`X-Squid-*`/`X-Nebo-*`/`X-Flexcil-*`/`X-Scapple-*`/`X-Freeplane-*`/`X-FreeMind-*`/`X-TiddlyWiki-*`/`X-Mem-*`/`X-Supernotes-*`/`X-Quip-*`/`X-Paper-*`/`X-Slab-*`/`X-Slite-*`/`X-Nuclino-*`/`X-Outline-*`/`X-BookStack-*`/`X-DokuWiki-*`/`X-Craft-*` 等のノート・執筆・PKM 印自称が未検査**~~ **(解消済み)** | P2 | Joplin/Logseq/HackMD 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_notes_marks` で検出、`notes_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 筆記印の自署を問え |
| D508 | ~~**`X-FigJam-*`/`X-Excalidraw-*`/`X-tldraw-*`/`X-Diagrams-*`/`X-Visio-*`/`X-Gliffy-*`/`X-MindMeister-*`/`X-XMind-*`/`X-MindNode-*`/`X-Mindomo-*`/`X-Coggle-*`/`X-MindMup-*`/`X-Bubbl-*`/`X-Stormboard-*`/`X-Ayoa-*`/`X-Creately-*`/`X-Milanote-*`/`X-Conceptboard-*`/`X-Padlet-*`/`X-Jamboard-*`/`X-Ziteboard-*`/`X-Awesome-Table-*` 等の図解・ホワイトボード・マインドマップ印自称が未検査**~~ **(解消済み)** | P2 | Excalidraw/Visio/MindMeister 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_diagram_marks` で検出、`diagram_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 図印の自署を問え |
| D509 | ~~**`X-SmartSuite-*`/`X-Baserow-*`/`X-NocoDB-*`/`X-AppSheet-*`/`X-Retool-*`/`X-Budibase-*`/`X-Appsmith-*`/`X-ToolJet-*`/`X-Zenkit-*`/`X-Fibery-*`/`X-Softr-*`/`X-Stacker-*`/`X-Glide-*`/`X-Adalo-*`/`X-Thunkable-*`/`X-Bubble-*`/`X-DrapCode-*`/`X-WeWeb-*`/`X-Xano-*`/`X-Supabase-*`/`X-Appwrite-*`/`X-PocketBase-*`/`X-Directus-*`/`X-Strapi-*`/`X-Keystone-*`/`X-Sanity-*`/`X-Contentful-*`/`X-Prismic-*`/`X-Storyblok-*`/`X-DatoCMS-*`/`X-Hygraph-*`/`X-TinaCMS-*`/`X-Decap-*`/`X-Forestry-*` 等のローコード・社内ツール・ヘッドレス CMS 印自称が未検査**~~ **(解消済み)** | P2 | Retool/Supabase/Strapi 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_lowcode_marks` で検出、`lowcode_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 内印の自署を問え |
| D510 | ~~**`X-OpenAI-*`/`X-Anthropic-*`/`X-Cohere-*`/`X-HuggingFace-*`/`X-Replicate-*`/`X-TogetherAI-*`/`X-Mistral-*`/`X-Perplexity-*`/`X-Groq-*`/`X-DeepSeek-*`/`X-OpenRouter-*`/`X-LangChain-*`/`X-Pinecone-*`/`X-Weaviate-*`/`X-Qdrant-*`/`X-Milvus-*`/`X-Chroma-*`/`X-Ollama-*`/`X-ElevenLabs-*`/`X-Runway-*`/`X-StabilityAI-*`/`X-Midjourney-*`/`X-CharacterAI-*`/`X-Jasper-*`/`X-CopyAI-*`/`X-WriteSonic-*`/`X-Synthesia-*`/`X-HeyGen-*`/`X-Descript-*`/`X-OtterAI-*`/`X-Fireflies-*`/`X-Grain-*`/`X-ReadAI-*`/`X-Gong-*`/`X-Chorus-*`/`X-Clari-*`/`X-PeopleAI-*`/`X-vLLM-*`/`X-LlamaIndex-*`/`X-Haystack-*`/`X-SemanticKernel-*`/`X-AutoGen-*`/`X-CrewAI-*` 等の AI・LLM・音声合成・会話インテリジェンス印自称が未検査**~~ **(解消済み)** | P2 | OpenAI/Anthropic/Cohere 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_ai_marks` で検出、`ai_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 智印の自署を問え |
| D511 | ~~**`X-Docomo-*`/`X-KDDI-*`/`X-SoftBank-*`/`X-AUOne-*`/`X-UQWiMAX-*`/`X-RakutenMobile-*`/`X-IIJmio-*`/`X-SoNet-*`/`X-JCOM-*`/`X-Plala-*`/`X-Verizon-*`/`X-ATT-*`/`X-TMobile-*`/`X-Sprint-*`/`X-Vodafone-*`/`X-O2-*`/`X-EE-*`/`X-Three-*`/`X-BT-*`/`X-SkyBroadband-*`/`X-Telstra-*`/`X-Optus-*`/`X-Rogers-*`/`X-Bell-*`/`X-Telus-*`/`X-Shaw-*`/`X-OrangeMobile-*`/`X-Movistar-*`/`X-Telefonica-*`/`X-Telenor-*`/`X-TeliaSonera-*`/`X-SwisscomMobile-*`/`X-TIM-*`/`X-WindTre-*`/`X-Bouygues-*`/`X-SFR-*`/`X-FreeMobile-*` 等の通信キャリア・MVNO 印自称が未検査**~~ **(解消済み)** | P2 | docomo/KDDI/SoftBank/Verizon 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_telecom_marks` で検出、`telecom_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 線印の自署を問え |
| D512 | ~~**`X-Chrome-*`/`X-Firefox-*`/`X-Brave-*`/`X-Opera-*`/`X-Vivaldi-*`/`X-Safari-*`/`X-Edge-*`/`X-TorBrowser-*`/`X-Waterfox-*`/`X-LibreWolf-*`/`X-DuckDuckGo-*`/`X-Startpage-*`/`X-Ecosia-*`/`X-Qwant-*`/`X-Kagi-*`/`X-Neeva-*`/`X-Mojeek-*`/`X-BraveSearch-*`/`X-Iron-*`/`X-Midori-*`/`X-Falkon-*`/`X-Qutebrowser-*`/`X-NetSurf-*`/`X-Lynx-*`/`X-PaleMoon-*`/`X-SeaMonkey-*`/`X-Maxthon-*`/`X-UCBrowser-*`/`X-SamsungInternet-*`/`X-HuaweiBrowser-*`/`X-MiBrowser-*` 等のブラウザ・検索エンジン印自称が未検査**~~ **(解消済み)** | P2 | Chrome/Firefox/DuckDuckGo 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_browser_marks` で検出、`browser_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 覧印の自署を問え |
| D513 | ~~**`X-ANA-*`/`X-JAL-*`/`X-United-*`/`X-Delta-*`/`X-AmericanAir-*`/`X-Southwest-*`/`X-Emirates-*`/`X-QatarAirways-*`/`X-Lufthansa-*`/`X-BritishAirways-*`/`X-AirFrance-*`/`X-KLM-*`/`X-SingaporeAir-*`/`X-Cathay-*`/`X-Qantas-*`/`X-Jetstar-*`/`X-Peach-*`/`X-Spring-*`/`X-Ryanair-*`/`X-EasyJet-*`/`X-Norwegian-*`/`X-TurkishAirlines-*`/`X-AirCanada-*`/`X-AlaskaAir-*`/`X-Frontier-*`/`X-SpiritAirlines-*`/`X-ANA-Mileage-*`/`X-JAL-Mileage-*`/`X-Skymark-*`/`X-PeachAviation-*` 等の航空・マイレージ印自称が未検査**~~ **(解消済み)** | P2 | ANA/JAL/United 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_airline_marks` で検出、`airline_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 空印の自署を問え |
| D514 | ~~**`X-Chase-*`/`X-BankOfAmerica-*`/`X-WellsFargo-*`/`X-Citi-*`/`X-Barclays-*`/`X-HSBC-*`/`X-MUFG-*`/`X-SMBC-*`/`X-Mizuho-*`/`X-Resona-*`/`X-JPBank-*`/`X-SBI-*`/`X-GoldmanSachs-*`/`X-MorganStanley-*`/`X-DeutscheBank-*`/`X-CreditAgricole-*`/`X-BNP-*`/`X-SocieteGenerale-*`/`X-ING-*`/`X-Santander-*`/`X-BBVA-*`/`X-USBank-*`/`X-PNC-*`/`X-CapitalOne-*`/`X-TD-*`/`X-RBC-*`/`X-Scotiabank-*`/`X-NAB-*`/`X-CommBank-*`/`X-Westpac-*`/`X-ANZ-*`/`X-MitsubishiUFJ-*`/`X-SevenBank-*`/`X-RakutenBank-*`/`X-SonyBank-*`/`X-PayPayBank-*`/`X-AeonBank-*`/`X-AuJibun-*` 等の伝統銀行・証券印自称が未検査**~~ **(解消済み)** | P2 | Chase/MUFG/SMBC 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_bank_marks` で検出、`bank_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 金印の自署を問え |
| D515 | ~~**`X-MongoDB-*`/`X-Redis-*`/`X-PlanetScale-*`/`X-Neon-*`/`X-Turso-*`/`X-Fauna-*`/`X-CockroachDB-*`/`X-Cassandra-*`/`X-ScyllaDB-*`/`X-ClickHouse-*`/`X-Snowflake-*`/`X-Databricks-*`/`X-BigQuery-*`/`X-Redshift-*`/`X-MotherDuck-*`/`X-DuckDB-*`/`X-SQLite-*`/`X-CouchDB-*`/`X-Firebase-*`/`X-SurrealDB-*`/`X-EdgeDB-*`/`X-Tigris-*`/`X-Xata-*`/`X-Upstash-*`/`X-KeyDB-*`/`X-Dragonfly-*`/`X-Valkey-*`/`X-TiDB-*`/`X-Cockroach-*`/`X-InfluxData-*` 等のデータベース・データウェアハウス印自称が未検査**~~ **(解消済み)** | P2 | MongoDB/Redis/Snowflake 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_database_marks` で検出、`database_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 庫印の自署を問え |
| D516 | ~~**`X-Netflix-*`/`X-Hulu-*`/`X-DisneyPlus-*`/`X-HBOMax-*`/`X-Max-*`/`X-ParamountPlus-*`/`X-Peacock-*`/`X-PrimeVideo-*`/`X-DAZN-*`/`X-UNEXT-*`/`X-Abema-*`/`X-TVer-*`/`X-Crunchyroll-*`/`X-Funimation-*`/`X-Viki-*`/`X-iQiyi-*`/`X-WeTV-*`/`X-DiscoveryPlus-*`/`X-AppleTVPlus-*`/`X-Roku-*`/`X-SlingTV-*`/`X-FuboTV-*`/`X-PlutoTV-*`/`X-Tubi-*`/`X-RakutenTV-*`/`X-Lemino-*`/`X-Mubi-*`/`X-BritBox-*`/`X-ITVX-*`/`X-Channel4-*`/`X-My5-*`/`X-SBSOnDemand-*`/`X-Kayo-*`/`X-Stan-*`/`X-Binge-*`/`X-Foxtel-*` 等の動画配信・OTT 印自称が未検査**~~ **(解消済み)** | P2 | Netflix/Hulu/Disney+ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_streaming_marks` で検出、`streaming_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 映印の自署を問え |
| D517 | ~~**`X-1Password-*`/`X-Bitwarden-*`/`X-LastPass-*`/`X-Dashlane-*`/`X-Keeper-*`/`X-NordVPN-*`/`X-ExpressVPN-*`/`X-Mullvad-*`/`X-Surfshark-*`/`X-CyberGhost-*`/`X-Windscribe-*`/`X-TunnelBear-*`/`X-Tailscale-*`/`X-ZeroTier-*`/`X-CloudflareWARP-*`/`X-PIA-*`/`X-ProtonVPN-*`/`X-Backblaze-*`/`X-Carbonite-*`/`X-CrashPlan-*`/`X-Acronis-*`/`X-Veeam-*`/`X-iDrive-*`/`X-Duplicati-*`/`X-restic-*`/`X-Rclone-*`/`X-ArqBackup-*`/`X-Enpass-*`/`X-RoboForm-*`/`X-StickyPassword-*`/`X-LogMeOnce-*`/`X-Passbolt-*`/`X-Strongbox-*`/`X-SafeInCloud-*` 等のパスワード管理・VPN・バックアップ印自称が未検査**~~ **(解消済み)** | P2 | 1Password/Bitwarden/NordVPN 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_consumer_security_marks` で検出、`consumer_security_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 鑰印の自署を問え |
| D518 | ~~**`X-IRS-*`/`X-NTA-*`/`X-eLTAX-*`/`X-MyNaportal-*`/`X-GovUK-*`/`X-GovDelivery-*`/`X-SSA-*`/`X-Medicare-*`/`X-HealthCareGov-*`/`X-DMV-*`/`X-TurboTax-*`/`X-HRBlock-*`/`X-TaxAct-*`/`X-FreeTaxUSA-*`/`X-eTax-*`/`X-Kokuzeicho-*`/`X-ePost-*`/`X-SydneyWater-*`/`X-Energex-*`/`X-OriginEnergy-*`/`X-AGL-*`/`X-WaterCorp-*`/`X-USAGov-*`/`X-GovInfo-*`/`X-Grants-*`/`X-FEMA-*`/`X-CBSA-*`/`X-CRA-*`/`X-HMRC-*`/`X-DWP-*`/`X-NHS-*`/`X-Centrelink-*`/`X-myGov-*`/`X-ATO-*`/`X-ServiceNSW-*`/`X-ICBC-*` 等の政府・税務・公共機関印自称が未検査**~~ **(解消済み)** | P2 | IRS/NTA/GOV.UK 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_government_marks` で検出、`government_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 官印の自署を問え |
| D519 | ~~**`X-StateFarm-*`/`X-Geico-*`/`X-Progressive-*`/`X-Allstate-*`/`X-AXA-*`/`X-Allianz-*`/`X-Zurich-*`/`X-AIG-*`/`X-MetLife-*`/`X-Prudential-*`/`X-Aflac-*`/`X-LibertyMutual-*`/`X-Travelers-*`/`X-Nationwide-*`/`X-Chubb-*`/`X-TokioMarine-*`/`X-Sompo-*`/`X-MSAD-*`/`X-DaiichiLife-*`/`X-NipponLife-*`/`X-MeijiYasuda-*`/`X-T&D-*`/`X-Manulife-*`/`X-SunLife-*`/`X-Aviva-*`/`X-Generali-*`/`X-Lemonade-*`/`X-OscarHealth-*`/`X-Academy-*`/`X-Everest-*`/`X-ArchCapital-*`/`X-RenaissanceRe-*`/`X-Hanover-*`/`X-CNA-*`/`X-Markel-*`/`X-Beazley-*`/`X-Hiscox-*`/`X-TokioKiln-*` 等の保険会社印自称が未検査**~~ **(解消済み)** | P2 | GEICO/AXA/東京海上 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_insurance_marks` で検出、`insurance_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 保印の自署を問え |
| D520 | ~~**`X-PGE-*`/`X-ConEd-*`/`X-DukeEnergy-*`/`X-Dominion-*`/`X-NationalGrid-*`/`X-EON-*`/`X-EDF-*`/`X-Enel-*`/`X-Iberdrola-*`/`X-TEPCO-*`/`X-Kanden-*`/`X-ChubuElectric-*`/`X-TokyoGas-*`/`X-OsakaGas-*`/`X-Veolia-*`/`X-Suez-*`/`X-SouthernCompany-*`/`X-Exelon-*`/`X-NextEra-*`/`X-Ameren-*`/`X-XcelEnergy-*`/`X-PSEG-*`/`X-HokkaidoElectric-*`/`X-TohokuElectric-*`/`X-HokurikuElectric-*`/`X-ChugokuElectric-*`/`X-ShikokuElectric-*`/`X-KyushuElectric-*`/`X-OkinawaElectric-*`/`X-SaibuGas-*`/`X-HiroshimaGas-*` 等の電力・ガス・水道等の公益事業印自称が未検査**~~ **(解消済み)** | P2 | PG&E/東京電力/東京ガス 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_utility_marks` で検出、`utility_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 灯印の自署を問え |
| D521 | ~~**`X-Hertz-*`/`X-Avis-*`/`X-Enterprise-*`/`X-Turo-*`/`X-Getaround-*`/`X-TimesCar-*`/`X-OrixRental-*`/`X-ToyotaRental-*`/`X-NissanRental-*`/`X-Toyota-*`/`X-Honda-*`/`X-Nissan-*`/`X-Ford-*`/`X-GM-*`/`X-Volkswagen-*`/`X-BMW-*`/`X-Mercedes-*`/`X-Audi-*`/`X-Porsche-*`/`X-Hyundai-*`/`X-Kia-*`/`X-Volvo-*`/`X-Tesla-*`/`X-Subaru-*`/`X-Mazda-*`/`X-MitsubishiMotors-*`/`X-Suzuki-*`/`X-Daihatsu-*`/`X-Lexus-*`/`X-Rivian-*`/`X-BYD-*`/`X-Polaris-*`/`X-Isuzu-*`/`X-Hino-*`/`X-Fuso-*`/`X-UDTrucks-*`/`X-MINI-*`/`X-Jaguar-*`/`X-LandRover-*`/`X-VolvoCars-*`/`X-Stellantis-*` 等の自動車メーカー・レンタカー・カーシェア印自称が未検査**~~ **(解消済み)** | P2 | Toyota/Honda/Hertz 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_automotive_marks` で検出、`automotive_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 車印の自署を問え |
| D522 | ~~**`X-JREast-*`/`X-JRWest-*`/`X-JRCentral-*`/`X-JRKyushu-*`/`X-JRHokkaido-*`/`X-Tokyu-*`/`X-Odakyu-*`/`X-Keikyu-*`/`X-Keio-*`/`X-Seibu-*`/`X-Tobu-*`/`X-Hankyu-*`/`X-Hanshin-*`/`X-Kintetsu-*`/`X-Nankai-*`/`X-Nishitetsu-*`/`X-TokyoMetro-*`/`X-Amtrak-*`/`X-DeutscheBahn-*`/`X-SNCF-*`/`X-Trenitalia-*`/`X-Eurostar-*`/`X-Thalys-*`/`X-NSInternational-*`/`X-SBB-*`/`X-Renfe-*`/`X-IRCTC-*`/`X-ViaRail-*`/`X-KMB-*`/`X-MTR-*`/`X-TOEI-*`/`X-OsakaMetro-*`/`X-KyotoSubway-*`/`X-YokohamaSubway-*`/`X-SapporoSubway-*`/`X-SendaiSubway-*`/`X-NagoyaSubway-*` 等の鉄道・公共交通印自称が未検査**~~ **(解消済み)** | P2 | JR東日本/東急/Amtrak 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_rail_marks` で検出、`rail_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 軌印の自署を問え |
| D523 | ~~**`X-Clio-*`/`X-LegalZoom-*`/`X-RocketLawyer-*`/`X-Westlaw-*`/`X-PACER-*`/`X-CourtListener-*`/`X-ThomsonReuters-*`/`X-CaseText-*`/`X-LinkSquares-*`/`X-LegalServer-*`/`X-Filevine-*`/`X-MyCase-*`/`X-PracticePanther-*`/`X-Smokeball-*`/`X-CosmoLex-*`/`X-ZolaSuite-*`/`X-CareT-*`/`X-AbacusLaw-*`/`X-Actionstep-*`/`X-Centerbase-*`/`X-Litify-*`/`X-NeotaLogic-*`/`X-HotDocs-*`/`X-ContractPodAi-*`/`X-Relativity-*`/`X-Everlaw-*`/`X-Logikcull-*`/`X-Disco-*`/`X-Reveal-*`/`X-Exterro-*`/`X-Nuix-*` 等の法務・法曹実務印自称が未検査**~~ **(解消済み)** | P2 | Clio/LegalZoom/Westlaw 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_legal_marks` で検出、`legal_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 法印の自署を問え |
| D524 | ~~**`X-Tinder-*`/`X-Bumble-*`/`X-Hinge-*`/`X-Match-*`/`X-OkCupid-*`/`X-Grindr-*`/`X-Pairs-*`/`X-Omiai-*`/`X-Tapple-*`/`X-With-*`/`X-Happn-*`/`X-CoffeeMeetsBagel-*`/`X-Zoosk-*`/`X-eHarmony-*`/`X-Badoo-*`/`X-Tantan-*`/`X-Momo-*`/`X-Paktor-*`/`X-TheLeague-*`/`X-Raya-*`/`X-Feeld-*`/`X-HER-*`/`X-Thursday-*`/`X-Snack-*` 等の出会い系・マッチングアプリ印自称が未検査**~~ **(解消済み)** | P2 | Tinder/Bumble/Pairs 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_dating_marks` で検出、`dating_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 遇印の自署を問え |
| D525 | ~~**`X-Kroger-*`/`X-Tesco-*`/`X-Sainsbury-*`/`X-ASDA-*`/`X-Morrisons-*`/`X-Aldi-*`/`X-Lidl-*`/`X-AEON-*`/`X-SevenI-*`/`X-FamilyMart-*`/`X-Lawson-*`/`X-Ministop-*`/`X-Woolworths-*`/`X-Coles-*`/`X-Safeway-*`/`X-Publix-*`/`X-Wegmans-*`/`X-TraderJoes-*`/`X-WholeFoods-*`/`X-Sprouts-*`/`X-Yamada-*`/`X-BicCamera-*`/`X-Yodobashi-*`/`X-Joshin-*`/`X-Kojima-*`/`X-Edion-*`/`X-MediaMarkt-*`/`X-Saturn-*`/`X-Elkjop-*`/`X-Gigantti-*`/`X-Uniqlo-*`/`X-GU-*`/`X-Shimamura-*`/`X-Workman-*`/`X-AOKI-*`/`X-Aoyama-*`/`X-Macys-*`/`X-Nordstrom-*`/`X-Bloomingdales-*`/`X-Kohls-*`/`X-JCPenney-*`/`X-Dillards-*` 等の食料品・日用品・コンビニ・家電・アパレル・百貨店印自称が未検査**~~ **(解消済み)** | P2 | Kroger/Tesco/イオン 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_grocery_marks` で検出、`grocery_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 商印の自署を問え |
| D526 | ~~**`X-IKEA-*`/`X-Wayfair-*`/`X-Houzz-*`/`X-PotteryBarn-*`/`X-WestElm-*`/`X-CrateBarrel-*`/`X-CB2-*`/`X-RH-*`/`X-HermanMiller-*`/`X-Steelcase-*`/`X-Vitra-*`/`X-Nitori-*`/`X-Muji-*`/`X-Francfranc-*`/`X-Loft-*`/`X-TokyuHands-*`/`X-Donki-*`/`X-MegaDonki-*`/`X-Cainz-*`/`X-Komeri-*`/`X-DCM-*`/`X-HomeDepot-*`/`X-Lowes-*`/`X-Menards-*`/`X-AceHardware-*`/`X-TractorSupply-*`/`X-FloorDecor-*`/`X-BuildDotCom-*`/`X-Rona-*`/`X-RenoDepot-*`/`X-HomeHardware-*`/`X-Bunnings-*`/`X-Mitre10-*`/`X-Masters-*` 等の家具・ホームセンター・インテリア印自称が未検査**~~ **(解消済み)** | P2 | IKEA/Wayfair/ニトリ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_furniture_marks` で検出、`furniture_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 具印の自署を問え |
| D527 | ~~**`X-Boots-*`/`X-Matsukiyo-*`/`X-Welcia-*`/`X-SugiDrug-*`/`X-Tsuruha-*`/`X-Cosmos-*`/`X-Cocokara-*`/`X-Shoppers-*`/`X-Rexall-*`/`X-ChemistWarehouse-*`/`X-DuaneReade-*`/`X-RiteAid-*`/`X-Mannings-*`/`X-Watsons-*`/`X-Guardian-*`/`X-Sundrug-*`/`X-DaikokuDrug-*`/`X-Kirindo-*`/`X-Tomods-*`/`X-Sephora-*`/`X-Ulta-*`/`X-LOccitane-*`/`X-TheBodyShop-*`/`X-Lush-*`/`X-BathBodyWorks-*`/`X-VictoriasSecret-*`/`X-iHerb-*`/`X-GNC-*`/`X-VitaminShoppe-*`/`X-HollandBarrett-*` 等のドラッグストア・調剤・化粧品印自称が未検査**~~ **(解消済み)** | P2 | Boots/マツキヨ/Sephora 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_drugstore_marks` で検出、`drugstore_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 薬印の自署を問え |
| D528 | ~~**`X-McDonalds-*`/`X-Starbucks-*`/`X-Dominos-*`/`X-KFC-*`/`X-Subway-*`/`X-BurgerKing-*`/`X-PizzaHut-*`/`X-Wendys-*`/`X-Chipotle-*`/`X-TacoBell-*`/`X-Dunkin-*`/`X-TimHortons-*`/`X-ChickFilA-*`/`X-PandaExpress-*`/`X-MosBurger-*`/`X-Sukiya-*`/`X-Yoshinoya-*`/`X-Matsuya-*`/`X-Saizeriya-*`/`X-Dennys-*`/`X-KuraSushi-*`/`X-Sushiro-*`/`X-HamaSushi-*`/`X-KappaSushi-*`/`X-Torikizoku-*`/`X-Skylark-*`/`X-Cocos-*`/`X-Jonathans-*`/`X-Bamiyan-*`/`X-RoyalHost-*`/`X-OliveGarden-*`/`X-CrackerBarrel-*`/`X-CheesecakeFactory-*`/`X-Nandos-*`/`X-Wagamama-*`/`X-Zizzi-*`/`X-Wetherspoons-*`/`X-Greggs-*`/`X-PretAManger-*` 等のファストフード・飲食チェーン印自称が未検査**~~ **(解消済み)** | P2 | マクドナルド/Starbucks/スシロー 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_restaurant_marks` で検出、`restaurant_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 食印の自署を問え |
| D529 | ~~**`X-Nike-*`/`X-Adidas-*`/`X-Puma-*`/`X-UnderArmour-*`/`X-Decathlon-*`/`X-NewBalance-*`/`X-ASICS-*`/`X-Mizuno-*`/`X-OnRunning-*`/`X-HOKA-*`/`X-Salomon-*`/`X-TheNorthFace-*`/`X-Patagonia-*`/`X-Columbia-*`/`X-Arcteryx-*`/`X-Montbell-*`/`X-REI-*`/`X-BassPro-*`/`X-Cabelas-*`/`X-Dicks-*`/`X-Fanatics-*`/`X-Xebio-*`/`X-Himaraya-*`/`X-Alpen-*`/`X-Wilson-*`/`X-Yonex-*`/`X-Babolat-*`/`X-Callaway-*`/`X-TaylorMade-*`/`X-Ping-*`/`X-Titleist-*`/`X-Fila-*`/`X-Lotto-*`/`X-Umbro-*`/`X-Diadora-*` 等のスポーツ・アウトドアブランド印自称が未検査**~~ **(解消済み)** | P2 | Nike/adidas/mont-bell 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_sports_marks` で検出、`sports_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 武具印の自署を問え |
| D530 | ~~**`X-Fitbit-*`/`X-Garmin-*`/`X-Polar-*`/`X-Suunto-*`/`X-Coros-*`/`X-Whoop-*`/`X-Oura-*`/`X-Strava-*`/`X-Peloton-*`/`X-Zwift-*`/`X-MyFitnessPal-*`/`X-Noom-*`/`X-Freeletics-*`/`X-Runkeeper-*`/`X-MapMyRun-*`/`X-Komoot-*`/`X-AllTrails-*`/`X-Calm-*`/`X-Headspace-*`/`X-BetterSleep-*`/`X-Bodybuilding-*`/`X-NikeTraining-*`/`X-AdidasRunning-*`/`X-Fiit-*`/`X-Anytime-*`/`X-GoldGym-*`/`X-Tipness-*`/`X-Renaissance-*`/`X-KonamiSports-*`/`X-CentralSports-*`/`X-Major4-*`/`X-LAVA-*`/`X-Curves-*` 等のフィットネス・ウェアラブル・ジム印自称が未検査**~~ **(解消済み)** | P2 | Fitbit/Garmin/Peloton/ゴールドジム 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_fitness_marks` で検出、`fitness_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 健印の自署を問え |
| D531 | ~~**`X-Shiseido-*`/`X-Kose-*`/`X-Pola-*`/`X-Fancl-*`/`X-DHC-*`/`X-Orbis-*`/`X-EsteeLauder-*`/`X-Lancome-*`/`X-Kiehls-*`/`X-Clinique-*`/`X-Revlon-*`/`X-MaryKay-*`/`X-Avon-*`/`X-Amway-*`/`X-NuSkin-*`/`X-Herbalife-*`/`X-Tupperware-*`/`X-MAC-*`/`X-NARS-*`/`X-ShuUemura-*`/`X-THREE-*`/`X-RMK-*`/`X-SUQQU-*`/`X-CPB-*`/`X-Decorte-*`/`X-Albion-*`/`X-Covermark-*`/`X-Kanebo-*`/`X-Sofina-*`/`X-Biore-*`/`X-Curel-*`/`X-Freeplus-*`/`X-Minon-*`/`X-HadaLabo-*`/`X-MelanoCC-*`/`X-ROHTO-*`/`X-Sante-*`/`X-Garnier-*`/`X-LOreal-*`/`X-Nivea-*`/`X-Neutrogena-*`/`X-CeraVe-*`/`X-Aveeno-*`/`X-Vaseline-*` 等の化粧品・スキンケア・MLM 美容印自称が未検査**~~ **(解消済み)** | P2 | 資生堂/DHC/Amway 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_beauty_marks` で検出、`beauty_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 美印の自署を問え |
| D532 | ~~**`X-Kumon-*`/`X-Benesse-*`/`X-Gakken-*`/`X-Shinkenzemi-*`/`X-Zkai-*`/`X-Toshin-*`/`X-Sundai-*`/`X-Kawaijuku-*`/`X-Meiko-*`/`X-Nichii-*`/`X-Gaba-*`/`X-AeonECC-*`/`X-ECC-*`/`X-NovaKids-*`/`X-Berlitz-*`/`X-Rosetta-*`/`X-Babbel-*`/`X-iTalki-*`/`X-Preply-*`/`X-Cambly-*`/`X-VIPKid-*`/`X-RareJob-*`/`X-NativeCamp-*`/`X-DMMeikaiwa-*`/`X-Prodigy-*`/`X-TypingClub-*`/`X-IXL-*`/`X-Khan-*`/`X-Sumdog-*`/`X-Smartick-*`/`X-EdClub-*`/`X-RazKids-*`/`X-ReadingEggs-*` 等の塾・語学・子供教育印自称が未検査**~~ **(解消済み)** | P2 | くもん/ベネッセ/進研ゼミ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_cram_marks` で検出、`cram_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 学習印の自署を問え |
| D533 | ~~**`X-PG-*`/`X-Unilever-*`/`X-ColgatePalmolive-*`/`X-KimberlyClark-*`/`X-Reckitt-*`/`X-Henkel-*`/`X-Kao-*`/`X-Lion-*`/`X-Johnson-*`/`X-ScotchBrite-*`/`X-3M-*`/`X-Kobayashi-*`/`X-Earth-*`/`X-Estee-*`/`X-Daiso-*`/`X-Seria-*`/`X-CanDo-*`/`X-Watts-*`/`X-3Coins-*`/`X-NaturalKitchen-*`/`X-FlyingTiger-*`/`X-PetSmart-*`/`X-Petco-*`/`X-Chewy-*`/`X-Zooplus-*`/`X-Fressnapf-*`/`X-PetValu-*`/`X-AeonPet-*`/`X-KojimaPet-*`/`X-CainzPet-*` 等の日用品・消費財・100 円ショップ・ペット用品印自称が未検査**~~ **(解消済み)** | P2 | ダイソー/P&G/Chewy 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_fmcg_marks` で検出、`fmcg_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 日用品印の自署を問え |
| D534 | ~~**`X-Ticketmaster-*`/`X-LiveNation-*`/`X-StubHub-*`/`X-Viagogo-*`/`X-SeatGeek-*`/`X-TicketWeb-*`/`X-Eplus-*`/`X-LawsonTicket-*`/`X-CNPlayGuide-*`/`X-RakutenTicket-*`/`X-AXS-*`/`X-SeeTickets-*`/`X-TicketOne-*`/`X-Ticketek-*`/`X-Ticketcorner-*`/`X-Eventim-*`/`X-Dice-*`/`X-GigsAndTours-*`/`X-Skiddle-*`/`X-TicketSellers-*`/`X-Gigsberg-*`/`X-TickPick-*`/`X-VividSeats-*`/`X-TicketCity-*`/`X-TicketNetwork-*`/`X-HelloTickets-*`/`X-TicketSwap-*`/`X-Tixr-*`/`X-ShowClix-*`/`X-SeeTix-*`/`X-TicketFairy-*`/`X-CrowdTix-*` 等のチケット販売・プレイガイド印自称が未検査**~~ **(解消済み)** | P2 | Ticketmaster/イープラス/ローチケ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_ticket_marks` で検出、`ticket_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 券印の自署を問え |
| D535 | ~~**`X-Marriott-*`/`X-Hilton-*`/`X-Hyatt-*`/`X-IHG-*`/`X-Accor-*`/`X-Sheraton-*`/`X-Westin-*`/`X-RitzCarlton-*`/`X-FourSeasons-*`/`X-MandarinOriental-*`/`X-Peninsula-*`/`X-ShangriLa-*`/`X-InterContinental-*`/`X-HolidayInn-*`/`X-BestWestern-*`/`X-ChoiceHotels-*`/`X-Wyndham-*`/`X-Radisson-*`/`X-PremierInn-*`/`X-Travelodge-*`/`X-TokyuHotel-*`/`X-PrinceHotel-*`/`X-APAHotel-*`/`X-RouteInn-*`/`X-ToyokoInn-*`/`X-SuperHotel-*`/`X-DormyInn-*`/`X-ComfortInn-*`/`X-Jalan-*`/`X-RakutenTravel-*`/`X-Rurubu-*`/`X-TripAdvisor-*`/`X-CapsuleHotel-*`/`X-NineHours-*` 等のホテル・宿泊予約印自称が未検査**~~ **(解消済み)** | P2 | Marriott/Hilton/東横イン 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_hotel_marks` で検出、`hotel_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 宿印の自署を問え |
| D536 | ~~**`X-Disney-*`/`X-UniversalStudios-*`/`X-Legoland-*`/`X-Fujikyu-*`/`X-Toshimaen-*`/`X-Nagashima-*`/`X-USJ-*`/`X-JRA-*`/`X-BoatRace-*`/`X-Keirin-*`/`X-AutoRace-*`/`X-Pachinko-*`/`X-Dynam-*`/`X-Marukan-*`/`X-Nirasaki-*`/`X-TOHO-*`/`X-AeonCinema-*`/`X-109Cinemas-*`/`X-Shochiku-*`/`X-MOVIX-*`/`X-BigEcho-*`/`X-Shidax-*`/`X-JoySound-*`/`X-DAM-*`/`X-Round1-*`/`X-Gokurakuyu-*`/`X-RaikuSpa-*`/`X-Spadium-*`/`X-Ofuro-*`/`X-Tenpoyu-*`/`X-KenkoLand-*`/`X-Minatomachi-*` 等のテーマパーク・公営競技・映画館・カラオケ・温浴印自称が未検査**~~ **(解消済み)** | P2 | Disney/USJ/JRA 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_leisure_marks` で検出、`leisure_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 娯楽印の自署を問え |
| D537 | ~~**`X-Intel-*`/`X-AMD-*`/`X-NVIDIA-*`/`X-Qualcomm-*`/`X-Broadcom-*`/`X-Micron-*`/`X-TI-*`/`X-ST-*`/`X-NXP-*`/`X-Infineon-*`/`X-Renesas-*`/`X-Analog-*`/`X-Marvell-*`/`X-ARM-*`/`X-TSMC-*`/`X-GlobalFoundries-*`/`X-UMC-*`/`X-SMIC-*`/`X-MediaTek-*`/`X-Skyworks-*`/`X-Qorvo-*`/`X-Realtek-*`/`X-Winbond-*`/`X-Cypress-*`/`X-Microchip-*`/`X-onsemi-*`/`X-ROHM-*`/`X-Kioxia-*`/`X-WesternDigital-*`/`X-Seagate-*`/`X-SanDisk-*`/`X-Kingston-*`/`X-ADATA-*`/`X-Transcend-*`/`X-Crucial-*`/`X-SKHynix-*`/`X-Solidigm-*` 等の半導体・ストレージ印自称が未検査**~~ **(解消済み)** | P2 | Intel/NVIDIA/TSMC 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_semiconductor_marks` で検出、`semiconductor_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 半導体印の自署を問え |
| D538 | ~~**`X-Siemens-*`/`X-ABB-*`/`X-Schneider-*`/`X-Honeywell-*`/`X-Emerson-*`/`X-Rockwell-*`/`X-Yokogawa-*`/`X-Omron-*`/`X-Fanuc-*`/`X-Keyence-*`/`X-MitsubishiElectric-*`/`X-Okuma-*`/`X-Makino-*`/`X-DMGMori-*`/`X-Amada-*`/`X-Komatsu-*`/`X-Kubota-*`/`X-Caterpillar-*`/`X-JohnDeere-*`/`X-JCB-*`/`X-SANY-*`/`X-XCMG-*`/`X-Zoomlion-*`/`X-Doosan-*`/`X-Tadano-*`/`X-Kobelco-*`/`X-Sumitomo-*`/`X-IHI-*`/`X-Kawasaki-*`/`X-JFE-*`/`X-NipponSteel-*`/`X-POSCO-*` 等の産業機械・重工・建機印自称が未検査**~~ **(解消済み)** | P2 | Siemens/FANUC/コマツ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_industrial_marks` で検出、`industrial_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 産業印の自署を問え |
| D539 | ~~**`X-Dell-*`/`X-HP-*`/`X-Lenovo-*`/`X-Acer-*`/`X-ASUS-*`/`X-MSI-*`/`X-Gigabyte-*`/`X-AOC-*`/`X-BenQ-*`/`X-ViewSonic-*`/`X-LG-*`/`X-KonicaMinolta-*`/`X-RicohImaging-*`/`X-Lexmark-*`/`X-Xerox-*`/`X-OKI-*`/`X-UTAX-*`/`X-ToshibaTEC-*`/`X-Mutoh-*`/`X-RolandDG-*`/`X-Graphtec-*`/`X-Mimaki-*`/`X-Zebra-*`/`X-Cognex-*`/`X-FaroArm-*`/`X-HexagonMI-*`/`X-KeyenceMI-*` 等の PC・オフィス機器・印刷・計測印自称が未検査**~~ **(解消済み)** | P2 | Dell/Xerox/コニカミノルタ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_office_marks` で検出、`office_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 事務印の自署を問え |
| D540 | ~~**`X-Boeing-*`/`X-Airbus-*`/`X-Lockheed-*`/`X-Raytheon-*`/`X-Northrop-*`/`X-BAE-*`/`X-GeneralDynamics-*`/`X-L3Harris-*`/`X-Embraer-*`/`X-Bombardier-*`/`X-MitsubishiHeavy-*`/`X-KawasakiHeavy-*`/`X-GEAviation-*`/`X-PrattWhitney-*`/`X-Safran-*`/`X-Leonardo-*`/`X-Thales-*`/`X-Dassault-*`/`X-SpaceX-*`/`X-BlueOrigin-*`/`X-RocketLab-*`/`X-ULA-*`/`X-NASA-*`/`X-JAXA-*`/`X-Ball-*`/`X-Maxar-*`/`X-AerojetRocketdyne-*`/`X-SierraSpace-*`/`X-FireflyAerospace-*`/`X-RelativitySpace-*`/`X-Arianespace-*` 等の航空宇宙・防衛印自称が未検査**~~ **(解消済み)** | P2 | Boeing/SpaceX/JAXA 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_aerospace_marks` で検出、`aerospace_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 航印の自署を問え |
| D541 | ~~**`X-TomTom-*`/`X-HERE-*`/`X-Mapbox-*`/`X-GoogleMaps-*`/`X-OpenStreetMap-*`/`X-MapQuest-*`/`X-BingMaps-*`/`X-Navitime-*`/`X-Zenrin-*`/`X-Mapion-*`/`X-MapFan-*`/`X-Alpine-*`/`X-Kenwood-*`/`X-Clarion-*`/`X-Pioneer-*`/`X-JVC-*`/`X-Carrozzeria-*`/`X-Kicker-*`/`X-JLAudio-*`/`X-Focal-*`/`X-Audison-*`/`X-RockfordFosgate-*`/`X-MTX-*`/`X-HarmanKardon-*`/`X-JBL-*`/`X-Bose-*`/`X-Sonos-*`/`X-Denon-*`/`X-Marantz-*`/`X-Onkyo-*`/`X-TEAC-*` 等の地図・ナビ・カーオーディオ・ホームオーディオ印自称が未検査**~~ **(解消済み)** | P2 | TomTom/NAVITIME/Pioneer 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_navigation_marks` で検出、`navigation_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 図印の自署を問え |
| D542 | ~~**`X-Pfizer-*`/`X-Moderna-*`/`X-Novartis-*`/`X-Roche-*`/`X-AstraZeneca-*`/`X-GSK-*`/`X-Merck-*`/`X-EliLilly-*`/`X-Bayer-*`/`X-Sanofi-*`/`X-JNJ-*`/`X-BMS-*`/`X-Takeda-*`/`X-Astellas-*`/`X-DaiichiSankyo-*`/`X-Eisai-*`/`X-Otsuka-*`/`X-Chugai-*`/`X-Shionogi-*`/`X-Ono-*`/`X-KyowaKirin-*`/`X-MeijiSeika-*`/`X-Taisho-*`/`X-Hisamitsu-*`/`X-Teijin-*`/`X-AbbVie-*`/`X-Amgen-*`/`X-Gilead-*`/`X-Biogen-*`/`X-Regeneron-*`/`X-Vertex-*`/`X-CSL-*`/`X-Novo-*`/`X-BoehringerIngelheim-*` 等の製薬・バイオ印自称が未検査**~~ **(解消済み)** | P2 | Pfizer/武田/エーザイ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_pharma_marks` で検出、`pharma_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 薬印の自署を問え |
| D543 | ~~**`X-Shell-*`/`X-BP-*`/`X-Exxon-*`/`X-Chevron-*`/`X-TotalEnergies-*`/`X-Eni-*`/`X-Repsol-*`/`X-Equinor-*`/`X-ConocoPhillips-*`/`X-Petronas-*`/`X-ADNOC-*`/`X-SaudiAramco-*`/`X-QatarEnergy-*`/`X-Texaco-*`/`X-Mobil-*`/`X-Esso-*`/`X-Idemitsu-*`/`X-ENEOS-*`/`X-JERA-*`/`X-Schlumberger-*`/`X-Halliburton-*`/`X-BakerHughes-*`/`X-Vitol-*`/`X-Trafigura-*`/`X-Glencore-*`/`X-BHP-*`/`X-RioTinto-*`/`X-Vale-*`/`X-AngloAmerican-*`/`X-Freeport-*`/`X-JX-*`/`X-SumitomoMetal-*`/`X-MarubeniEnergy-*` 等の石油・鉱業・エネルギー資源印自称が未検査**~~ **(解消済み)** | P2 | Shell/ENEOS/Saudi Aramco 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_energy_marks` で検出、`energy_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 資印の自署を問え |
| D544 | ~~**`X-SiemensHealthineers-*`/`X-GEHealthcare-*`/`X-PhilipsHealthcare-*`/`X-Medtronic-*`/`X-Abbott-*`/`X-BostonScientific-*`/`X-Stryker-*`/`X-BD-*`/`X-Baxter-*`/`X-Fresenius-*`/`X-Terumo-*`/`X-Sysmex-*`/`X-NihonKohden-*`/`X-Shimadzu-*`/`X-CanonMedical-*`/`X-FujifilmHealthcare-*`/`X-Hoya-*`/`X-Pentax-*`/`X-KarlStorz-*`/`X-ZimmerBiomet-*`/`X-SmithNephew-*`/`X-Cook-*`/`X-Edwards-*`/`X-Intuitive-*`/`X-Dexcom-*`/`X-ResMed-*`/`X-Varian-*`/`X-Elekta-*`/`X-Bruker-*`/`X-PerkinElmer-*`/`X-ThermoFisher-*`/`X-Agilent-*`/`X-Waters-*`/`X-Danaher-*`/`X-OlympusMedical-*` 等の医療機器・ライフサイエンス印自称が未検査**~~ **(解消済み)** | P2 | Medtronic/テルモ/シスメックス 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_medtech_marks` で検出、`medtech_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 医印の自署を問え |
| D545 | ~~**`X-Maersk-*`/`X-MSC-*`/`X-CMACGM-*`/`X-COSCO-*`/`X-HapagLloyd-*`/`X-Evergreen-*`/`X-OOCL-*`/`X-YangMing-*`/`X-Zim-*`/`X-HMM-*`/`X-WanHai-*`/`X-PIL-*`/`X-Swire-*`/`X-MOL-*`/`X-NYK-*`/`X-KLine-*`/`X-UnionPacific-*`/`X-BNSF-*`/`X-CSX-*`/`X-NorfolkSouthern-*`/`X-CN-*`/`X-CPKCS-*`/`X-DBSchenker-*`/`X-KuehneNagel-*`/`X-DSV-*`/`X-CEVA-*`/`X-Expeditors-*`/`X-CHRobinson-*`/`X-Panalpina-*`/`X-Dachser-*`/`X-Geodis-*`/`X-Hellmann-*`/`X-Seino-*`/`X-Fukuyama-*`/`X-Tonami-*`/`X-Meitetsu-*`/`X-SBS-*` 等の海運・貨物鉄道・フォワーダ印自称が未検査**~~ **(解消済み)** | P2 | Maersk/日本郵船/DB Schenker 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_freight_marks` で検出、`freight_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 貨印の自署を問え |
| D546 | ~~**`X-Deloitte-*`/`X-PwC-*`/`X-EY-*`/`X-KPMG-*`/`X-McKinsey-*`/`X-BCG-*`/`X-Bain-*`/`X-Accenture-*`/`X-Capgemini-*`/`X-Cognizant-*`/`X-Infosys-*`/`X-TCS-*`/`X-Wipro-*`/`X-GrantThornton-*`/`X-BDO-*`/`X-RSM-*`/`X-Mazars-*`/`X-Crowe-*`/`X-BakerTilly-*`/`X-Protiviti-*`/`X-Mercer-*`/`X-WTW-*`/`X-MarshMcLennan-*`/`X-Gartner-*`/`X-Forrester-*`/`X-IDC-*`/`X-Moodys-*`/`X-Fitch-*`/`X-SPGlobal-*`/`X-RI-*`/`X-JCR-*`/`X-EisnerAmper-*`/`X-MossAdams-*` 等の監査・コンサル・格付印自称が未検査**~~ **(解消済み)** | P2 | Deloitte/KPMG/McKinsey 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_accounting_marks` で検出、`accounting_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 監印の自署を問え |
| D547 | ~~**`X-Bet365-*`/`X-WilliamHill-*`/`X-Flutter-*`/`X-Entain-*`/`X-Caesars-*`/`X-MGM-*`/`X-Wynn-*`/`X-Sands-*`/`X-PokerStars-*`/`X-DraftKings-*`/`X-FanDuel-*`/`X-888-*`/`X-Betfair-*`/`X-Betfred-*`/`X-Unibet-*`/`X-Bwin-*`/`X-Betway-*`/`X-Sportsbet-*`/`X-Pinnacle-*`/`X-Bodog-*`/`X-SBOBET-*`/`X-1xBet-*`/`X-Stake-*`/`X-Roobet-*`/`X-VeraJohn-*`/`X-Casitabi-*`/`X-Bons-*`/`X-toto-*`/`X-BIG-*`/`X-QueenCasino-*`/`X-LapinBet-*` 等の賭博・ブックメーカー・カジノ印自称が未検査**~~ **(解消済み)** | P2 | bet365/toto/ベラジョン 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_gambling_marks` で検出、`gambling_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 賭印の自署を問え |
| D548 | ~~**`X-SECOM-*`/`X-ALSOK-*`/`X-G4S-*`/`X-Securitas-*`/`X-Prosegur-*`/`X-Brinks-*`/`X-AlliedUniversal-*`/`X-ZenNikkei-*`/`X-Rentokil-*`/`X-Orkin-*`/`X-Terminix-*`/`X-Duskin-*`/`X-Cintas-*`/`X-Aramark-*`/`X-Sodexo-*`/`X-CompassGroup-*`/`X-ISS-*`/`X-AeonDelight-*`/`X-UHaul-*`/`X-Art0073-*`/`X-Sakai-*`/`X-PublicStorage-*`/`X-ExtraSpace-*`/`X-CubeSmart-*`/`X-Quraz-*`/`X-StorageKing-*` 等の警備・清掃・施設管理・引越・ストレージ印自称が未検査**~~ **(解消済み)** | P2 | SECOM/ALSOK/サカイ引越 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_facility_marks` で検出、`facility_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 施印の自署を問え |
| D549 | ~~**`X-NHK-*`/`X-NTV-*`/`X-TBS-*`/`X-FujiTV-*`/`X-TVAsahi-*`/`X-TVTokyo-*`/`X-WOWOW-*`/`X-CNN-*`/`X-BBC-*`/`X-FOX-*`/`X-ESPN-*`/`X-ABC-*`/`X-CBS-*`/`X-NBC-*`/`X-PBS-*`/`X-CBC-*`/`X-ARD-*`/`X-ZDF-*`/`X-RAI-*`/`X-FranceTV-*`/`X-KBS-*`/`X-MBC-*`/`X-JTBC-*`/`X-tvN-*`/`X-NHKWorld-*`/`X-HBO-*`/`X-Cinemax-*`/`X-Showtime-*`/`X-Starz-*`/`X-AMC-*`/`X-FX-*`/`X-Cartoon-*`/`X-Nickelodeon-*`/`X-Discovery-*`/`X-NationalGeographic-*`/`X-HistoryChannel-*`/`X-AnimalPlanet-*` 等の放送局・チャンネル印自称が未検査**~~ **(解消済み)** | P2 | NHK/BBC/ESPN 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_broadcast_marks` で検出、`broadcast_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 放印の自署を問え |
| D550 | ~~**`X-Nikkei-*`/`X-Asahi-*`/`X-Mainichi-*`/`X-Yomiuri-*`/`X-Sankei-*`/`X-NYT-*`/`X-WSJ-*`/`X-WashingtonPost-*`/`X-Times-*`/`X-Reuters-*`/`X-APNews-*`/`X-AFP-*`/`X-Kyodo-*`/`X-Jiji-*`/`X-Bloomberg-*`/`X-DPA-*`/`X-PA-*`/`X-NewsCorp-*`/`X-NikkeiBP-*`/`X-Diamond-*`/`X-President-*`/`X-ToyoKeizai-*`/`X-Zakzak-*`/`X-TokyoSports-*`/`X-BizJournals-*`/`X-NikkanSports-*`/`X-SportsNippon-*`/`X-Hochi-*`/`X-Sanspo-*`/`X-Sponichi-*`/`X-DailySports-*` 等の新聞・通信社・経済・スポーツメディア印自称が未検査**~~ **(解消済み)** | P2 | 日経/Reuters/共同通信 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_newspaper_marks` で検出、`newspaper_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 報印の自署を問え |
| D551 | ~~**`X-Nestle-*`/`X-Danone-*`/`X-Fonterra-*`/`X-Kirin-*`/`X-AsahiBeer-*`/`X-Suntory-*`/`X-Meiji-*`/`X-Morinaga-*`/`X-Ajinomoto-*`/`X-Nippn-*`/`X-Nichirei-*`/`X-Itoham-*`/`X-NihonHam-*`/`X-Yakult-*`/`X-Calbee-*`/`X-Kewpie-*`/`X-House-*`/`X-Kikkoman-*`/`X-Nissin-*`/`X-ToyoSuisan-*`/`X-Glico-*`/`X-Lotte-*`/`X-SnowMeg-*`/`X-PrimaHam-*`/`X-Kameda-*`/`X-Nongshim-*`/`X-CJ-*`/`X-Ottogi-*`/`X-Heinz-*`/`X-Kraft-*`/`X-FritoLay-*`/`X-PepsiCo-*`/`X-CocaCola-*`/`X-Mars-*`/`X-Hershey-*`/`X-Lindt-*`/`X-Godiva-*`/`X-Royce-*`/`X-Morozoff-*`/`X-YokuMoku-*`/`X-Budweiser-*`/`X-Heineken-*`/`X-Carlsberg-*`/`X-Guinness-*`/`X-Stella-*`/`X-Corona-*`/`X-Peroni-*`/`X-SapporoBeer-*`/`X-Ebisu-*`/`X-JimBeam-*`/`X-JackDaniels-*`/`X-Absolut-*`/`X-Smirnoff-*`/`X-Bacardi-*`/`X-JohnnieWalker-*`/`X-Chivas-*`/`X-Ballantines-*`/`X-Glenfiddich-*`/`X-Nikka-*`/`X-Yamazaki-*`/`X-Hibiki-*`/`X-Hakushu-*`/`X-JT-*` 等の食品・飲料・酒・菓子メーカー印自称が未検査**~~ **(解消済み)** | P2 | Nestle/サントリー/日清 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_food_marks` で検出、`food_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 食印の自署を問え |
| D552 | ~~**`X-Rolex-*`/`X-Omega-*`/`X-PatekPhilippe-*`/`X-TAGHeuer-*`/`X-Breitling-*`/`X-IWC-*`/`X-GrandSeiko-*`/`X-Cartier-*`/`X-Tiffany-*`/`X-Bulgari-*`/`X-VanCleef-*`/`X-HarryWinston-*`/`X-Mikimoto-*`/`X-Tasaki-*`/`X-4C-*`/`X-Swarovski-*`/`X-Hermes-*`/`X-LouisVuitton-*`/`X-Gucci-*`/`X-Prada-*`/`X-Chanel-*`/`X-Dior-*`/`X-Burberry-*`/`X-Coach-*`/`X-Fendi-*`/`X-Loewe-*`/`X-Celine-*`/`X-Balenciaga-*`/`X-Bottega-*`/`X-SaintLaurent-*`/`X-Givenchy-*`/`X-Valentino-*`/`X-Ferragamo-*`/`X-Bally-*`/`X-Tods-*`/`X-Montblanc-*`/`X-Chaumet-*`/`X-Boucheron-*`/`X-Piaget-*`/`X-Chopard-*`/`X-Jaeger-*`/`X-Audemars-*`/`X-RichardMille-*`/`X-Hublot-*`/`X-Zenith-*`/`X-Tudor-*`/`X-Longines-*`/`X-Orient-*`/`X-Tissot-*` 等の宝飾・時計・高級ブランド印自称が未検査**~~ **(解消済み)** | P2 | Rolex/Cartier/Hermes 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_luxury_marks` で検出、`luxury_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 奢印の自署を問え |
| D553 | ~~**`X-Dentsu-*`/`X-Hakuhodo-*`/`X-ADK-*`/`X-WPP-*`/`X-Omnicom-*`/`X-Publicis-*`/`X-IPG-*`/`X-Havas-*`/`X-CyberAgent-*`/`X-Septeni-*`/`X-PRTIMES-*`/`X-DentsuPR-*`/`X-Daiko-*`/`X-Oriental-*`/`X-Beacon-*`/`X-Coconuts-*`/`X-DaiichiKikaku-*`/`X-Asatsu-*`/`X-Cerebrum-*`/`X-Adire-*`/`X-Cremo-*`/`X-Tohokushinsha-*`/`X-AdComms-*`/`X-ShochikuGeino-*`/`X-HoriPro-*`/`X-Avex-*`/`X-Amuse-*`/`X-Stardust-*`/`X-Burning-*`/`X-KDash-*`/`X-Yoshimoto-*`/`X-Oscar-*`/`X-Kenon-*`/`X-JapanMusic-*`/`X-Igosso-*` 等の広告代理店・PR・芸能事務所印自称が未検査**~~ **(解消済み)** | P2 | 電通/博報堂/PR TIMES 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_advertising_marks` で検出、`advertising_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 広印の自署を問え |
| D554 | ~~**`X-YokohamaBank-*`/`X-ChibaBank-*`/`X-FukuokaBank-*`/`X-ShizuokaBank-*`/`X-SurugaBank-*`/`X-KyotoBank-*`/`X-KansaiMirai-*`/`X-Ikeda-*`/`X-NishiNihonCity-*`/`X-HiroshimaBank-*`/`X-114Bank-*`/`X-IyoBank-*`/`X-ShikokuBank-*`/`X-YamaguchiBank-*`/`X-Momiji-*`/`X-HokkaidoBank-*`/`X-Hokuto-*`/`X-Tottori-*`/`X-SanInGodo-*`/`X-77Bank-*`/`X-TohoBank-*`/`X-GunmaBank-*`/`X-AshikagaBank-*`/`X-JoyoBank-*`/`X-TsukubaBank-*`/`X-MusashinoBank-*`/`X-Kiraboshi-*`/`X-DaitoBank-*`/`X-TowaBank-*`/`X-TochigiBank-*`/`X-KochiBank-*`/`X-MiyazakiBank-*`/`X-OkinawaBank-*`/`X-RyukyuBank-*`/`X-JABank-*`/`X-Rokin-*`/`X-Shinkin-*`/`X-Shinkumi-*`/`X-Norinchukin-*`/`X-ShokoChukin-*`/`X-JFC-*`/`X-Shinsei-*`/`X-Aozora-*` 等の地方銀行・信用金庫・労金・JA・政府系金融印自称が未検査**~~ **(解消済み)** | P2 | 横浜銀行/信用金庫/JA バンク 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_regional_bank_marks` で検出、`regional_bank_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 地印の自署を問え |
| D555 | ~~**`X-HelloFresh-*`/`X-BlueApron-*`/`X-Gousto-*`/`X-MarleySpoon-*`/`X-EveryPlate-*`/`X-Freshly-*`/`X-Factor75-*`/`X-HomeChef-*`/`X-PurpleCarrot-*`/`X-Sakara-*`/`X-DailyHarvest-*`/`X-Hungryroot-*`/`X-nosh-*`/`X-Watami-*`/`X-Oisix-*`/`X-RadishBooya-*`/`X-CoopDeli-*`/`X-PalSystem-*`/`X-DaichiWoMamoru-*`/`X-Tabelog-*`/`X-Gurunavi-*`/`X-HotPepper-*`/`X-Retty-*`/`X-Favy-*`/`X-Funpay-*`/`X-Luckey-*`/`X-Futto-*` 等のミールキット・食材宅配・グルメメディア印自称が未検査**~~ **(解消済み)** | P2 | HelloFresh/オイシックス/食べログ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_mealkit_marks` で検出、`mealkit_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 膳印の自署を問え |
| D556 | ~~**`X-RedCross-*`/`X-UNICEF-*`/`X-WWF-*`/`X-PlanIntl-*`/`X-MSF-*`/`X-SaveTheChildren-*`/`X-Care-*`/`X-Oxfam-*`/`X-Amnesty-*`/`X-JapanPlatform-*`/`X-AAR-*`/`X-Peace-*`/`X-ICRC-*`/`X-UNDP-*`/`X-Satofuru-*`/`X-Furunavi-*`/`X-FuruChoice-*`/`X-FurusatoMall-*`/`X-AnaFurusato-*`/`X-FuruPo-*`/`X-RakutenFurusato-*`/`X-FuruLabo-*`/`X-FurusatoPremier-*`/`X-JREMallFurusato-*`/`X-AuFurusato-*`/`X-YahooFurusato-*`/`X-DocomoFurusato-*` 等の寄付・ふるさと納税・NPO 印自称が未検査**~~ **(解消済み)** | P2 | 赤十字/さとふる/UNICEF 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_charity_marks` で検出、`charity_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 善印の自署を問え |
| D557 | ~~**`X-Piccoma-*`/`X-Webtoon-*`/`X-MechaComi-*`/`X-CMOA-*`/`X-Renta-*`/`X-BookLive-*`/`X-AmebaManga-*`/`X-MangaKingdom-*`/`X-DMMBooks-*`/`X-Honto-*`/`X-Kinokuniya-*`/`X-Maruzen-*`/`X-Junkudo-*`/`X-BookOff-*`/`X-TsutayaBook-*`/`X-Yurindo-*`/`X-Sanseido-*`/`X-Miraiya-*`/`X-Bunkyo-*`/`X-Kumazawa-*`/`X-Kodansha-*`/`X-Shueisha-*`/`X-Shogakukan-*`/`X-Kadokawa-*`/`X-Akita-*`/`X-Hakusensha-*`/`X-Takeshobo-*`/`X-Leed-*`/`X-NihonBungeisha-*`/`X-Bunshun-*`/`X-Core-*`/`X-Ohta-*`/`X-ShonenJump-*` 等の漫画・電子書籍・書店・出版社印自称が未検査**~~ **(解消済み)** | P2 | ピッコマ/コミックシーモア/講談社 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_manga_marks` で検出、`manga_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 書印の自署を問え |
| D558 | ~~**`X-LEGO-*`/`X-TakaraTomy-*`/`X-Bandai-*`/`X-GoodSmile-*`/`X-Kotobukiya-*`/`X-MegaHouse-*`/`X-Alter-*`/`X-PhatCompany-*`/`X-FREEing-*`/`X-QuesQ-*`/`X-Revolve-*`/`X-PopParade-*`/`X-Prime1Studio-*`/`X-HotToys-*`/`X-Sideshow-*`/`X-Funko-*`/`X-POPMART-*`/`X-Volks-*`/`X-Tamiya-*`/`X-Hasegawa-*`/`X-Aoshima-*`/`X-Fujimi-*`/`X-Wave-*`/`X-Plarail-*`/`X-Tomica-*`/`X-Licca-*`/`X-Sylvanian-*`/`X-Beyblade-*`/`X-DuelMasters-*`/`X-YuGiOh-*`/`X-MTG-*`/`X-Wizards-*`/`X-PokemonTCG-*`/`X-Cardfight-*`/`X-Bushiroad-*`/`X-WIXOSS-*`/`X-WeissSchwarz-*`/`X-OnePieceCard-*`/`X-Hasbro-*`/`X-Mattel-*`/`X-FisherPrice-*`/`X-Nerf-*`/`X-Barbie-*`/`X-HotWheels-*`/`X-Tamagotchi-*`/`X-Amiibo-*`/`X-ReBirth-*`/`X-Vividz-*`/`X-Playmobil-*`/`X-LOLSurprise-*`/`X-Matchbox-*`/`X-FunkoPop-*`/`X-Nendoroid-*`/`X-Figma-*`/`X-SHFiguarts-*`/`X-RobotDamashii-*`/`X-MetalBuild-*`/`X-SOC-*`/`X-Chogokin-*`/`X-HG-*`/`X-MG-*`/`X-PG-*`/`X-RG-*`/`X-EG-*`/`X-SD-*` 等の玩具・フィギュア・TCG 印自称が未検査**~~ **(解消済み)** | P2 | LEGO/タカラトミー/バンダイ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_toy_marks` で検出、`toy_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 玩印の自署を問え |
| D559 | ~~**`X-Amiami-*`/`X-Surugaya-*`/`X-Mandarake-*`/`X-YellowSubmarine-*`/`X-CardLabo-*`/`X-RyuNoShippo-*`/`X-FullComp-*`/`X-Canaveral-*`/`X-Clove-*`/`X-Magi-*`/`X-Hareruya-*`/`X-Toranoana-*`/`X-Melonbooks-*`/`X-GeeStore-*`/`X-HobbySearch-*`/`X-AsobiStore-*`/`X-PremiumBandai-*`/`X-HobbyJapan-*`/`X-KotobukiyaShop-*`/`X-Daiki-*`/`X-OrchidSeed-*`/`X-AlphaMax-*`/`X-WingScale-*`/`X-UnionCreative-*`/`X-Myethos-*`/`X-ApexToys-*`/`X-GSAS-*`/`X-BellFine-*`/`X-Furyu-*`/`X-Taito-*`/`X-SegaPrize-*`/`X-Banpresto-*`/`X-BPrize-*`/`X-IchibanKuji-*`/`X-CharaAni-*`/`X-AniplexPlus-*`/`X-KadokawaStore-*`/`X-HobbyStock-*` 等のホビーショップ・同人・カードショップ・プライズ印自称が未検査**~~ **(解消済み)** | P2 | あみあみ/駿河屋/まんだらけ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_hobby_marks` で検出、`hobby_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 趣印の自署を問え |
| D560 | ~~**`X-Takashimaya-*`/`X-Mitsukoshi-*`/`X-Isetan-*`/`X-Daimaru-*`/`X-Matsuzakaya-*`/`X-Sogo-*`/`X-Parco-*`/`X-Lumine-*`/`X-Marui-*`/`X-Laforet-*`/`X-Atre-*`/`X-Kitte-*`/`X-GinzaSix-*`/`X-Midtown-*`/`X-RoppongiHills-*`/`X-Solamachi-*`/`X-Lucua-*`/`X-GrandFront-*`/`X-Umeda-*`/`X-NambaParks-*`/`X-CanalCity-*`/`X-MitsuiOutlet-*`/`X-PremiumOutlets-*`/`X-Gotemba-*`/`X-Rinku-*`/`X-Sano-*`/`X-Kisarazu-*`/`X-Iruma-*`/`X-Fukaya-*`/`X-Shisui-*`/`X-Toki-*`/`X-JazzDream-*`/`X-SendaiPort-*`/`X-Tosu-*`/`X-KobeSanda-*`/`X-Tarumi-*`/`X-Marinepia-*`/`X-MinamiOsawa-*`/`X-Oarai-*`/`X-YokohamaBayside-*`/`X-Toua-*`/`X-OutletPark-*` 等の百貨店・アウトレット・商業施設印自称が未検査**~~ **(解消済み)** | P2 | 高島屋/三越/PARCO 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_department_marks` で検出、`department_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 商印の自署を問え |
| D561 | ~~**`X-Anicom-*`/`X-iPet-*`/`X-FPC-*`/`X-PSInsurance-*`/`X-PetFamily-*`/`X-RakutenPet-*`/`X-Rover-*`/`X-Wag-*`/`X-Banfield-*`/`X-VCA-*`/`X-BluePearl-*`/`X-Medivet-*`/`X-Petplan-*`/`X-Trupanion-*`/`X-HealthyPaws-*`/`X-EmbracePet-*`/`X-FetchPet-*`/`X-LemonadePet-*`/`X-PetsBest-*`/`X-SpotPet-*`/`X-Figo-*`/`X-ManyPets-*`/`X-Waggel-*`/`X-PetsOkay-*`/`X-PetsitterSOS-*`/`X-DoggyBox-*`/`X-CocoGourmet-*`/`X-PetOla-*`/`X-PETOKOTO-*`/`X-Peco-*` 等のペット保険・ペットサービス印自称が未検査**~~ **(解消済み)** | P2 | アニコム/アイペット/Rover 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_pet_service_marks` で検出、`pet_service_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 愛印の自署を問え |
| D562 | ~~**`X-Zexy-*`/`X-Hanayume-*`/`X-WeddingPark-*`/`X-BridalNet-*`/`X-MinnaWedding-*`/`X-Maricuru-*`/`X-Anniversaire-*`/`X-Escreet-*`/`X-BleuBlanc-*`/`X-TGN-*`/`X-BestBridal-*`/`X-Claudia-*`/`X-PlanDoSee-*`/`X-HappoEn-*`/`X-MeijiKinenkan-*`/`X-IBJ-*`/`X-Onet-*`/`X-Zwei-*`/`X-PartnerAgent-*`/`X-Nozze-*`/`X-Fiori-*`/`X-SanMarie-*`/`X-EnKonkatsu-*`/`X-ZexyEng-*`/`X-Smaridge-*`/`X-Marrish-*`/`X-Infinity-*`/`X-Naco-*` 等の結婚式場・結婚相談所印自称が未検査**~~ **(解消済み)** | P2 | ゼクシィ/IBJ/オーネット 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_bridal_marks` で検出、`bridal_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 婚印の自署を問え |
| D563 | ~~**`X-Asahiyama-*`/`X-UenoZoo-*`/`X-TamaZoo-*`/`X-HigashiyamaZoo-*`/`X-TennojiZoo-*`/`X-AdventureWorld-*`/`X-Nasu-*`/`X-MotherBokujo-*`/`X-TobuZoo-*`/`X-Zoorasia-*`/`X-YokohamaZoo-*`/`X-Nonhoi-*`/`X-Sunshine-*`/`X-Kaiyukan-*`/`X-Nagoyako-*`/`X-Sumasui-*`/`X-Kamogawa-*`/`X-Churaumi-*`/`X-AquaPark-*`/`X-Sumida-*`/`X-Enosui-*`/`X-Kasai-*`/`X-Toba-*`/`X-Kaiyokan-*`/`X-Kushimoto-*`/`X-AnimalPark-*` 等の動物園・水族館・牧場印自称が未検査**~~ **(解消済み)** | P2 | 上野動物園/海遊館/美ら海水族館 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_zoo_marks` で検出、`zoo_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 園印の自署を問え |
| D564 | ~~**`X-UrawaReds-*`/`X-Antlers-*`/`X-Frontale-*`/`X-FMarinos-*`/`X-FCTokyo-*`/`X-Gamba-*`/`X-Cerezo-*`/`X-Grampus-*`/`X-Sanfrecce-*`/`X-Vissel-*`/`X-Reysol-*`/`X-SPulse-*`/`X-Jubilo-*`/`X-Consadole-*`/`X-Vegalta-*`/`X-Montedio-*`/`X-Albirex-*`/`X-Bellmare-*`/`X-Sagan-*`/`X-Avispa-*`/`X-Trinita-*`/`X-Verdy-*`/`X-Zelvia-*`/`X-KyotoSanga-*`/`X-Fagiano-*`/`X-Zweigen-*`/`X-Roasso-*`/`X-Giravanz-*`/`X-Varen-*`/`X-Kamatamare-*`/`X-FCRyukyu-*`/`X-Yankees-*`/`X-Dodgers-*`/`X-Giants-*`/`X-Tigers-*`/`X-RedSox-*`/`X-Cubs-*`/`X-Mets-*`/`X-Phillies-*`/`X-Padres-*`/`X-Mariners-*`/`X-ManUnited-*`/`X-Liverpool-*`/`X-Arsenal-*`/`X-Chelsea-*`/`X-Tottenham-*`/`X-ManCity-*`/`X-Newcastle-*`/`X-AstonVilla-*`/`X-WestHam-*`/`X-Everton-*`/`X-Leicester-*`/`X-Brighton-*`/`X-Fulham-*`/`X-Brentford-*`/`X-CrystalPalace-*`/`X-Wolves-*`/`X-RealMadrid-*`/`X-Barcelona-*`/`X-Atletico-*`/`X-Bayern-*`/`X-Dortmund-*`/`X-PSG-*`/`X-Juventus-*`/`X-ACMilan-*`/`X-Inter-*`/`X-ASRoma-*`/`X-Napoli-*`/`X-Ajax-*`/`X-Porto-*`/`X-Benfica-*`/`X-Celtic-*`/`X-Rangers-*`/`X-Feyenoord-*` 等のプロスポーツチーム印自称が未検査**~~ **(解消済み)** | P2 | 横浜F・マリノス/ドジャース/マンU 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_sports_team_marks` で検出、`sports_team_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 球印の自署を問え |
| D565 | ~~**`X-Zoff-*`/`X-JINS-*`/`X-OWNDAYS-*`/`X-ParisMiki-*`/`X-WarbyParker-*`/`X-LensCrafters-*`/`X-Specsavers-*`/`X-GrandVision-*`/`X-MeganeIchiba-*`/`X-BJClassic-*`/`X-EYEVAN-*`/`X-Masunaga-*`/`X-Kaneko-*`/`X-OliverPeoples-*`/`X-RayBan-*`/`X-Oakley-*`/`X-Persol-*`/`X-Bolon-*`/`X-GentleMonster-*`/`X-SeeConcept-*`/`X-Rionet-*`/`X-Mirall-*`/`X-Sonova-*`/`X-Phonak-*`/`X-Oticon-*`/`X-ReSound-*`/`X-Signia-*`/`X-Widex-*`/`X-Starkey-*`/`X-Unitron-*`/`X-Bernafon-*` 等の眼鏡・コンタクト・補聴器印自称が未検査**~~ **(解消済み)** | P2 | Zoff/JINS/OWNDAYS 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_optical_marks` で検出、`optical_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 眼印の自署を問え |
| D566 | ~~**`X-JMA-*`/`X-Yurekuru-*`/`X-WeatherNews-*`/`X-WeatherMap-*`/`X-TenkiJP-*`/`X-LifeRanger-*`/`X-NERV-*`/`X-HazardMap-*`/`X-BousaiSoku-*`/`X-YahooBousai-*`/`X-AccuWeather-*`/`X-WeatherChannel-*`/`X-WUnderground-*`/`X-MetOffice-*`/`X-BOM-*`/`X-Meteoblue-*`/`X-Windy-*`/`X-SoraNav-*`/`X-StormShield-*`/`X-IAlert-*`/`X-JAlert-*`/`X-MetService-*`/`X-KNMI-*`/`X-DWD-*`/`X-Meteociel-*`/`X-YR-*`/`X-Ventusky-*`/`X-RainViewer-*`/`X-RadarScope-*`/`X-WeatherBug-*`/`X-Carrot-*`/`X-FlowX-*`/`X-MyRadar-*` 等の気象・地震・防災印自称が未検査**~~ **(解消済み)** | P2 | 気象庁/ウェザーニュース/ゆれくるコール 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_disaster_marks` で検出、`disaster_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 防印の自署を問え |
| D567 | ~~**`X-VISA-*`/`X-Mastercard-*`/`X-Amex-*`/`X-Diners-*`/`X-Discover-*`/`X-RakutenCard-*`/`X-SMBCCard-*`/`X-JACCS-*`/`X-Orico-*`/`X-Saison-*`/`X-Nicos-*`/`X-DCCard-*`/`X-UCCard-*`/`X-Aplus-*`/`X-Jacks-*`/`X-PocketCard-*`/`X-ViewCard-*`/`X-VJA-*`/`X-AmericanExpress-*`/`X-ChaseCard-*`/`X-CitiCard-*`/`X-BofACard-*`/`X-WellsFargoCard-*`/`X-USAA-*`/`X-CommBankCard-*`/`X-ANZCard-*`/`X-NABCard-*`/`X-WestpacCard-*`/`X-RBCard-*`/`X-TDCard-*`/`X-BMO-*`/`X-MBNA-*`/`X-VirginMoney-*`/`X-Halifax-*`/`X-Lloyds-*`/`X-SantanderCard-*`/`X-NationwideCard-*`/`X-Barclaycard-*`/`X-MonzoCard-*`/`X-RevolutCard-*`/`X-Epos-*`/`X-ToyotaFinance-*`/`X-MercedesBenzCard-*`/`X-BMWCard-*` 等のクレジットカード印自称が未検査**~~ **(解消済み)** | P2 | Visa/アメックス/セゾンカード 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_creditcard_marks` で検出、`creditcard_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 札印の自署を問え |
| D568 | ~~**`X-TPoint-*`/`X-DPoint-*`/`X-RakutenPoint-*`/`X-Ponta-*`/`X-WAON-*`/`X-Nanaco-*`/`X-Edy-*`/`X-Suica-*`/`X-ICOCA-*`/`X-PASMO-*`/`X-Kitaca-*`/`X-TOICA-*`/`X-Manaca-*`/`X-SUGOCA-*`/`X-Nimoca-*`/`X-Hayakaken-*`/`X-Majica-*`/`X-JREPoint-*`/`X-RakutenEdy-*`/`X-VPoint-*`/`X-FamiPay-*`/`X-QUICPay-*`/`X-ID-*`/`X-ApplePay-*`/`X-GooglePay-*`/`X-AuPay-*`/`X-Merpay-*`/`X-LinePay-*`/`X-DBarai-*`/`X-RPay-*`/`X-SmartPay-*`/`X-NetMile-*`/`X-GiftMall-*`/`X-Pochi-*`/`X-Gilpe-*`/`X-Posca-*`/`X-Moneyk-*`/`X-Kimisuta-*`/`X-Satore-*` 等のポイント・交通系 IC・QR 決済印自称が未検査**~~ **(解消済み)** | P2 | Tポイント/Suica/Ponta 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_pointcard_marks` で検出、`pointcard_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 点印の自署を問え |
| D569 | ~~**`X-Airalo-*`/`X-Holafly-*`/`X-Ubigi-*`/`X-Truphone-*`/`X-AloSIM-*`/`X-Nomad-*`/`X-Saily-*`/`X-Jetpac-*`/`X-BNesim-*`/`X-Flexiroam-*`/`X-GigSky-*`/`X-MayaMobile-*`/`X-Airhub-*`/`X-SIM2Fly-*`/`X-OrangeESIM-*`/`X-ETravelSim-*`/`X-IIJeSIM-*`/`X-RakutenSim-*`/`X-WorldESIM-*`/`X-ESIMDB-*`/`X-E4ESIM-*`/`X-ESIM2Go-*`/`X-Instabridge-*`/`X-RedTeago-*` 等の eSIM・旅行 SIM 印自称が未検査**~~ **(解消済み)** | P2 | Airalo/Holafly/Ubigi 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_esim_marks` で検出、`esim_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 仮印の自署を問え |
| D570 | ~~**`kaname-render` の `has_*_marks` 155 関数が、ヘッダしか見ないのに各々メッセージ全体 (最大 100 MB) を`from_utf8_lossy` + `to_ascii_lowercase` で複製しており 1 回の `parse()` で約 310 回の全文コピーが発生していた。また空行判定が `\r\n\r\n` のみのため LF のみの `.eml` では本文全体がヘッダとして走査され、本文行 `X-VISA-...` 等で誤検出していた**~~ **(2026-09 解消)** | `crates/kaname-render/src/lib.rs` (`parse`, `has_*_marks` ×155), `scripts/static-check.sh` | 155 関数すべてが同一の前置き (全文 lossy 変換 → 小文字化 → `find("\r\n\r\n")` でヘッダ切り出し) を持ち、切り出し後は `header` しか参照しないことを機械的に確認した。100 MB の入力なら 1 parse あたり数十 GB の確保となる DoS 経路であり、「ファイル解析」タブの主入力である LF 改行の `.eml` では正しさも損なわれていた | **解消済み**: `header_section()` (CRLF/LF 両対応) を追加し、`parse()` で一度だけヘッダ部を切り出して 155 関数に渡す。関数本体・シグネチャは不変 (CRLF 入力の挙動は同一、既存テストもそのまま有効)。回帰テスト3件追加。`static-check.sh` 検査11で `parse()` 内の `has_*_marks(raw)` 呼び出しを禁止し、今後追加される検出器も同じ規約に従わせる(意図的に1箇所を `(raw)` へ戻すと NG・終了コード1になることを確認済み)。D20 により `cargo test` は未実行 |
| D571 | ~~**「送信側が自称」系の警告 (2026-09-24 時点で 207 件: `has_*_marks` 203 件 + `attach_claim`/`esp2_stamps`/`abuse_headers`/`feedback_id`) がヘッダの存在だけで出るため、送信ドメイン自身の基盤・配信サービスが正規に付けるヘッダで普通のメールのほぼ全てに警告枠が出ていた(当初はブランド印のみの問題として記録したが、実際は Gmail・Microsoft 365・GitHub・LinkedIn・Mailchimp 等の基盤ヘッダが主因)**~~ **(2026-09 部分解消)** | `crates/kaname-ui/src/commands.rs` (`analyze_raw_email`), `crates/kaname-render/src/lib.rs` (`parse`, `has_automotive_marks`), `scripts/static-check.sh` | 典型的なヘッダ構成で検出器の接頭辞表を照合した結果: Gmail 発 (`X-Gm-*`/`X-Google-*`/`X-Received`) 2 件、Microsoft 365 発 (`X-Microsoft-Antispam`/`X-Forefront-*`/`X-MS-Has-Attach`) 1 件以上、GitHub (`X-GitHub-*`)・LinkedIn (`X-LinkedIn-*`)・Mailchimp (`X-MC-*`) 各 1 件、配信サービス共通の `Feedback-ID`/`X-Report-Abuse` もそれぞれ 1 件。いずれも Inbox/EML 取込の「本文の解析で注意点が見つかりました」警告枠を出す。さらに自動車印の `x-gm-` (General Motors) が Gmail の `X-Gm-Message-State` と同一接頭辞で、Gmail 発の全メールを「自動車ブランドの自称」と誤判定していた。ヘッダの存在は送信元の偽装を示さない — From ドメインが DMARC pass なら、それらは認証済み送信元の基盤が書いたもの | **部分解消**: `analyze_raw_email` の最終変更 (`style_risks`) の後に DMARC ゲートを追加し、`dmarc=pass` なら `SELF_CLAIM_SUFFIXES` (「を送信側が自称する兆候です」「を自署する兆候です」「を送信側が書く兆候です」) で終わる警告を一括除去 (`is_self_claim_warning`)。未認証 (fail/none・認証結果なし) は従来どおり警告。検出器ブロック自体は無変更 — 並行して追加される検出器も同じ文言なら自動で対象になる。自動車印から `x-gm-` を除去 (`X-Gm-*` は D438 の webmail 内部印が担当)。D570 の取りこぼし: `*_marks` 以外のヘッダ専用検出器 4 件 (`has_abuse_headers`/`has_attach_claim`/`has_esp2_stamps`/`has_feedback_id`) も`hdr` を受け取るよう変更し、static-check 検査11 を「ヘッダ専用の前置きを持つ関数に raw を渡したら NG」に一般化 (207 件)。検査12 で文言契約 (全 `*_marks` 警告が `SELF_CLAIM_SUFFIXES` のいずれかで終わる)・ゲートの存在・ゲートが全追加の後にあることを強制 (文言のずれ/ゲート削除/ゲート後の追加/定数から主文言の削除の 4 通り、検査11 は marks/非 marks の各 1 通りで NG・終了コード1 を確認済み)。回帰テスト5件。**付随修正**: `analyze_raw_email` のテスト 14 箇所が存在しないフィールド `r.render_risks` (正しくは `r.body.render_risks` — `ImportedEmail` は 2026-08-18 から `body: BodyDto` で包んでいる) を読んでおり、D160 (2026-09-22) 以降 `kaname-ui` のテストビルド全体がコンパイル不能だった。修正済み。(D20 追記のとおり 9-20 以降は他環境で `cargo test` が実行可能だったにもかかわらず未検出 — 9-22 以降は `kaname-ui` のテストが実行されていなかった。D7 CI 不在で強制する仕組みも無い)**残課題**: (1) DMARC 認証済みの無関係なドメインが他ブランドのヘッダを詰めても警告しない (ヘッダは利用者に不可視・類似ドメイン/初回連絡の BEC 判定は有効)、(2) ゲートは最上位 `Authentication-Results` を信頼する — `authserv_id` 未検証 (D18) を継承、(3) 複数の検出器に属する接頭辞が 30 件 (1 ヘッダで警告が重複 — 検査12 が WARN で列挙)、(4) D160 以降に追加された `kaname-ui` テストは一度もコンパイルされておらず、`cargo test` が実行できる環境で他の不整合が見つかる可能性がある、(5) `main` は rustfmt 未適用の差分が kaname-render 322 箇所・kaname-ui 7 箇所ある (`cargo fmt --check` は失敗する — 本修正の変更行は整形済み)。D20 により本修正の `cargo test` も未実行 |
| D572 | ~~**`X-Gulliver-*`/`X-Nextage-*`/`X-Bigmotor-*`/`X-Carseven-*`/`X-AppleKaitori-*`/`X-RabbitKaitori-*`/`X-Upos-*`/`X-Autobacs-*`/`X-YellowHat-*`/`X-James-*`/`X-Tirekan-*`/`X-Autowave-*`/`X-Carconbi-*`/`X-Navikuru-*`/`X-Carcone-*`/`X-Carsensor-*`/`X-MOTA-*`/`X-Ucarpac-*`/`X-ZubattoKaitori-*`/`X-Carview-*`/`X-Webike-*`/`X-Bikeou-*`/`X-RedBaron-*`/`X-Bikeone-*`/`X-Autotrader-*`/`X-CarsDotCom-*`/`X-Carvana-*`/`X-Vroom-*`/`X-CarGurus-*`/`X-CarMax-*`/`X-AutoScout24-*`/`X-MobileDe-*`/`X-Webmotors-*`/`X-Carsales-*`/`X-Encar-*`/`X-KCar-*`/`X-CarPrice-*`/`X-Car24-*`/`X-Cazana-*`/`X-Motory-*`/`X-Carro-*`/`X-Kavak-*`/`X-Spinny-*`/`X-Carsome-*` 等の車買取・中古車・カー用品印自称が未検査**~~ **(解消済み)** | P2 | ガリバー/ネクステージ/オートバックス/Carvana 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_cartrade_marks` で検出、`cartrade_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 売印の自署を問え |
| D573 | ~~**`X-HIS-*`/`X-JTB-*`/`X-KNT-*`/`X-ClubTourism-*`/`X-HankyuTravel-*`/`X-YomioTravel-*`/`X-NihonTravel-*`/`X-Jalpak-*`/`X-ANAHotel-*`/`X-Trip-*`/`X-Ctrip-*`/`X-GetYourGuide-*`/`X-Viator-*`/`X-Klook-*`/`X-KKday-*`/`X-Veltra-*`/`X-ActivityJapan-*`/`X-Sotoasobi-*`/`X-Japanican-*`/`X-Contiki-*`/`X-GAdventures-*`/`X-Intrepid-*`/`X-Topdeck-*`/`X-Trafalgar-*`/`X-Exodus-*`/`X-TourRadar-*`/`X-Tiqets-*`/`X-Musement-*`/`X-Headout-*`/`X-Civitatis-*`/`X-GoCity-*`/`X-Travelzoo-*`/`X-Tourlane-*`/`X-AsiaYo-*`/`X-Relux-*`/`X-Oyado-*`/`X-Yukoyuko-*`/`X-Ikkyu-*`/`X-AirTrip-*`/`X-SkyTicket-*`/`X-Ennet-*`/`X-TourHero-*`/`X-WillerTravel-*` 等の旅行代理店・ツアー催行印自称が未検査**~~ **(解消済み)** | P2 | JTB/HIS/近畿日本ツーリスト/Klook 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_tour_marks` で検出、`tour_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 旅印の自署を問え |
| D574 | ~~**`X-Vernis-*`/`X-WillUranai-*`/`X-Purely-*`/`X-Callis-*`/`X-ExciteUranai-*`/`X-Uranaikan-*`/`X-Senrigan-*`/`X-Minden-*`/`X-Urara-*`/`X-GachiUranai-*`/`X-Pixer-*`/`X-Spica-*`/`X-LineUranai-*`/`X-Destiny-*`/`X-Feel-*`/`X-Sator-*`/`X-KagamiRyuji-*`/`X-Getters-*`/`X-HoshiHitomi-*`/`X-SuishoTamako-*`/`X-Shiitake-*`/`X-HosokiKazuko-*`/`X-DrKopa-*`/`X-LeeKuan-*`/`X-Kasamba-*`/`X-Keen-*`/`X-CaliforniaPsychics-*`/`X-PsychicSource-*`/`X-PurpleGarden-*`/`X-BitWine-*`/`X-AskNow-*`/`X-PathForward-*`/`X-AstroYogi-*`/`X-AstroGuide-*`/`X-Nebula-*`/`X-Sanctuary-*`/`X-CoStar-*`/`X-Chani-*`/`X-TimePassages-*`/`X-ThePattern-*`/`X-AstrologyZone-*`/`X-Tarot-*`/`X-Voyance-*`/`X-Wengo-*` 等の占い・電話占い・占星術アプリ印自称が未検査**~~ **(解消済み)** | P2 | ヴェルニ/ウィル/みん電/Keen 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_fortune_marks` で検出、`fortune_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 鑑印の自署を問え |
| D575 | ~~**`X-Curon-*`/`X-MICIN-*`/`X-LineDoctor-*`/`X-Medley-*`/`X-EPARK-*`/`X-AskDoctors-*`/`X-HealthTap-*`/`X-Teladoc-*`/`X-MDLive-*`/`X-Amwell-*`/`X-BabylonHealth-*`/`X-Kry-*`/`X-Livi-*`/`X-AdaHealth-*`/`X-KHealth-*`/`X-PlushCare-*`/`X-BetterHelp-*`/`X-Talkspace-*`/`X-Cerebral-*`/`X-MedicalNote-*`/`X-Doctolib-*`/`X-Practo-*`/`X-Mfine-*`/`X-OkusuriTecho-*`/`X-GoodDoctor-*`/`X-EPARKKusuri-*`/`X-Ninety8Point6-*`/`X-Ro-*`/`X-Nurx-*`/`X-ForwardHealth-*`/`X-OneMedical-*`/`X-OscarHealth-*`/`X-Heal-*`/`X-Sesame-*`/`X-Parsley-*`/`X-FiNC-*`/`X-Kencom-*`/`X-PepUp-*`/`X-KaradaNote-*`/`X-Mamari-*`/`X-Ninshin-*`/`X-Conomo-*`/`X-BabyTech-*`/`X-Yonda-*`/`X-LuneLune-*`/`X-Sofi-*`/`X-KaradaKarte-*`/`X-MinnanoKaigo-*`/`X-CareMane-*`/`X-Kaigo-*` 等のオンライン診療・健康アプリ印自称が未検査**~~ **(解消済み)** | P2 | クロン/MICIN/Teladoc 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_telehealth_marks` で検出、`telehealth_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 診印の自署を問え |
| D576 | ~~**`X-Komehyo-*`/`X-Daikokuya-*`/`X-Nanboya-*`/`X-Brandia-*`/`X-Ecoring-*`/`X-Buyma-*`/`X-Secaimon-*`/`X-TheRealReal-*`/`X-GOAT-*`/`X-Rebag-*`/`X-Fashionphile-*`/`X-Tradesy-*`/`X-Carousell-*`/`X-Wallapop-*`/`X-HardOff-*`/`X-GeoKaitori-*`/`X-Torrefa-*`/`X-SecondStreet-*`/`X-FuruhonIchiba-*`/`X-KaitoriOuji-*`/`X-NetOff-*`/`X-ValueBooks-*`/`X-OfferUp-*`/`X-VarageSale-*`/`X-Letgo-*`/`X-Shpock-*`/`X-Gumtree-*`/`X-Subito-*`/`X-Leboncoin-*`/`X-Milanuncios-*`/`X-Craigslist-*`/`X-FacebookMarket-*`/`X-MercadoLibre-*`/`X-OLX-*`/`X-Quikr-*`/`X-Bunjang-*`/`X-Joonggonara-*`/`X-Karrot-*`/`X-Fril-*`/`X-Bocho-*`/`X-Otoku-*`/`X-Kaitorikakomaru-*`/`X-Pollet-*` 等の中古買取・リユース・個人間取引印自称が未検査**~~ **(解消済み)** | P2 | コメ兵/大黒屋/なんぼや/GOAT 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_reuse_marks` で検出、`reuse_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 買印の自署を問え |
| D577 | ~~**`X-Giant-*`/`X-Trek-*`/`X-Specialized-*`/`X-Cannondale-*`/`X-ScottBike-*`/`X-Bianchi-*`/`X-Pinarello-*`/`X-Merida-*`/`X-Ridley-*`/`X-FujiBike-*`/`X-GTBike-*`/`X-Shimano-*`/`X-Campagnolo-*`/`X-SRAM-*`/`X-FSA-*`/`X-Bontrager-*`/`X-Giro-*`/`X-Kask-*`/`X-ContinentalTire-*`/`X-Vittoria-*`/`X-Maxxis-*`/`X-BridgestoneCycle-*`/`X-PanasonicCycle-*`/`X-YamahaPAS-*`/`X-AsahiCycle-*`/`X-YsRoad-*`/`X-BeckOn-*`/`X-Daichari-*`/`X-HelloCycling-*`/`X-DocomoBikeshare-*`/`X-Luup-*`/`X-Cogogo-*`/`X-CycleSpot-*`/`X-ChariChari-*`/`X-Wimby-*`/`X-Miyata-*`/`X-Marukin-*`/`X-Panaracer-*`/`X-IRC-*`/`X-Dahon-*`/`X-Tern-*`/`X-Brompton-*`/`X-Birdy-*`/`X-AlexMoulton-*`/`X-KHS-*`/`X-Brooks-*`/`X-SelleItalia-*`/`X-Fizik-*`/`X-Zipp-*` 等の自転車・サイクル印自称が未検査**~~ **(解消済み)** | P2 | Giant/Trek/シマノ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_bicycle_marks` で検出、`bicycle_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 輪印の自署を問え |
| D578 | ~~**`X-Takarakuji-*`/`X-Loto6-*`/`X-Loto7-*`/`X-MiniLoto-*`/`X-Numbers-*`/`X-Bingo5-*`/`X-TakarakujiScratch-*`/`X-Powerball-*`/`X-MegaMillions-*`/`X-EuroMillions-*`/`X-Lotto6Aus49-*`/`X-OzLotto-*`/`X-LottoMax-*`/`X-SuperEnalotto-*`/`X-ElGordo-*`/`X-DreamJumbo-*`/`X-NenmatsuJumbo-*`/`X-SummerJumbo-*`/`X-HalloweenJumbo-*`/`X-ValentineJumbo-*`/`X-GreenJumbo-*`/`X-Big-*`/`X-MiniBig-*`/`X-TotoGoal-*`/`X-Winner-*`/`X-Lottery-*`/`X-Kuji-*`/`X-KujiHonpo-*`/`X-RakutenToto-*`/`X-ClubToto-*`/`X-TotoVote-*`/`X-MiniToto-*`/`X-Goal3-*`/`X-Sportec-*`/`X-LotteryOffice-*`/`X-StateLottery-*`/`X-Camelot-*`/`X-Loterias-*`/`X-Sorteos-*`/`X-MyLotto-*`/`X-Intralot-*` 等の宝くじ・ロト・懸賞当選印自称が未検査**~~ **(解消済み)** | P2 | 宝くじ/ロト6/Powerball 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_lottery_marks` で検出、`lottery_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 宝印の自署を問え |
| D579 | ~~**`X-Sekisui-*`/`X-SekisuiHouse-*`/`X-DaiwaHouse-*`/`X-SumitomoRingyo-*`/`X-Misawa-*`/`X-Hebel-*`/`X-Ichijo-*`/`X-SekisuiHeim-*`/`X-Tamahome-*`/`X-AifulHome-*`/`X-Cleverly-*`/`X-ToyotaHome-*`/`X-Lixil-*`/`X-YKKAP-*`/`X-SankyoAlumi-*`/`X-NikkaHome-*`/`X-HomePro-*`/`X-RishoNavi-*`/`X-PanasonicHomes-*`/`X-MitsuiHome-*`/`X-SwedenHouse-*`/`X-HomeAgent-*`/`X-MisawaHome-*`/`X-Toso-*`/`X-Cleanup-*`/`X-TakaraStandard-*`/`X-WoodOne-*`/`X-Daiken-*`/`X-MaezawaKasei-*`/`X-KyoceraHomes-*`/`X-AqaHome-*`/`X-Aqura-*`/`X-HikariHome-*`/`X-Arukotto-*`/`X-ALTS-*`/`X-AokiHome-*`/`X-Bess-*`/`X-MujiHome-*`/`X-Freesia-*`/`X-Aibro-*`/`X-HigashiConstruction-*`/`X-WatanabeKobo-*`/`X-Shinkenchiku-*`/`X-SxL-*`/`X-Yamatoya-*` 等の住宅メーカー・リフォーム印自称が未検査**~~ **(解消済み)** | P2 | 大和ハウス/LIXIL/ホームプロ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_housing_marks` で検出、`housing_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 宅印の自署を問え |
| D580 | ~~**`X-IiSougi-*`/`X-KamakuraShinsho-*`/`X-SagamiSourei-*`/`X-Ceremore-*`/`X-Tear-*`/`X-Koeisha-*`/`X-AeonSousai-*`/`X-Kokoro-*`/`X-Hanasou-*`/`X-YasashiiOsoushiki-*`/`X-Terakura-*`/`X-EndingPark-*`/`X-HinataOsoushiki-*`/`X-Souzoku-*`/`X-MemorialArt-*`/`X-OsoushikiReview-*`/`X-Eirii-*`/`X-LifeEnder-*`/`X-Rakushu-*`/`X-Owakare-*`/`X-Ens-*`/`X-Sousaiya-*`/`X-Tensou-*`/`X-Matsuya-*`/`X-Heian-*`/`X-Koushaisha-*`/`X-HeianPalace-*`/`X-WorldRe-*`/`X-Dainippon-*`/`X-Tokiwa-*`/`X-TokiwaSougi-*`/`X-EcoSougi-*`/`X-YoshinoSoushiki-*`/`X-Hisago-*`/`X-Boko-*`/`X-FamilyCera-*`/`X-MainHall-*`/`X-Mitou-*`/`X-Comet-*`/`X-Stella-*`/`X-Sora-*`/`X-Oyasumi-*`/`X-Chocho-*`/`X-KazokuSo-*`/`X-Nouveau-*`/`X-Graceful-*`/`X-Royal-*`/`X-Farewell-*` 等の葬儀・終活印自称が未検査**~~ **(解消済み)** | P2 | いい葬儀/鎌倉新書/ティア 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_funeral_marks` で検出、`funeral_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 葬印の自署を問え |
| D581 | ~~**`X-Acom-*`/`X-Promise-*`/`X-Aiful-*`/`X-Mobit-*`/`X-LakeALSA-*`/`X-Central-*`/`X-Futaba-*`/`X-DirectOne-*`/`X-Fukuho-*`/`X-Eiwa-*`/`X-SkyOffice-*`/`X-Canet-*`/`X-Arco-*`/`X-Arrow-*`/`X-Lifet-*`/`X-Mirai-*`/`X-Ufa-*`/`X-HelloHappy-*`/`X-Espoir-*`/`X-Aline-*`/`X-APlus-*`/`X-SMBCMobby-*`/`X-AuJibun-*`/`X-Hanacred-*`/`X-Askpa-*`/`X-Fukumaru-*`/`X-Nyusen-*`/`X-Sekishin-*`/`X-Taisei-*`/`X-Haruka-*`/`X-LifeSuite-*`/`X-Columbia-*`/`X-Anfan-*`/`X-Fujimaru-*`/`X-Kimura-*`/`X-AIUCred-*`/`X-SHinki-*`/`X-SmileShosan-*`/`X-Harukaze-*`/`X-BellunaMoney-*`/`X-SpaceRental-*` 等の消費者金融・カードローン印自称が未検査**~~ **(解消済み)** | P2 | アコム/プロミス/アイフル/モビット 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_consumerloan_marks` で検出、`consumerloan_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 銭印の自署を問え |
| D582 | ~~**`X-Akachan-*`/`X-Nishimatsuya-*`/`X-Birthday-*`/`X-Pigeon-*`/`X-Combi-*`/`X-Aprica-*`/`X-BabiesRUs-*`/`X-Familiar-*`/`X-Mikihouse-*`/`X-ToysRUs-*`/`X-Bornelund-*`/`X-Dadway-*`/`X-Ergobaby-*`/`X-Babybjorn-*`/`X-Medela-*`/`X-Drbetta-*`/`X-Beanstalk-*`/`X-Wakodo-*`/`X-MeijiBaby-*`/`X-MorinagaBaby-*`/`X-Akasugu-*`/`X-Tamahiyo-*`/`X-ZexyBaby-*`/`X-Babycome-*`/`X-Ninaas-*`/`X-PuremaBaby-*`/`X-BellemaBaby-*`/`X-Farbe-*`/`X-ChouChou-*`/`X-BabyFan-*`/`X-Kodomono-*`/`X-Mamanoco-*`/`X-Futafuta-*`/`X-Kiddyland-*`/`X-Bumbo-*`/`X-SkipHop-*`/`X-Cybex-*`/`X-Britax-*`/`X-MaxiCosi-*`/`X-Graco-*`/`X-Chicco-*`/`X-Evenflo-*`/`X-4moms-*`/`X-BabyDan-*`/`X-Babyzen-*`/`X-Stokke-*`/`X-Leander-*`/`X-Kidco-*`/`X-RecaroKids-*`/`X-LoveToDream-*`/`X-Aptamil-*`/`X-Similac-*` 等のベビー・子育て印自称が未検査**~~ **(解消済み)** | P2 | アカチャンホンポ/西松屋/ミキハウス 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_baby_marks` で検出、`baby_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 児印の自署を問え |
| D583 | ~~**`X-Hibiya-*`/`X-Hanacupid-*`/`X-AoyamaFlower-*`/`X-Hitohana-*`/`X-Sakaseru-*`/`X-HanaRe-*`/`X-BalloonShop-*`/`X-Hanagift-*`/`X-Fleuret-*`/`X-PremiumGarden-*`/`X-FirstFlower-*`/`X-AmanFlower-*`/`X-HibiyaKadan-*`/`X-1-800Flowers-*`/`X-ProFlowers-*`/`X-FTD-*`/`X-Teleflora-*`/`X-Interflora-*`/`X-BloomAndWild-*`/`X-FreddiesFlowers-*`/`X-TheBouqs-*`/`X-UrbanStems-*`/`X-Bloomon-*`/`X-EFlorist-*`/`X-SerenataFlowers-*`/`X-FlowerBud-*`/`X-Farmgirl-*`/`X-SendFlowers-*`/`X-FromYouFlowers-*`/`X-EnjoyFlowers-*`/`X-BloomsyBox-*`/`X-FieldBouquet-*`/`X-BotanyBox-*`/`X-FlyingFlowers-*`/`X-FlowerCard-*`/`X-PosyBouquet-*`/`X-PetalBox-*`/`X-LifullFlower-*`/`X-Hanamaru-*`/`X-Hanayoshi-*`/`X-FloristJapan-*`/`X-MotherDay-*`/`X-HanaOukoku-*`/`X-MerciBlossom-*`/`X-Orchidee-*`/`X-DahliaFlower-*`/`X-BlueJack-*`/`X-Mokuren-*`/`X-SakuraBloomy-*`/`X-HanaNoMura-*`/`X-Ohanashi-*`/`X-PetitHana-*`/`X-FlowerIs-*`/`X-HanaPrime-*`/`X-Floriado-*`/`X-FineFlowers-*`/`X-ArtistFlower-*`/`X-FlowerLand-*`/`X-FlowerKingdom-*`/`X-Hanasika-*`/`X-Kajuen-*` 等の花・フラワーギフト印自称が未検査**~~ **(解消済み)** | P2 | 日比谷花壇/花キューピット/Interflora 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_flower_marks` で検出、`flower_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 花印の自署を問え |
| D584 | ~~**`X-Bears-*`/`X-CaSy-*`/`X-Minimaid-*`/`X-Pinai-*`/`X-Taskaji-*`/`X-Osoujihonpo-*`/`X-Kajita-*`/`X-Kajitaku-*`/`X-Mitsume-*`/`X-MaggieMaid-*`/`X-Iekeeping-*`/`X-Okatazuke-*`/`X-Edai-*`/`X-Housekeeping-*`/`X-Umamori-*`/`X-Cathand-*`/`X-TokyoOsoji-*`/`X-Maruzyou-*`/`X-Arukaji-*`/`X-Rakumama-*`/`X-Kajiapo-*`/`X-Osoji-*`/`X-MerryMaid-*`/`X-DuskinMaid-*`/`X-MollyMaid-*`/`X-Homejoy-*`/`X-Handy-*`/`X-Takl-*`/`X-Maids-*`/`X-Tidy-*`/`X-Takuji-*`/`X-Hitosaji-*`/`X-Hatarako-*`/`X-Grapes-*`/`X-Bikubo-*`/`X-Sansei-*`/`X-Daikou-*`/`X-PickMe-*`/`X-HouseCall-*`/`X-Zehitomo-*`/`X-Kurashino-*`/`X-Mitibata-*`/`X-Odegawa-*`/`X-Osamade-*`/`X-HouseKeeper-*`/`X-Sumai-*`/`X-Cocole-*`/`X-Asumi-*`/`X-Rakuchin-*`/`X-Suki-*`/`X-Aizin-*`/`X-Osekkai-*` 等の家事代行・ハウスクリーニング印自称が未検査**~~ **(解消済み)** | P2 | ベアーズ/CaSy/おそうじ本舗 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_housekeeping_marks` で検出、`housekeeping_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 房印の自署を問え |
| D585 | ~~**`X-QVC-*`/`X-ShopChannel-*`/`X-Japanet-*`/`X-Bellemaison-*`/`X-Nissen-*`/`X-Cecile-*`/`X-Dinos-*`/`X-Scroll-*`/`X-CatalogHouse-*`/`X-ShopJapan-*`/`X-OakLawn-*`/`X-Image-*`/`X-PeachJohn-*`/`X-Belluna-*`/`X-Felissimo-*`/`X-Halmek-*`/`X-Senchikai-*`/`X-NihonOnegai-*`/`X-ShoppingChannel-*`/`X-TVShop-*`/`X-HSN-*`/`X-Evine-*`/`X-IdealWorld-*`/`X-Highland-*`/`X-TJC-*`/`X-Qoo10Shop-*`/`X-HomeShopping-*`/`X-RakutenIchibaShop-*`/`X-PlusShop-*`/`X-Ikkyu-*`/`X-SelectShop-*`/`X-Tsuhanshop-*`/`X-KatazukeClub-*`/`X-Nippan-*`/`X-Rakuno-*`/`X-Yumiku-*`/`X-Vantan-*`/`X-Stylecover-*`/`X-DHCShop-*`/`X-OtonaMuse-*`/`X-Rusia-*`/`X-Mikko-*`/`X-RyuRyu-*`/`X-Urara-*`/`X-Nolty-*`/`X-UrbanShop-*`/`X-Kumonoit-*`/`X-Sunao-*`/`X-Modus-*`/`X-Shimauma-*`/`X-PixelShop-*` 等の通販・TVショッピング印自称が未検査**~~ **(解消済み)** | P2 | QVC/ジャパネット/ニッセン 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_mailorder_marks` で検出、`mailorder_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 購印の自署を問え |
| D586 | ~~**`X-AichiLaw-*`/`X-TokyoMinerva-*`/`X-NihonPlum-*`/`X-DaiichiSogo-*`/`X-HomeWon-*`/`X-WithYou-*`/`X-Avance-*`/`X-Hibari-*`/`X-Sugiyama-*`/`X-GreenLeaf-*`/`X-Masuda-*`/`X-Licio-*`/`X-Kabarai-*`/`X-Saimuseiri-*`/`X-Hitotohito-*`/`X-FrontierLaw-*`/`X-KokoroNoMori-*`/`X-Shihoushoshi-*`/`X-JMAssociates-*`/`X-LegalPro-*`/`X-NihonSaimu-*`/`X-TokiwaLaw-*`/`X-ShinyoLaw-*`/`X-SaiseiLaw-*`/`X-HikariLaw-*`/`X-MatsuriLaw-*`/`X-ChuoLaw-*`/`X-FrontierAdvisors-*`/`X-Kanbe-*`/`X-OgawaLaw-*`/`X-TamaruyaLaw-*`/`X-AikoLaw-*`/`X-Reisui-*`/`X-Tomorrow-*`/`X-SunriseLaw-*`/`X-MiraiLaw-*`/`X-HopeLaw-*`/`X-RenaissanceLaw-*`/`X-HarvestLaw-*`/`X-ArchLaw-*`/`X-BaseLaw-*`/`X-HikoLaw-*`/`X-TokyoLaw-*`/`X-OsakaLaw-*`/`X-NagoyaLaw-*`/`X-Kabaraikin-*`/`X-KanyuLaw-*`/`X-SaimuShori-*`/`X-MinnaSaimu-*`/`X-ToshoLaw-*`/`X-UraraLaw-*`/`X-NihonLaw-*`/`X-GrandLaw-*`/`X-FujiLaw-*`/`X-YamatoLaw-*` 等の債務整理・過払い金印自称が未検査**~~ **(解消済み)** | P2 | 愛知司法書士/東京ミネルヴァ/アヴァンス 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_debtrelief_marks` で検出、`debtrelief_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 務印の自署を問え |
| D587 | ~~**`X-Yazuya-*`/`X-Egao-*`/`X-Kyusai-*`/`X-YamamotoKanpo-*`/`X-NatureMade-*`/`X-LifeSupplement-*`/`X-USANA-*`/`X-Orihiro-*`/`X-ItohKanpo-*`/`X-SuntoryWellness-*`/`X-AsahiFoods-*`/`X-Ogaland-*`/`X-FineJapan-*`/`X-MoriSupplement-*`/`X-Hifumi-*`/`X-Nunokame-*`/`X-Ebis-*`/`X-BelleSere-*`/`X-SeedComs-*`/`X-Fukumi-*`/`X-Grassju-*`/`X-AFC-*`/`X-NatureLife-*`/`X-HealthHelper-*`/`X-SupplementJP-*`/`X-KaigoSapri-*`/`X-VitaSapri-*`/`X-PuritansPride-*`/`X-NowFoods-*`/`X-Solgar-*`/`X-Thorne-*`/`X-LifeExtension-*`/`X-DoctorBest-*`/`X-Jarrow-*`/`X-Swanson-*`/`X-NaturesWay-*`/`X-GardenOfLife-*`/`X-MegaFood-*`/`X-RainbowLight-*`/`X-SourceNaturals-*`/`X-Nutrigold-*`/`X-Sundown-*`/`X-NatureBounty-*`/`X-Natrol-*`/`X-Caltrate-*`/`X-Centrum-*`/`X-OneADay-*`/`X-Estheliv-*`/`X-Heliom-*`/`X-Mynus-*`/`X-Yawata-*`/`X-Revon-*`/`X-HyaDuo-*`/`X-MenardSupp-*`/`X-PolaSupp-*`/`X-ShiseidoSupp-*`/`X-OrbisSupp-*` 等のサプリメント・健康食品印自称が未検査**~~ **(解消済み)** | P2 | やずや/えがお/ネイチャーメイド 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_supplement_marks` で検出、`supplement_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 滋印の自署を問え |
| D588 | ~~**`X-Crecla-*`/`X-AquaClara-*`/`X-CosmoWater-*`/`X-Frecious-*`/`X-PremiumWater-*`/`X-Urunon-*`/`X-Alpina-*`/`X-Kirala-*`/`X-OneWay-*`/`X-Nafiel-*`/`X-FujiNoYusui-*`/`X-ShinanoYusui-*`/`X-EcoWater-*`/`X-WaterBox-*`/`X-AmadanaWater-*`/`X-Locc-*`/`X-KiralaWater-*`/`X-MizuNoKagayaki-*`/`X-AlpesWater-*`/`X-FujiWater-*`/`X-Rakusui-*`/`X-FujiKyokusui-*`/`X-ShingenWater-*`/`X-WaterServer-*`/`X-KanadenWater-*`/`X-AquaWave-*`/`X-MizunoHikari-*`/`X-FamiPure-*`/`X-MizuLand-*`/`X-PureBlu-*`/`X-Kyoubun-*`/`X-AquaStyle-*`/`X-TokiWater-*`/`X-AquaCube-*`/`X-NomuWater-*`/`X-DydoWater-*`/`X-YamatoWater-*`/`X-DewLand-*`/`X-OyuMizu-*`/`X-SierraWater-*`/`X-MaruMizu-*`/`X-QuolofWater-*`/`X-AquaPartner-*`/`X-WaterStand-*`/`X-KiranoWater-*`/`X-HatoMizu-*`/`X-NipponMizu-*`/`X-MizuKawa-*`/`X-YuukiWater-*`/`X-Suigen-*`/`X-SpringMizu-*`/`X-FujiPure-*`/`X-ItoEnWater-*`/`X-Shizuku-*`/`X-OzekiWater-*`/`X-AsahiWater-*`/`X-MizuHi-*` 等のウォーターサーバー・宅配水印自称が未検査**~~ **(解消済み)** | P2 | クリクラ/アクアクララ/フレシャス 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_waterserver_marks` で検出、`waterserver_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 水印の自署を問え |
| D589 | ~~**`X-NihonMA-*`/`X-StrikeMA-*`/`X-MACP-*`/`X-Batonz-*`/`X-Tranbi-*`/`X-Atracs-*`/`X-MASoken-*`/`X-Ondec-*`/`X-ESNetworks-*`/`X-Inte-*`/`X-Fundbook-*`/`X-MATech-*`/`X-Succession-*`/`X-Shokibo-*`/`X-MAOnline-*`/`X-JMACenter-*`/`X-MAAdvisors-*`/`X-NihonJiba-*`/`X-ChushoMA-*`/`X-BizReachSuccession-*`/`X-MATrust-*`/`X-RecofMA-*`/`X-YukoMA-*`/`X-Manebi-*`/`X-JVCM-*`/`X-MatchPoint-*`/`X-TsugiTe-*`/`X-Keieisoken-*`/`X-ShoninMA-*`/`X-MAParners-*`/`X-Inforights-*`/`X-UsamiMA-*`/`X-StrategicM-*`/`X-KeitakuMA-*`/`X-MABridge-*`/`X-MiraiMA-*`/`X-ErnstMA-*`/`X-MAConsulting-*`/`X-CorrMA-*`/`X-AozoraMA-*`/`X-RiverMA-*`/`X-CraftMA-*`/`X-FukuiMA-*`/`X-TokyoMA-*`/`X-NipponBridge-*`/`X-AccelMA-*`/`X-BridgePartner-*`/`X-Kachidoki-*`/`X-SouzokuMA-*`/`X-KeisanMA-*`/`X-JitsumuMA-*`/`X-SogoMA-*`/`X-ShinsuiMA-*` 等の M&A・事業承継印自称が未検査**~~ **(解消済み)** | P2 | 日本M&Aセンター/ストライク/バトンズ/トランビ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_maadvisory_marks` で検出、`maadvisory_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 継印の自署を問え |
| D590 | ~~**`X-Raksul-*`/`X-Printpac-*`/`X-Graphic-*`/`X-Banfu-*`/`X-Irodori-*`/`X-Meishi21-*`/`X-Papuri-*`/`X-KingPrinters-*`/`X-Cocomite-*`/`X-PrintMall-*`/`X-NetPrintJP-*`/`X-PrintMarche-*`/`X-SpeedPrint-*`/`X-Kitamura-*`/`X-Jijinsha-*`/`X-Irori-*`/`X-PrintBuddy-*`/`X-Ashida-*`/`X-Primedia-*`/`X-Optimum-*`/`X-Pazza-*`/`X-Prijitsu-*`/`X-WePrint-*`/`X-OnPrint-*`/`X-BoxPrint-*`/`X-KinkoPrint-*`/`X-PrintMonster-*`/`X-Pixable-*`/`X-Moo-*`/`X-Vistaprint-*`/`X-Shutterfly-*`/`X-CanvaPrint-*`/`X-Printful-*`/`X-GotPrint-*`/`X-OvernightPrints-*`/`X-UPrinting-*`/`X-PrintPlace-*`/`X-Jukebox-*`/`X-48HourPrint-*`/`X-Printify-*`/`X-Gelato-*`/`X-PrintReleaf-*`/`X-FedexOffice-*`/`X-StaplesPrint-*`/`X-OfficeDepotPrint-*`/`X-Smartpress-*`/`X-PrintRunner-*`/`X-UPrint-*`/`X-Printingforless-*`/`X-Imbue-*`/`X-Zazzle-*`/`X-CafePress-*`/`X-Redbubble-*`/`X-Society6-*`/`X-Teepublic-*`/`X-Threadless-*`/`X-Spreadshop-*`/`X-PrintBest-*` 等の印刷・名刺通販印自称が未検査**~~ **(解消済み)** | P2 | ラクスル/プリントパック/Vistaprint 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_printing_marks` で検出、`printing_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 刷印の自署を問え |
| D591 | ~~**`X-Tsukui-*`/`X-Care21-*`/`X-SentCare-*`/`X-Solasto-*`/`X-Kiracare-*`/`X-MagokoroKaigo-*`/`X-CarePartner-*`/`X-ActCare-*`/`X-MiraiCare-*`/`X-GoodCare-*`/`X-SigmaShio-*`/`X-Hohoemi-*`/`X-JobMedleyKaigo-*`/`X-UrbanCare-*`/`X-Longterm-*`/`X-Nimpo-*`/`X-SeniorLife-*`/`X-Ekr-*`/`X-TsukuiStaff-*`/`X-TsukuiHouse-*`/`X-CareNeeds-*`/`X-Fukushi-*`/`X-FukushiWorker-*`/`X-Carema-*`/`X-NursingCare-*`/`X-KaigoGym-*`/`X-NursingHome-*`/`X-DayService-*`/`X-HomeKaigo-*`/`X-KaigoBaito-*`/`X-KaigoPartner-*`/`X-VisitingCare-*`/`X-Asuki-*`/`X-HomeService-*`/`X-KaigoShien-*`/`X-Yuai-*`/`X-OliveCare-*`/`X-Cocofump-*`/`X-FukushiSogo-*`/`X-Ikikai-*`/`X-Medicus-*`/`X-MedicalCare-*`/`X-DoHaKaigo-*`/`X-SupportLife-*`/`X-Sawayaka-*`/`X-Mimy-*`/`X-KaigoPhone-*`/`X-Withma-*`/`X-CareStyle-*`/`X-HumanCare-*`/`X-MotherCare-*`/`X-Tsubomi-*`/`X-OrangeCare-*`/`X-HidamariCare-*`/`X-ShinwaKaigo-*`/`X-SmileKaigo-*`/`X-KokoroKaigo-*`/`X-RivaKaigo-*`/`X-HarmonyCare-*`/`X-MaruKaigo-*` 等の介護・ケアサービス印自称が未検査**~~ **(解消済み)** | P2 | ツクイ/ケア21/ソラスト 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_eldercare_marks` で検出、`eldercare_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 介印の自署を問え |
| D592 | ~~**`X-HokenNoMadoguchi-*`/`X-HokenMinoshi-*`/`X-HokenClinic-*`/`X-ManeDoc-*`/`X-HokenSoudan-*`/`X-HokenSenka-*`/`X-HokenIchiba-*`/`X-HokenTerrace-*`/`X-HokenHouse-*`/`X-HokenMammoth-*`/`X-MitsubachiHoken-*`/`X-Boutatsu-*`/`X-HokenBuffet-*`/`X-HokenHyakka-*`/`X-HokenConnect-*`/`X-LifullHoken-*`/`X-NiaeruHoken-*`/`X-IryoHoken-*`/`X-GanHoken-*`/`X-NinshinHoken-*`/`X-KodomoHoken-*`/`X-PetHoken-*`/`X-GakueiHoken-*`/`X-RetirementHoken-*`/`X-MitumoriHoken-*`/`X-CompareHoken-*`/`X-HokenReview-*`/`X-HokenAdvice-*`/`X-HokenDesign-*`/`X-HokenSelect-*`/`X-HokenFair-*`/`X-HokenGate-*`/`X-HokenConsult-*`/`X-HokenLabo-*`/`X-HokenMimimoto-*`/`X-HokenNavi-*`/`X-MyHoken-*`/`X-HokenGarden-*`/`X-HokenSquare-*`/`X-HokenStage-*`/`X-HokenSken-*`/`X-HokenLine-*`/`X-HokenPro-*`/`X-HokenNet-*`/`X-HokenFirst-*`/`X-HokenPocket-*`/`X-HokenPlanet-*`/`X-HokenSpace-*`/`X-HokenDai-*`/`X-HokenDono-*`/`X-HokenHiroba-*`/`X-HokenJuku-*`/`X-HokenMint-*`/`X-HokenPia-*`/`X-HokenSalon-*`/`X-HokenStyle-*`/`X-HokenTable-*`/`X-HokenVoice-*`/`X-HokenWindow-*`/`X-HokenWorld-*` 等の保険相談・比較印自称が未検査**~~ **(解消済み)** | P2 | ほけんの窓口/保険見直し本舗/マネードクター 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_insconsult_marks` で検出、`insconsult_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 保印の自署を問え |
| D593 | ~~**`X-Moppy-*`/`X-PointIncome-*`/`X-Hapitas-*`/`X-Gendama-*`/`X-Chobirich-*`/`X-PointTown-*`/`X-ECNavi-*`/`X-LifeMedia-*`/`X-PointAnytime-*`/`X-GetMoney-*`/`X-Warau-*`/`X-Sugotama-*`/`X-Powl-*`/`X-GPoint-*`/`X-PointLand-*`/`X-Macroidail-*`/`X-CoinOffer-*`/`X-OkaneMochi-*`/`X-PointFunnel-*`/`X-PointRibon-*`/`X-SumiPoint-*`/`X-PointWorld-*`/`X-PointBridge-*`/`X-PointFlow-*`/`X-Milama-*`/`X-Potora-*`/`X-MoneyTicket-*`/`X-PointOK-*`/`X-PointHunter-*`/`X-KozukaiPoint-*`/`X-PointStar-*`/`X-PointFan-*`/`X-PointGo-*`/`X-PointUp-*`/`X-PointDeals-*`/`X-Poita-*`/`X-RakutenPoint-*`/`X-KakuPoint-*`/`X-PointMessage-*`/`X-PointMail-*`/`X-PointMini-*`/`X-PointRace-*`/`X-ChibiPoint-*`/`X-PointGuide-*`/`X-Poicha-*`/`X-PointCatalog-*`/`X-PointStore-*`/`X-PotoraPoint-*`/`X-HapitasMini-*`/`X-PointTownship-*`/`X-PointSale-*`/`X-PointParadise-*`/`X-Gendamita-*`/`X-EbiPoint-*`/`X-NekoPoint-*` 等のポイ活・お小遣いサイト印自称が未検査**~~ **(解消済み)** | P2 | モッピー/ハピタス/げん玉 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_pointkatsu_marks` で検出、`pointkatsu_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 稼印の自署を問え |
| D594 | ~~**`X-Rirakuru-*`/`X-Raffine-*`/`X-Temomin-*`/`X-KaradaFactory-*`/`X-Manistare-*`/`X-Rafure-*`/`X-Asubi-*`/`X-Mukatamu-*`/`X-Toraibu-*`/`X-Ribafi-*`/`X-Bantomiere-*`/`X-Taraso-*`/`X-MassagePlaza-*`/`X-FootJoy-*`/`X-Ashiraku-*`/`X-Temonigiri-*`/`X-TemomiLabo-*`/`X-BodyTune-*`/`X-Momivale-*`/`X-ChiroSuiden-*`/`X-MominoTsuchi-*`/`X-Tenowa-*`/`X-Hogushite-*`/`X-KaradaPlus-*`/`X-Rirakuya-*`/`X-Momitei-*`/`X-MomiYa-*`/`X-Genkido-*`/`X-Tsuyoshi-*`/`X-Nidanashi-*`/`X-MasajiKun-*`/`X-Hogusubi-*`/`X-Riraku-*`/`X-YutoriKan-*`/`X-Otenami-*`/`X-Ubub-*`/`X-Chiryoen-*`/`X-BodyLab-*`/`X-FootSalon-*`/`X-RefleKaikan-*`/`X-ItokiKaikan-*`/`X-MomiSukki-*`/`X-Rakua-*`/`X-Fumino-*`/`X-AshiMomi-*`/`X-NagomiTei-*`/`X-ShiatsuKan-*`/`X-AcuRetreat-*`/`X-SpaRise-*`/`X-MeroPeach-*`/`X-Nemomi-*`/`X-Hoguretu-*`/`X-TeShin-*`/`X-Hogureba-*`/`X-MomiLabo-*`/`X-RilakSPA-*`/`X-SoreEgao-*`/`X-KaradaRaku-*`/`X-FuwaRaku-*` 等のマッサージ・整体・リラク印自称が未検査**~~ **(解消済み)** | P2 | りらくる/ラフィネ/てもみん 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_massage_marks` で検出、`massage_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 揉印の自署を問え |
| D595 | ~~**`X-TimesPark-*`/`X-Times24-*`/`X-MitsuRepark-*`/`X-NPC24H-*`/`X-ApplePark-*`/`X-TimesCar-*`/`X-NPCParking-*`/`X-Parca-*`/`X-WisdomCar-*`/`X-ELeaf-*`/`X-Seiyaken-*`/`X-NipponParking-*`/`X-ParkJPN-*`/`X-MiyamaPark-*`/`X-ParkMoto-*`/`X-MotoPark-*`/`X-ParkingLot-*`/`X-CoinPark-*`/`X-YorozuPark-*`/`X-SFC-Park-*`/`X-AoiPark-*`/`X-FudoPark-*`/`X-MotomachiPark-*`/`X-TokyoPark-*`/`X-NambaPark-*`/`X-KobePark-*`/`X-OsakaPark-*`/`X-NagoyaPark-*`/`X-SapporoPark-*`/`X-FukuokaPark-*`/`X-KanazawaPark-*`/`X-SendaiPark-*`/`X-HiroshimaPark-*`/`X-KitaPark-*`/`X-MinamiPark-*`/`X-RoutePark-*`/`X-MultiPark-*`/`X-StationPark-*`/`X-AirportPark-*`/`X-CenterPark-*`/`X-ParkYourCar-*`/`X-CarPark-*`/`X-OffStreet-*`/`X-InnerPark-*`/`X-ZonePark-*`/`X-RakudaPark-*`/`X-MotoChin-*`/`X-ValleyPark-*`/`X-MotoGate-*`/`X-ParkMate-*`/`X-MotoZone-*`/`X-ParkingNet-*`/`X-ParkingLab-*`/`X-ParkOnline-*`/`X-DigitalPark-*`/`X-SmartPark-*`/`X-MyParking-*` 等の駐車場・コインパーキング印自称が未検査**~~ **(解消済み)** | P2 | タイムズ/三井のリパーク/NPC24H 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_parking_marks` で検出、`parking_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 停印の自署を問え |
| D596 | ~~**`X-Isejingu-*`/`X-Meijijingu-*`/`X-IzumoTaisha-*`/`X-FushimiInari-*`/`X-Sensoji-*`/`X-Kinkakuji-*`/`X-Kiyomizudera-*`/`X-Todaiji-*`/`X-Koyasan-*`/`X-Hieizan-*`/`X-Zenkoji-*`/`X-Naritasan-*`/`X-Dazaifu-*`/`X-SumiyoshiTaisha-*`/`X-AtsutaJingu-*`/`X-HikawaJinja-*`/`X-HiedaJinja-*`/`X-Tsurugaoka-*`/`X-KitanoTenmangu-*`/`X-Itsukushima-*`/`X-SuwaTaisha-*`/`X-KashimaJingu-*`/`X-KatoriJingu-*`/`X-Ishikiri-*`/`X-UsaJingu-*`/`X-YahikoJinja-*`/`X-Shirahige-*`/`X-KetaTaisha-*`/`X-KagoshimaJingu-*`/`X-MotoIse-*`/`X-Konpira-*`/`X-OyamaAfuri-*`/`X-Kunozan-*`/`X-Toshogu-*`/`X-Rinnoji-*`/`X-Chusonji-*`/`X-Motsuji-*`/`X-Zuiganji-*`/`X-Eiheiji-*`/`X-Sojiji-*`/`X-Chionin-*`/`X-HigashiHonganji-*`/`X-NishiHonganji-*`/`X-Tenryuji-*`/`X-Nanzenji-*`/`X-Daitokuji-*`/`X-Myoshinji-*`/`X-Kenninji-*`/`X-Tofukuji-*`/`X-Ryoanji-*`/`X-Ginkakuji-*`/`X-Saihoji-*`/`X-Horyuji-*`/`X-Yakushiji-*`/`X-Toshodaiji-*`/`X-Saidaiji-*`/`X-Shitennoji-*`/`X-Katsuoji-*`/`X-Nakayamadera-*`/`X-Zojoji-*`/`X-TsukijiHongwanji-*` 等の神社仏閣・宗教印自称が未検査**~~ **(解消済み)** | P2 | 伊勢神宮/明治神宮/出雲大社 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_shrine_marks` で検出、`shrine_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 社印の自署を問え |
| D597 | ~~**`X-WeWork-*`/`X-Regus-*`/`X-Servcorp-*`/`X-CompassOffice-*`/`X-BusinessAirport-*`/`X-ExpertOffice-*`/`X-Resonance-*`/`X-TKP-*`/`X-DEFHub-*`/`X-Spaces-*`/`X-AntreSalon-*`/`X-IiOffice-*`/`X-H1T-*`/`X-WorkingSwitch-*`/`X-CoworkingSpot-*`/`X-RentalMeeting-*`/`X-RoomShare-*`/`X-OfficeShare-*`/`X-DropIn-*`/`X-ShareOffice-*`/`X-OfficePass-*`/`X-DeskPass-*`/`X-OfficeAnywhere-*`/`X-WorkationSpot-*`/`X-OfficeSuite-*`/`X-MeetingRoomPro-*`/`X-ConferenceRoomHub-*`/`X-WorkLounge-*`/`X-RemoteWorkHub-*`/`X-SatelliteOffice-*`/`X-OfficeRental-*`/`X-CoWorkHub-*`/`X-WorkFlex-*`/`X-OpenOfficeNet-*`/`X-SharedOffice-*`/`X-WorkBox-*`/`X-MeetingHub-*`/`X-RoomRental-*`/`X-OfficeBase-*`/`X-TeleworkHub-*`/`X-OfficeMetro-*`/`X-WorkPlaceNet-*`/`X-CoWorkSpace-*`/`X-OfficeLounge-*`/`X-BizAirport-*`/`X-OfficePort-*`/`X-WorkNest-*`/`X-OfficeHive-*`/`X-ShareDesk-*`/`X-HotDesk-*`/`X-BoothRental-*`/`X-PodiumOffice-*`/`X-OfficeLink-*`/`X-DeskNet-*`/`X-CoworkNet-*`/`X-OfficeGate-*`/`X-WorkGate-*`/`X-OfficeLoop-*` 等のコワーキング・貸会議室印自称が未検査**~~ **(解消済み)** | P2 | WeWork/Regus/Servcorp 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_coworking_marks` で検出、`coworking_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 働印の自署を問え |
| D598 | ~~**`X-Freee-*`/`X-MoneyForward-*`/`X-Yayoi-*`/`X-TKC-*`/`X-PCASoft-*`/`X-KanjoBugyo-*`/`X-JDL-*`/`X-KaikeiO-*`/`X-Tsukael-*`/`X-Misoca-*`/`X-Sweep-*`/`X-Zeirishi-*`/`X-Shinkoku-*`/`X-KakuteiShinkoku-*`/`X-DrakeTax-*`/`X-Lacerte-*`/`X-ProSeries-*`/`X-UltraTax-*`/`X-TaxSlayer-*`/`X-JacksonHewitt-*`/`X-LibertyTax-*`/`X-TaxReturn-*`/`X-RefundTax-*`/`X-KanpuTax-*`/`X-TaxHelper-*`/`X-MyTax-*`/`X-IncomeTax-*`/`X-CorpTax-*`/`X-Bookkeeping-*` 等の会計ソフト・税務申告印自称が未検査**~~ **(解消済み)** | P2 | freee/マネーフォワード/弥生会計/TKC 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_taxfiling_marks` で検出、`taxfiling_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 税印の自署を問え |
| D599 | ~~**`X-PGM-*`/`X-Accordia-*`/`X-TaiheiyoClub-*`/`X-JumboGolf-*`/`X-GolfNow-*`/`X-TsuruyaGolf-*`/`X-NikiGolf-*`/`X-Golf5-*`/`X-AlpenGolf-*`/`X-MizunoGolf-*`/`X-HonmaGolf-*`/`X-BridgestoneGolf-*`/`X-VictoriaGolf-*`/`X-PrestigeGC-*`/`X-TomeiCC-*`/`X-TotsukaCC-*`/`X-NagoyaGC-*`/`X-ChibaGC-*`/`X-GolfDigest-*`/`X-GolfPartner-*`/`X-FestivalGolf-*`/`X-GolfValue-*`/`X-Kasumigaseki-*`/`X-KawanaGC-*`/`X-NaruoGC-*`/`X-HironoGC-*`/`X-TokyoGC-*`/`X-AsamaGC-*`/`X-FujiGC-*`/`X-SenumaGC-*`/`X-OaraiGC-*`/`X-TopGolf-*`/`X-DrivingRange-*`/`X-IndoorGolf-*`/`X-SimGolf-*`/`X-GolfLesson-*`/`X-CountryClub-*`/`X-TeeTime-*` 等のゴルフ場・練習場印自称が未検査**~~ **(解消済み)** | P2 | PGM/アコーディア/GolfNow 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_golfcourse_marks` で検出、`golfcourse_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 場印の自署を問え |
| D600 | ~~**`X-Joshuya-*`/`X-Casting-*`/`X-Tsurigu-*`/`X-FishingYu-*`/`X-DaiwaSeiko-*`/`X-Gamakatsu-*`/`X-Megabass-*`/`X-Jackall-*`/`X-Issei-*`/`X-Zappu-*`/`X-OSP-*`/`X-EvergreenFishing-*`/`X-Marukyu-*`/`X-Sasame-*`/`X-OwnerHook-*`/`X-Varivas-*`/`X-Sunline-*`/`X-TorayFishing-*`/`X-DuelFishing-*`/`X-YoZuri-*`/`X-MariaFishing-*`/`X-TackleBerry-*`/`X-BunBunTsurigu-*`/`X-PointTsurigu-*`/`X-Fisherman-*`/`X-FlyFishing-*`/`X-Tenkara-*`/`X-BoatFishing-*`/`X-FishingMaru-*`/`X-TsuriMaru-*` 等の釣具・フィッシング印自称が未検査**~~ **(解消済み)** | P2 | 上州屋/キャスティング/ダイワ精工 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_fishing_marks` で検出、`fishing_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 釣印の自署を問え |
| D601 | ~~**`X-Hakuyosha-*`/`X-PonyCleaning-*`/`X-HopeCleaning-*`/`X-CleanKing-*`/`X-Sentakubin-*`/`X-Linavis-*`/`X-Kireina-*`/`X-DeaCleaning-*`/`X-FranceYa-*`/`X-PajamaCleaning-*`/`X-KuriRaba-*`/`X-Lenet-*`/`X-CleaningMonster-*`/`X-MyCleaning-*`/`X-KuriEpan-*`/`X-Tosho-*`/`X-Mammy-*`/`X-Kurie-*`/`X-Sansuisha-*`/`X-Whity-*`/`X-RebonCleaning-*`/`X-PontCleaning-*`/`X-CleaningDebut-*`/`X-KuruPlus-*`/`X-Swany-*`/`X-YuukiCleaning-*`/`X-Fuurin-*`/`X-KireiOukoku-*`/`X-CleanLife-*`/`X-HappyCleaning-*`/`X-SankoCleaning-*`/`X-CleaningExpress-*`/`X-SentakuYa-*`/`X-CleaningPro-*`/`X-DepotCleaning-*`/`X-Cleaning24-*`/`X-SumaClean-*`/`X-CleanNote-*`/`X-RoyalClean-*`/`X-LuxuryClean-*`/`X-BridalClean-*`/`X-SuitClean-*`/`X-FutonClean-*`/`X-KutsuClean-*`/`X-BagClean-*`/`X-FurClean-*`/`X-LeatherClean-*` 等のクリーニング・宅配洗濯印自称が未検査**~~ **(解消済み)** | P2 | 白洋舎/ポニークリーニング/せんたく便 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_cleaning_marks` で検出、`cleaning_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 濯印の自署を問え |
| D602 | ~~**`X-Caldo-*`/`X-ZenPlace-*`/`X-Loive-*`/`X-HotYoga-*`/`X-StudioYoga-*`/`X-YogaWorks-*`/`X-YogaJaya-*`/`X-Bikram-*`/`X-YogaLab-*`/`X-BestBody-*`/`X-PilatesK-*`/`X-UrbanPilates-*`/`X-StudioPilates-*`/`X-NamasteYoga-*`/`X-YogaRoom-*`/`X-BeyondYoga-*`/`X-AloMoves-*`/`X-GloYoga-*`/`X-YogaInternational-*`/`X-CorePowerYoga-*`/`X-PureYoga-*`/`X-YogaSix-*`/`X-HotYogaClub-*`/`X-SunYoga-*`/`X-MoonYoga-*`/`X-YinYoga-*`/`X-KundaliniYoga-*`/`X-AshtangaYoga-*`/`X-HathaYoga-*`/`X-IyengarYoga-*`/`X-RestorativeYoga-*`/`X-VinyasaYoga-*`/`X-AerialYoga-*`/`X-MamaYoga-*`/`X-MaternityYoga-*`/`X-SeniorYoga-*`/`X-KidsYoga-*`/`X-OnlineYoga-*`/`X-HomeYoga-*`/`X-YogaLesson-*`/`X-YogaInstructor-*`/`X-YogaSchool-*`/`X-YogaFesta-*` 等のヨガ・ピラティス印自称が未検査**~~ **(解消済み)** | P2 | カルド/zen place/ロイブ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_yoga_marks` で検出、`yoga_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 瑜印の自署を問え |
| D603 | ~~**`X-ShogiWars-*`/`X-ShogiClub24-*`/`X-IgoNet-*`/`X-NihonKiin-*`/`X-KansaiKiin-*`/`X-81Dojo-*`/`X-Pandanet-*`/`X-KGSGo-*`/`X-OGSGo-*`/`X-FoxGo-*`/`X-TygemGo-*`/`X-ShogiQuest-*`/`X-ShogiDojo-*`/`X-IgoQuest-*`/`X-GoQuest-*`/`X-Goseki-*`/`X-ShogiTaikai-*`/`X-ShogiKentei-*`/`X-ShogiAcademy-*`/`X-BoardGameCafe-*`/`X-BGG-*`/`X-YellowSubmarine-*`/`X-JellyJellyCafe-*`/`X-Catan-*`/`X-Meeple-*`/`X-Dominion-*`/`X-Carcassonne-*`/`X-TicketToRide-*`/`X-Pandemic-*`/`X-Azul-*`/`X-Splendor-*`/`X-7Wonders-*`/`X-Agricola-*`/`X-Terraforming-*`/`X-Gloomhaven-*`/`X-Wingspan-*`/`X-RootGame-*`/`X-Scythe-*`/`X-TwilightStruggle-*`/`X-BrassBirmingham-*`/`X-ArkNova-*`/`X-TCGCafe-*` 等の将棋・囲碁・ボードゲーム印自称が未検査**~~ **(解消済み)** | P2 | 将棋ウォーズ/将棋倶楽部24/日本棋院 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_boardgame_marks` で検出、`boardgame_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 棋印の自署を問え |
| D604 | ~~**`X-Photoback-*`/`X-Albus-*`/`X-Dotti-*`/`X-Asukabook-*`/`X-DreamPages-*`/`X-PhotobookJP-*`/`X-Caine-*`/`X-Kinekawa-*`/`X-Fuful-*`/`X-PhotoRevo-*`/`X-Picpic-*`/`X-Photocopi-*`/`X-MyPhotobook-*`/`X-FamilyAlbum-*`/`X-Memolee-*`/`X-PhotobookStore-*`/`X-Pripri-*`/`X-AlbumCube-*`/`X-PhotoPri-*`/`X-OmoideBako-*`/`X-PrintStudio-*`/`X-FujifilmAlbum-*`/`X-ShinyPrint-*`/`X-FotoKite-*`/`X-PhotoPiece-*`/`X-IrodoriPrint-*`/`X-Tanreisha-*`/`X-FilmScan-*`/`X-NegaScan-*`/`X-PhotoLab-*`/`X-FilmDev-*`/`X-PrintPhoto-*`/`X-HappyPrint-*`/`X-SmilePrint-*`/`X-OmoidePrint-*`/`X-KidsPhoto-*`/`X-BabyPhoto-*`/`X-WeddingPhoto-*`/`X-SchoolPhoto-*`/`X-AlbumShare-*`/`X-PhotoShare-*`/`X-MemorialPhoto-*`/`X-SnapshotPhoto-*`/`X-PhotoCalendar-*`/`X-PhotoGift-*`/`X-PhotoMug-*`/`X-PhotoCanvas-*`/`X-PhotoPanel-*`/`X-PhotoFrame-*`/`X-PhotoCard-*`/`X-PhotoSeal-*`/`X-PhotoSticker-*`/`X-PhotoKeychain-*` 等の写真プリント・フォトブック印自称が未検査**~~ **(解消済み)** | P2 | Photoback/ALBUS/ドッティ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_photoprint_marks` で検出、`photoprint_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 像印の自署を問え |
| D605 | ~~**`X-YotsuyaOhtsuka-*`/`X-Eikoh-*`/`X-Meikoh-*`/`X-TryJyuku-*`/`X-WasedaAcademy-*`/`X-Nichinoken-*`/`X-Sapix-*`/`X-Ichishin-*`/`X-Rinkai-*`/`X-Shuei-*`/`X-Surara-*`/`X-ZKai-*`/`X-Hamagakuen-*`/`X-NozomiGakuen-*`/`X-Tetsuryokukai-*`/`X-YoyogiSeminar-*`/`X-EnaJyuku-*`/`X-IttoJyuku-*`/`X-Jukucho-*`/`X-Jyukunavi-*`/`X-ScolaJyuku-*`/`X-DrSeminar-*`/`X-KobetsuShido-*`/`X-Katekyo-*`/`X-HomeTeacher-*`/`X-MeikoGijuku-*`/`X-AsahiJyuku-*`/`X-Jishin-*`/`X-Jyuken-*`/`X-Nyushi-*`/`X-GakushuJyuku-*`/`X-OnlineJyuku-*`/`X-SwimSchool-*`/`X-BalletSchool-*` 等の学習塾・予備校印自称が未検査**~~ **(解消済み)** | P2 | 四谷大塚/栄光/日能研 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_jyuku_marks` で検出、`jyuku_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 塾印の自署を問え |
| D606 | ~~**`X-Kokuyo-*`/`X-PlusStationery-*`/`X-SakuraCraypas-*`/`X-Pentel-*`/`X-MitsubishiPencil-*`/`X-PilotPen-*`/`X-Tombow-*`/`X-Staedtler-*`/`X-FaberCastell-*`/`X-HiTecC-*`/`X-Frixion-*`/`X-KuruToga-*`/`X-Emott-*`/`X-Shachihata-*`/`X-Hobonichi-*`/`X-HighTide-*`/`X-Kuretake-*`/`X-Ochibi-*`/`X-Sekaido-*`/`X-KingJim-*`/`X-Tanosee-*`/`X-CampusNote-*`/`X-DotLiner-*`/`X-Sarasa-*`/`X-Jetstream-*`/`X-Energel-*`/`X-Acroball-*`/`X-DelGuard-*`/`X-DrGrip-*`/`X-MonoEraser-*`/`X-TapeGlue-*`/`X-Norino-*`/`X-LooseLeaf-*`/`X-ClearFile-*`/`X-RingFile-*`/`X-PenCase-*`/`X-CuttingMat-*`/`X-CardFile-*` 等の文房具・画材印自称が未検査**~~ **(解消済み)** | P2 | コクヨ/ぺんてる/三菱鉛筆 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_stationery_marks` で検出、`stationery_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 筆印の自署を問え |
| D607 | ~~**`X-Zaim-*`/`X-Kakebo-*`/`X-OsushiKakeibo-*`/`X-WealthNavi-*`/`X-MoneyTree-*`/`X-Gridy-*`/`X-Kaneyo-*`/`X-Osarafu-*`/`X-DrWallet-*`/`X-MoneyReco-*`/`X-Kakeico-*`/`X-MoneySquare-*`/`X-Kakeibon-*`/`X-Folio-*`/`X-Theo-*`/`X-RoboPro-*`/`X-WealthAdvisor-*`/`X-PayPayAssets-*`/`X-SBIWealth-*`/`X-RakutenToushi-*`/`X-TsumitateNavi-*`/`X-NISA-*`/`X-IDeCo-*`/`X-AssetView-*`/`X-PortfolioView-*`/`X-HouseholdBook-*`/`X-BudgetBook-*`/`X-ExpenseNote-*`/`X-SpendingTracker-*`/`X-BudgetPlanner-*`/`X-SavingGoal-*`/`X-MoneyDiary-*`/`X-ShisanKanri-*`/`X-KakeiPro-*`/`X-MoneyLog-*`/`X-KakeiboApp-*`/`X-BokinApp-*`/`X-ChokinApp-*`/`X-TsumitateApp-*`/`X-ToushiApp-*`/`X-PointAssets-*`/`X-ReciptScan-*`/`X-ReciptOCR-*`/`X-SeikyuKanri-*`/`X-ShiharaiKanri-*`/`X-KakeiReport-*`/`X-BudgetReport-*`/`X-AssetReport-*`/`X-FinReport-*` 等の家計簿・資産管理アプリ印自称が未検査**~~ **(解消済み)** | P2 | Zaim/WealthNavi/Moneytree 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_budgetapp_marks` で検出、`budgetapp_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 簿印の自署を問え |
| D608 | ~~**`X-Musee-*`/`X-TBC-*`/`X-Kireimo-*`/`X-GinzaCalla-*`/`X-ShonanHiyou-*`/`X-GorillaClinic-*`/`X-Erucenne-*`/`X-SlimBeauty-*`/`X-TakanoYuri-*`/`X-Mispa-*`/`X-DandyHouse-*`/`X-MensTBC-*`/`X-ShinagawaHiyou-*`/`X-Joumoto-*`/`X-Takasu-*`/`X-RizeClinic-*`/`X-AliciaClinic-*`/`X-Strash-*`/`X-C3Esthe-*`/`X-Koihada-*`/`X-Lacoco-*`/`X-Eminal-*`/`X-JibunClinic-*`/`X-FureaClinic-*`/`X-SBCShonan-*`/`X-TokyoBiyo-*`/`X-HifuKa-*`/`X-BiyoIin-*`/`X-MedicalEpilation-*`/`X-DatsumouSalon-*`/`X-LaserHair-*`/`X-KireiClinic-*`/`X-BiyoClinic-*`/`X-EstheSalon-*`/`X-EstheNavi-*`/`X-SalonNavi-*`/`X-YaseSalon-*`/`X-DietSalon-*`/`X-FacialSalon-*`/`X-BridalEsthe-*`/`X-MensEsthe-*`/`X-LadiesEsthe-*`/`X-EstheClinic-*` 等のエステ・脱毛・美容クリニック印自称が未検査**~~ **(解消済み)** | P2 | ミュゼ/TBC/キレイモ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_esthe_marks` で検出、`esthe_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 嬢印の自署を問え |
| D609 | ~~**`X-BikeO-*`/`X-RedBaronMoto-*`/`X-NirinKan-*`/`X-BikeKan-*`/`X-HondaBike-*`/`X-KawasakiBike-*`/`X-YamahaBike-*`/`X-SuzukiBike-*`/`X-Harley-*`/`X-Ducati-*`/`X-BMWMoto-*`/`X-KTMMoto-*`/`X-TriumphMoto-*`/`X-Aprilia-*`/`X-MVAgusta-*`/`X-RoyalEnfield-*`/`X-Bimota-*`/`X-HusqvarnaMoto-*`/`X-Vespa-*`/`X-Piaggio-*`/`X-Adiva-*`/`X-RideZ-*`/`X-MotorcycleShop-*`/`X-BikeShop-*`/`X-NirinSha-*`/`X-MotoTouring-*`/`X-MotoCamp-*`/`X-MotoPark-*`/`X-HelmetShop-*`/`X-Arai-*`/`X-Shoei-*`/`X-OgkKabuto-*`/`X-WinsHelmet-*`/`X-Komine-*`/`X-RSTaichi-*`/`X-Hyod-*`/`X-Kushitani-*`/`X-PowerAge-*`/`X-Marushin-*`/`X-DaytonaBike-*`/`X-KijimaParts-*`/`X-TanaxShokai-*`/`X-DRCMoto-*`/`X-EnduranceMoto-*`/`X-WebikeNews-*`/`X-MotoRaku-*`/`X-MotoAuction-*`/`X-BikeKing-*`/`X-BikeMarche-*`/`X-MotoNavi-*`/`X-BikeNavi-*` 等のバイク・二輪印自称が未検査**~~ **(解消済み)** | P2 | バイク王/Harley/Ducati 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_bike_marks` で検出、`bike_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 騎印の自署を問え |
| D610 | ~~**`X-Fender-*`/`X-Gibson-*`/`X-Ibanez-*`/`X-ESPGuitars-*`/`X-Takamine-*`/`X-MartinGuitar-*`/`X-TaylorGuitar-*`/`X-PRSGuitars-*`/`X-MoonGuitar-*`/`X-GrecoGuitars-*`/`X-TokaiGuitars-*`/`X-FujigenGuitar-*`/`X-MomoseGuitars-*`/`X-SugiGuitars-*`/`X-IkebeGakki-*`/`X-MikiGakki-*`/`X-YamanoGakki-*`/`X-KurosawaGakki-*`/`X-IshibashiGakki-*`/`X-OchanomizuGakki-*`/`X-SoundMesse-*`/`X-DrSound-*`/`X-BeatKinosato-*`/`X-WatanabeGakki-*`/`X-SeasideGakki-*`/`X-EgawaGakki-*`/`X-YamahaGakki-*`/`X-KawaiGakki-*`/`X-MatsumotoGakki-*`/`X-OngakuKan-*`/`X-GakkiCenter-*`/`X-GakkiNavi-*`/`X-GuitarPlanet-*`/`X-BassCellar-*`/`X-DrumStation-*`/`X-DrummerParadise-*`/`X-PianoPlaza-*`/`X-PianoShop-*`/`X-KeyboardShop-*`/`X-SynthShop-*`/`X-DTMStation-*`/`X-DTMNavi-*`/`X-RecGakki-*`/`X-StudioGakki-*`/`X-BandGakki-*`/`X-ViolinShop-*`/`X-BrassShop-*`/`X-TrumpetShop-*`/`X-SaxShop-*`/`X-ClarinetShop-*`/`X-FluteShop-*`/`X-DrumShop-*`/`X-PercussionShop-*`/`X-ElectricGuitar-*`/`X-BassGuitar-*`/`X-UkuleleShop-*` 等の楽器・DTM印自称が未検査**~~ **(解消済み)** | P2 | Fender/Gibson/イケベ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_instrument_marks` で検出、`instrument_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 弦印の自署を問え |
| D611 | ~~**`X-UCan-*`/`X-TACShool-*`/`X-OharaSchool-*`/`X-LECShikaku-*`/`X-Creair-*`/`X-Foresight-*`/`X-Studing-*`/`X-Agaroot-*`/`X-HumanAcademy-*`/`X-ShikakuGetto-*`/`X-BokiSchool-*`/`X-TakkenSchool-*`/`X-SharoshiSchool-*`/`X-GyoseiSchool-*`/`X-ShihoshoshiSchool-*`/`X-FPSchool-*`/`X-ItPassport-*`/`X-ShikakuTaizen-*`/`X-ShikakuDaigaku-*`/`X-ShikakuChannel-*`/`X-ShikakuKing-*`/`X-ShikakuNavi-*`/`X-ManseiShikaku-*`/`X-ShikakuMaster-*`/`X-SomuKentei-*`/`X-BusinessKentei-*`/`X-MosKentei-*`/`X-ToeicSchool-*`/`X-EikenKentei-*`/`X-Kanken-*`/`X-Suuken-*`/`X-ZenkenKentei-*`/`X-HokenKentei-*`/`X-OfficeKentei-*`/`X-WebDesignKentei-*`/`X-ColorKentei-*`/`X-FashionKentei-*`/`X-FoodKentei-*`/`X-SakeKentei-*`/`X-WineKentei-*`/`X-CoffeeKentei-*`/`X-TeaKentei-*`/`X-FortuneKentei-*`/`X-PetKentei-*`/`X-NailKentei-*`/`X-CleaningKentei-*`/`X-StorageKentei-*`/`X-HealthKentei-*`/`X-MentalKentei-*`/`X-WordKentei-*`/`X-EnglishKentei-*`/`X-ItKentei-*`/`X-StatKentei-*`/`X-GyoumuKentei-*`/`X-LegalKentei-*`/`X-KaigoKentei-*`/`X-IryoKentei-*`/`X-KangoKentei-*` 等の資格スクール・通信講座印自称が未検査**~~ **(解消済み)** | P2 | ユーキャン/TAC/大原 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_license_marks` で検出、`license_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 検印の自署を問え |
| D612 | ~~**`X-RyugakuJournal-*`/`X-SeikoRyugaku-*`/`X-RyugakuJohokan-*`/`X-Smaryu-*`/`X-YumekanaRyugaku-*`/`X-WISHRyugaku-*`/`X-EFRyugaku-*`/`X-ILACRyugaku-*`/`X-RyugakuNavi-*`/`X-RyugakuCompass-*`/`X-StudyInJapan-*`/`X-StudyAbroad-*`/`X-AbroadNavi-*`/`X-KaigaiRyugaku-*`/`X-RyugakuHoken-*`/`X-RyugakuCenter-*`/`X-GlobalStudy-*`/`X-LanguageSchool-*`/`X-GogakuSchool-*`/`X-BerkeleyRyugaku-*`/`X-UCLARyugaku-*`/`X-HarvardRyugaku-*`/`X-OxfordRyugaku-*`/`X-CambridgeRyugaku-*`/`X-SydneyRyugaku-*`/`X-MelbourneRyugaku-*`/`X-TorontoRyugaku-*`/`X-VancouverRyugaku-*`/`X-LondonRyugaku-*`/`X-ParisRyugaku-*`/`X-SeoulRyugaku-*`/`X-TaipeiRyugaku-*`/`X-ManilaRyugaku-*`/`X-CebuRyugaku-*`/`X-BangkokRyugaku-*`/`X-AucklandRyugaku-*`/`X-MaltaRyugaku-*`/`X-HawaiiRyugaku-*`/`X-GuamRyugaku-*`/`X-ChinaRyugaku-*`/`X-EuropeRyugaku-*`/`X-AmericaRyugaku-*`/`X-AustraliaRyugaku-*`/`X-CanadaRyugaku-*` 等の留学・語学スクール印自称が未検査**~~ **(解消済み)** | P2 | 留学ジャーナル/成功する留学/スマ留 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_abroad_marks` で検出、`abroad_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 留印の自署を問え |
| D613 | ~~**`X-Makita-*`/`X-HiKOKI-*`/`X-BoschTools-*`/`X-DeWalt-*`/`X-MilwaukeeTool-*`/`X-RyobiTools-*`/`X-Earthman-*`/`X-Einhell-*`/`X-BlackDeckerTool-*`/`X-KainzDIY-*`/`X-KonanPro-*`/`X-VivaHomeDIY-*`/`X-PowerKomeri-*`/`X-KeiyoDIY-*`/`X-Nafco-*`/`X-Homac-*`/`X-Shimachu-*`/`X-SankyuTool-*`/`X-TodaiTool-*`/`X-Sk11Tool-*`/`X-ToneTool-*`/`X-KTCtool-*`/`X-Nepros-*`/`X-SnapOn-*`/`X-WeraTools-*`/`X-Vessel-*`/`X-EngineerTools-*`/`X-HozanTool-*`/`X-GootSolder-*`/`X-Hakko-*`/`X-WellerTool-*`/`X-Nichigoh-*`/`X-TruscoNakayama-*`/`X-MonotaROTool-*`/`X-MisumiTool-*`/`X-Ichinen-*`/`X-SangyoTool-*`/`X-SudoTool-*`/`X-YamawaTool-*`/`X-NachitTool-*`/`X-OSGTool-*`/`X-MitsubishiTool-*`/`X-KyoceraTool-*`/`X-Tungaloy-*`/`X-IscarTool-*`/`X-SandvikTool-*`/`X-Kennametal-*`/`X-DijetTool-*`/`X-NtkTool-*`/`X-BigDaishowa-*`/`X-Nikkentool-*`/`X-RegoTool-*` 等の電動工具・DIY印自称が未検査**~~ **(解消済み)** | P2 | マキタ/HiKOKI/トラスコ中山 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_diytool_marks` で検出、`diytool_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 具印の自署を問え |
| D698 | ~~**`X-Notary-*`/`X-Notarize-*`/`X-Koushou-*`/`X-Apostille-*`/`X-MobileNotary-*`/`X-LoanSigning-*`/`X-KoushouPro-*` 等の公証印自称が未検査**~~ **(解消済み)** | P2 | Notarize/NotaryCam/公証役場・アポスティーユ 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_notary_marks` で検出、`notary_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 証印の自署を問え |
| D699 | ~~**`X-TransPerfect-*`/`X-Gengo-*`/`X-Honyaku-*`/`X-TranslationPros-*`/`X-Tsuyaku-*`/`X-InterpreterService-*`/`X-HonyakuPro-*` 等の翻訳印自称が未検査**~~ **(解消済み)** | P2 | TransPerfect/Gengo/翻訳会社・通訳派遣 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_translation_marks` で検出、`translation_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 訳印の自署を問え |
| D700 | ~~**`X-Courier-*`/`X-BikeCourier-*`/`X-Tatuhai-*`/`X-SameDayCourier-*`/`X-MedicalCourier-*`/`X-RushCourier-*`/`X-BikeBin-*` 等のバイク便印自称が未検査**~~ **(解消済み)** | P2 | Bike Courier/当日便・医療配送 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_courier_marks` で検出、`courier_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 配印の自署を問え |
| D782 | ~~**`X-Gaikou-*`/`X-Ekusuteria-*`/`X-Exteriorworks-*`/`X-Exteriordesign-*` 等の外構・エクステリア印自称が未検査**~~ **(解消済み)** | P2 | 外構・エクステリア工事業者 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_gaikou_marks` で検出、`gaikou_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 構印の自署を問え |
| D783 | ~~**`X-Jumokusou-*`/`X-Sankotsu-*`/`X-Naturalburial-*`/`X-Seaburial-*`/`X-Treeburial-*` 等の樹木葬・散骨印自称が未検査**~~ **(解消済み)** | P2 | 樹木葬・散骨業者 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_jumokusou_marks` で検出、`jumokusou_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 散印の自署を問え |
| D784 | ~~**`X-Jinkoushiba-*`/`X-Shibahari-*`/`X-Artificialturf-*`/`X-Turfinstallation-*` 等の人工芝・芝張り印自称が未検査**~~ **(解消済み)** | P2 | 人工芝・芝張り業者 等の通知記録を送信側が自称する兆候だが未検査だった。修正: `has_jinkoushiba_marks` で検出、`jinkoushiba_marks` → `render_risks` 兆候報告 | 通知の記録は通知機が記す — 芝印の自署を問え |
| D960 | ~~**`commands.rs` の tel: リンク検査が未定義変数 `html_text` を参照 (kaname-ui コンパイル不能)**~~ **(解消済み)** | P1 | D237 で追加した `if html_text.tel_link` が `Option<ExtractedBodyText>` の `html_extract` でなく未定義の `html_text` を参照 — tel: 兆候が一度も発火せずクレート全体がビルド不能だった。修正: `html_extract.as_ref().is_some_and(|e| e.tel_link)` に修正 | 束縛を疑え — あるはずの名前は grep で確かめろ |
| D961 | ~~**HTML 本文のフォーム要素 (`<form>`/`<input>`/`<button>`/`<select>`/`<textarea>`) が未検査**~~ **(解消済み)** | P2 | メール内完結の資格情報収集フォーム — 外部誘導なしのため URL 評価を素通りし、sanitizer の黙示除去で兆候も消えていた。修正: `has_form_elements` で検出、`form_present` → `render_risks` 兆候報告 | 表示で落とすものは解析で数えろ |
| D962 | ~~**`<meta http-equiv="refresh">` による開封時自動転送が未検査**~~ **(解消済み)** | P2 | `content="0;url=..."` の 0 秒リダイレクトの定形だが meta 除去で兆候も消えていた。修正: `has_meta_refresh` で検出、`meta_refresh` → `render_risks` 兆候報告 | 行為を要しない遷移は自動遷移 — 勝手に動く仕組みを問え |
| D963 | ~~**`<base>` タグによる相対 URL 解決基準の書き換えが未検査**~~ **(解消済み)** | P2 | 相対リンクの解決先を送信者が指定する基準 URI 偽装の手段だが含有報告なし。修正: `has_base_tag` で検出、`base_tag` → `render_risks` 兆候報告 | 解釈の起点は送り主が決めるものではない — 起点を書くタグを問え |
| D964 | ~~**`data:`/`javascript:`/`vbscript:`/`file:`/`blob:` スキームのリンクが未検査**~~ **(解消済み)** | P2 | data: URI ペイロード・スクリプト実行・`file://` UNC 強制認証 (NTLM ハッシュ送信) が兆候に残らなかった。修正: `has_dangerous_scheme_link` で検出、`dangerous_scheme_link` → `render_risks` 兆候報告 | 値の危険度はプレフィックスで決まる — スキーム名を問え |
| D965 | ~~**HTML 本文の `<iframe>` 要素が未検査**~~ **(解消済み)** | P2 | メール内に外部コンテンツ枠を埋め込むクリックジャッキング・リモート認証フォームの兆候だが黙示除去で残らなかった。修正: `has_open_tag` で検出、`iframe_present` → `render_risks` 兆候報告 | 見えない枠は罠 — 外部を内側に置く構造を問え |
| D966 | ~~**HTML 本文の `<svg>`/`<math>` 要素が未検査**~~ **(解消済み)** | P2 | インライン SVG は `<script>`/`xlink:href` を内包できる実行可能マークアップ (SVG スマグリング)、MathML も xlink ベクターを持つが除去のみで兆候なし。修正: `svg_math_present` → `render_risks` 兆候報告 | 絵に見えて動くものは絵ではない — 実行可能な図形を問え |
| D967 | ~~**HTML 本文の `<object>`/`<embed>` 要素が未検査**~~ **(解消済み)** | P2 | プラグイン・外部オブジェクト経由のペイロード埋め込みの定形だが含有報告なし。修正: `object_embed_present` → `render_risks` 兆候報告 | 外のものを中に置く口は使われなくても口 — 存在を数えろ |
| D968 | ~~**`on*` イベントハンドラ属性 (onload/onerror/onclick 等) が未検査**~~ **(解消済み)** | P2 | スクリプト実行意図を持つ属性が除去のみで兆候に残らなかった。修正: `has_event_handler_attr` で検出、`event_handler_attr` → `render_risks` 兆候報告 | 「何かが起きたら動け」という予約は意図の表明 — トリガーを数えろ |
| D969 | ~~**`href` 先の IP リテラル・数値形式ホストが未検査**~~ **(解消済み)** | P2 | IP 直指定はドメイン評判・一致系検査をすり抜け、dword/hex/octal/短縮形 (例: `2130706433`=127.0.0.1) も未検査だった。修正: `for_each_href_value`+`is_ip_literal_host` で検出、`ip_literal_href` → `render_risks` 兆候報告 | 名前を持たない場所は名前の評価を受けない — 数字の住所を問え |
| D970 | ~~**`href` 先の IDN ホスト (xn-- パニコード/非 ASCII) が未検査**~~ **(解消済み)** | P2 | IDN ホモグリフ偽装ドメインの定形だがホストの `xn--`/非 ASCII 含有の報告なし。修正: `is_idn_host` で検出、`idn_href` → `render_risks` 兆候報告 | 似ているものは同じものではない — 文字の出自を問え |
| D971 | ~~**`href` 先の `.onion` ドメインが未検査**~~ **(解消済み)** | P2 | Tor 経由の匿名化外部誘導の経路だがホスト接尾辞検査なし。修正: `onion_href` → `render_risks` 兆候報告 | 足跡を残さない道は選ぶ理由を問え — 匿名経路を数えろ |
| D972 | ~~**`<a ping="...">` ハイパーリンク監査属性が未検査**~~ **(解消済み)** | P2 | クリック時にリンク先とは別の URL へ POST 通知するトラッキング経路だが `<a>` 内属性として未検査。修正: `has_ping_attr` で検出、`ping_attr` → `render_risks` 兆候報告 | 見えない報告は見えるリンクの陰に置く — 影の通知を問え |
| D973 | ~~**href 値の実体参照・%エンコード・制御空白によるスキャン回避**~~ **(解消済み)** | P2 | D961–D972 の検査は href の生文字列への prefix/ホスト比較のため `javascript&colon;x`・`&#106;avascript:`・`%6aavascript:`・タブ/改行差し込みですべてすり抜け。修正: `decoded_url_token` (実体参照→%HH復号→制御空白除去→小文字化) を `for_each_href_value`/`record_link_mismatch` の評価値に採用、実体参照に colon/tab/newline を追加 | 生文字列は見た目の写し — ブラウザが解釈する形で評価せよ |
| D974 | ~~**HTML 本文の `<script>` 要素が未検査**~~ **(解消済み)** | P2 | sanitizer は除去するが「スクリプト実行意図を含む本文」の報告がなかった (HTML スマグリング第 1 段の定形)。修正: `script_present` → `render_risks` 兆候報告 | 実行の意図は実行の前に書かれている — 書き込みを数えろ |
| D975 | ~~**HTML 本文の `<frame>`/`<frameset>` 要素が未検査**~~ **(解消済み)** | P2 | D965 は iframe のみ — 旧来の frame/frameset (クリックジャッキング・リモート認証フォーム) が残っていた。修正: `frame_present` → `render_risks` 兆候報告 | 古い枠も枠である — 系譜の残りを数えろ |
| D976 | ~~**HTML 本文の `<template>` 要素が未検査**~~ **(解消済み)** | P2 | 描画されない不活性 DOM へのペイロード格納 (HTML スマグリングのデータ島) が除去のみで兆候なし。修正: `template_present` → `render_risks` 兆候報告 | 見えない場所に置かれたものは使うために置かれた — 隠し棚を問え |
| D977 | ~~**`<a download>` 属性が未検査**~~ **(解消済み)** | P2 | クリック時にファイル保存を強制する誘導 (誤請求書・マクロ付き文書) の属性が未報告。修正: `has_tag_attr` 汎用スキャナ新設 (has_ping_attr を委譲)、`download_attr` → `render_risks` 兆候報告 | 「保存させる」と「見せる」は違う — 着地点を問え |
| D978 | ~~**`<meta charset>` の危険文字コード指定 (utf-7/x-user-defined) が未検査**~~ **(解消済み)** | P2 | UTF-7 (IE 時代の XSS ベクター)・x-user-defined (HTML スマグリングのバイナリ難読) の指定が未検査 — 正規メールは MIME ヘッダで charset を決める。修正: `has_meta_dangerous_charset` で検出、`meta_charset_danger` → `render_risks` 兆候報告 | 文字の解釈自体を仕掛ける手は読み替えの罠 — 解読法を問え |
| D979 | ~~**href 以外の属性値の危険スキーム (src/action/formaction 等) が未検査**~~ **(解消済み)** | P2 | D964 は href のみ — `src`/`action`/`formaction`/`background`/`poster`/`dynsrc`/`lowsrc`/`xlink:href`/`data` 経由の data:/javascript:/file: 等が残った。修正: `tag_attr_value`+`has_dangerous_scheme_attr` で検出、`dangerous_scheme_attr` → `render_risks` 兆候報告 | 同じ役割の属性を片方だけ守ればもう片方が使われる — 経路を全て数えろ |
| D1248 | ~~**HTML 添付が `HtmlSmugglingDetector` を通っておらず、ClickFix/FileFix 型の clipboard・実行誘導シグナルも欠落**~~ **(解消済み)** | P1 | 添付の .html/.htm は本文側スマグリング検査を素通りしていた。Microsoft TI (2025-08) の ClickFix — 偽 CAPTCHA が clipboard.writeText でコマンドを書き込み Win+R/アドレスバー貼り付けへ誘導 — は添付が主ベクタ。修正: `scan_attachment_bytes` に HTML 添付判定 (拡張子/MIME/中身) + `ClipboardWrite`/`RunDialogLure` シグナル追加、clipboard×誘導 または 偽CAPTCHA×誘導 で Critical | 入口ごとに「どこでコードが走るか」を洗い直せ |
| D1249 | ~~**URL 評価がメールセキュリティゲートウェイの書き換え URL の外側しか見ていなかった**~~ **(解消済み)** | P1 | SafeLinks/URLDefense/Mimecast/Barracuda 等は宛先を自社ドメインで包むため、悪意の宛先が「Microsoft のドメイン」に見えて素通りしていた。修正: `unwrap_protected_url` で剥がして内側を再帰評価 (深度2)。SafeLinks `url=`、URLDefense v1/v2/v3 (公式 urldecoder 準拠)、Google `/url?q=`、Slack redir、Bing `/ck/a u=a1<b64>`、Mimecast `?domain=` に対応。復元不能な書き換えホストは Suspicious | 評価対象は表示ホストではなく最終宛先 |
| D1250 | ~~**マクロ有効テンプレート/アドイン・代替配送形式・ネストメール添付が危険拡張子リストに無かった**~~ **(解消済み)** | P1 | `.dotm`/`.xlam`/`.ppam`/`.xlsb`/`.one`/`.onepkg`/`.chm`/`.reg`/`.sct`/`.wsc`/`.slk`/`.iqy`/`.library-ms`/`.search-ms`/`.theme`/`.mht`/`.cpl`/`.msc`/`.diagcab` 等 (Microsoft マクロブロック対象・Qakbot/IcedID 2023 観測形式) と `.eml`/`.msg` が未検査。修正: 拡張子リスト拡充 + `is_nested_email_attachment` で注意喚起 | 拡張子リストは定期輸入する台帳 |
| D1251 | ~~**「暗号化 ZIP 添付 × 本文のパスワード記載」の相関が未検査**~~ **(解消済み)** | P2 | Emotet/Qakbot 型はスキャン不能にするため ZIP を暗号化しパスワードを本文に書く (Sublime `body_encrypted_zip_password_attachment` 同型)。修正: `zip_has_encrypted_entries` + `AttachmentScan.is_encrypted` + `body_mentions_password` で `analyze_raw_email` が相関警告 | 単体無害でも様式美の一致は警告価値あり |
| D1252 | ~~**URL を含まず電話番号へのコールバックのみを促すメール (TOAD) が未検査**~~ **(解消済み)** | P1 | TOAD/コールバックフィッシングは悪意リンクを含まず番号への電話だけを促すため URL 評価を完全に素通りする (KnowBe4 観測: 番号のみペイロード前年比 +449%)。修正: `urls.is_empty()` × `contains_phone_number` (10桁以上、全角・区切り対応) × `has_callback_lure` (お電話/サポート/解約/請求/call/helpline/refund) の 3 条件で警告 | ペイロードがリンクでない手口は専用の条件で捕まえる |
| D1253 | ~~**PDF 添付の静的検査がゼロ**~~ **(解消済み)** | P1 | Securelist (2025-10) の PDF 添付急増報告 — QR 埋め込み・パスワード保護で検査を不通にする型が代表だが PDF を中身で見ていなかった。修正: `is_pdf_file` + `contains_pdf_token` (接頭辞誤爆回避) で `/Encrypt` → `is_encrypted` (D1251 相関に接続)、`/JavaScript` `/JS` `/OpenAction` `/AA` `/Launch` → 実行リスク、`/EmbeddedFile` `/RichMedia` `/XFA` `/SubmitForm` `/ImportData` → 注意喚起 (オブジェクトストリーム圧縮は未対応のベストエフォート) | 「文書」は拡張子リストの盲点 — 実行要素は形式ごとの台帳で管理せよ |
| D1254 | ~~**差出人 == 宛先 (self-addressed) が未検査**~~ **(解消済み)** | P2 | Microsoft Security Blog (2025-09) の AI 難読化 SVG で From=To・標的を BCC に隠すパターンが観測されたが `from`/`to` 一致を見ていなかった。修正: `analyze_raw_email` で `env.to` と `env.from` の一致 (ASCII 大小無視) を注意喚起 (自分宛て控えの正当用途あり) | ヘッダ間の関係性 (同じであること) 自体が兆候になる |
| D1255 | ~~**Punycode/Unicode (IDN) ホストが未評価**~~ **(解消済み)** | P1 | `evaluate_url` は `xn--` ラベルや非 ASCII を直接含むホストを見ていなかった — ブラウザは Unicode 化表示するため ASCII では別ドメインに見える (UTS#39 キリル文字ホモグラフ等)。修正: 信頼判定直後に `xn--` ラベル or 非 ASCII で `Suspicious` (正規 IDN もあるため Malicious にはしない) | 表示用エンコード識別子は解釈後の形で評価せよ |
| D1256 | ~~**SVG の非表示要素 (難読化) 未検査 + 注意系リスクが添付結果に現れなかった**~~ **(解消済み)** | P2 | Microsoft 脅威情報 (2025-09) の AI 生成難読化 SVG で `display="none"`/`visibility:hidden`/`opacity:0`/`font-size:0` の invisible elements が名指しされた — 人間には見せずスキャナにだけ見せる難読化。加えて `scan_attachment_bytes` は実行リスク時のみ risks を積み、注意系リスク (ExternalReference 等) は捨てていた。修正: `SvgRisk::HiddenContent` 追加 (実行リスク外の兆候記録) + risks 全件を報告に積む | 報告経路は全リスクを通し、危険度昇格だけ層別に分けよ |
| D1257 | ~~**Unicode タグ文字 (ASCII スマグリング) とホモグリフ混在が未検査**~~ **(解消済み)** | P1 | Microsoft Security Blog (2026-09-03) — U+E0000-E007F の不可視タグ文字で 'funding' 等の金融ルアー語を分割しキーワードフィルタの語結合を破壊する大量キャンペーン (AI プロンプト注入由来技法の転用)。KnowBe4 (2026-06) も不可視ノイズ文字 + 系統的ホモグリフ置換の併用を報告。ゼロ幅除去はタグ文字をカバーせず、含有自体も報告されなかった。修正: `ExtractedBodyText.unicode_tag_chars` + `confusable_script_mix` (単語内ラテン×キリル/ギリシャ混在) を `html_to_text` で検出 → `render_risks` | 除去して終わりでは記録が残らない — 不可視文字は存在自体が兆候 |
| D1258 | ~~**デバイスコード・フローへの誘導 (devicelogin) が未検査**~~ **(解消済み)** | P1 | Microsoft (2026-09-22) EvilTokens 解析 — PhaaS の AiTM は受信者を `devicelogin` ページへ誘導しコードを入力させ OAuth トークンを詐取。正規のデバイスログインはメールで誘導されない。修正: `has_devicelogin_lure` で本文の `devicelogin` 言及を検出 → `render_risks` | 宛先が正当ドメインでも「そのフローがメールで始まる」自体が兆候 |
| D1259 | ~~**LLM 生成前文の残存 (AI 生成メールのアーティファクト) が未検査**~~ **(解消済み)** | P2 | KnowBe4 (2026-06) — AI 量産フィッシングの 86% に LLM アーティファクトが残り、冒頭の構造案内文 ("Here is the message formatted...") が削除されず届く実例。修正: `has_llm_preamble` で本文冒頭 400 文字の生成前文パターンを検出 → `render_risks` | 人が書くはずの場所に機械の前置きがある不整合を数えよ |
| D1260 | ~~**URL の `@` 混乱・不正ハイフンラベル・ハイフン折りたたみブランドが未検査**~~ **(解消済み)** | P1 | SANS ISC (2026-09-24) 観測の 3 重罠: userinfo `@` (ブロックリスト個別化+メールアドレス擬態)、`-` 始端/終端のホストラベル (RFC 1123 違反だが DNS 解決 — 抽出器が「不正」として落とす)、パスの `/@victim.example.com` (最後の @ で分割するパーサに自社ドメインを見せる)。修正: `evaluate_url_inner` で `@`・エッジハイフンラベル・`-`→`.` 折りたたみ後の信頼ドメイン構造一致を Suspicious | 除去して終わりでは記録が残らない — userinfo は存在自体が兆候 |
| D1261 | ~~**LinkedIn/YouTube/Meta のオープンリダイレクタが unwrap 対象外**~~ **(解消済み)** | P1 | `linkedin.com/slink?url=`・`youtube.com/redirect?q=`・`l.facebook.com/l.php?u=` はブランドドメインに寄生して宛先を隠すオープンリダイレクト — D1249 の unwrap 一覧に無かった。修正: `unwrap_protected_url` に 3 ホストのクエリ剥がしを追加 | リダイレクタは SNS の正当機能にもある — 宛先がクエリにある限り同じ手続きで剥がせ |
| D1262 | ~~**アプリ起動型 URI スキーム (ms-msdt:/search-ms:/ms-appinstaller:) が本文検査を素通り**~~ **(解消済み)** | P1 | `extract_urls_from_text` は http(s) のみ抽出するため、OS プロトコルハンドラ起動 URI (Follina `ms-msdt:`、`search-ms:`、`ms-appinstaller:`、`itms-appss:`) はリンク評価対象外だった。修正: `has_external_protocol_uri` で本文検出 → `render_risks` | URL でない URI も誘導経路 — 抽出器の外側の起動経路を列挙せよ |
| D1265 | ~~**添付ファイル名の異常形状が未検査**~~ **(解消済み)** | P1 | IRONSCALES (2026-04) の nested RFC822 キャンペーンはファイル名に CR/LF を注入しパーサ間の終端解釈差でスキャナと保存名を食い違わせた。`evil.exe.` 末尾ドットは拡張子チェックを素通りし Windows が除去して保存。キリル/ギリシャ混在のホモグリフ名も未検査。修正: `filename_anomalies` + 除去後名での危険拡張子再評価 | 名前は表示されるものでなく保存されるものを検査せよ |
| D1266 | ~~**特殊 message/* サブタイプが未検査**~~ **(解消済み)** | P1 | `message/external-body` (表示時リモートフェッチ)・`message/partial` (断片化で各片が検査を素通り)・`delivery-status`/`disposition-notification` (解析死角) が注意喚起なし。修正: `is_exotic_message_subtype` → Caution | 中身を持たない/持てないサブタイプはスキャン不能前提で兆候として数えよ |
| D1263 | ~~**意図的に壊された ICS 構造が未検査**~~ **(解消済み)** | P1 | Mimecast (2026-06) の 4k+ quishing キャンペーン — .ics を RFC 5545 違反の形に壊し QR 抽出をパース段階で失敗させる: BEGIN:VCALENDAR 前の X- ジャンク行、`name=value` を欠く malformed X- プロパティ。修正: `CalendarRisk::MalformedStructure` で両形状を検出 → Caution 報告 | パースを失敗させる壊れ方は、成否でなく形の逸脱として数えよ |
| D1264 | ~~**ICS の ATTACH 外部 URI 参照 (QR 配送経路) が未検査**~~ **(解消済み)** | P1 | `ATTACH;VALUE=URI:` は招待表示時にリモート内容をフェッチ — スキャン時点で中身がなく、宛先が正当ドメインなら URL 評価も素通り。修正: `CalendarRisk::ExternalAttachUri` で VALUE=URI / http 値部の ATTACH を検出 (CID: は対象外) | 表示時フェッチはスキャンの外で動く — 外部を引きにいく形自体を数えよ |
| D1267 | ~~**購読型 URI (webcal:/feed:) がリンク評価を素通り**~~ **(解消済み)** | P2 | webcal:/feed: は「購読」チャンネル確立 — 悪意あるカレンダー購読 (calendar spam) は以後イベント通知としてメール検査の外から届き続ける。http(s) 抽出器では検出不能。修正: `has_subscription_uri` で本文検出 → render_risks | 継続的に届くチャンネルを確立する URI も誘導経路と数えよ |
| D1268 | ~~**vCard 添付の外部 URI 参照が未検査**~~ **(解消済み)** | P1 | .vcf の PHOTO/LOGO/SOUND/SOURCE/URL/GEO/IMPP/ORG-DIRECTORY はインポート・表示時にリモートフェッチされ得る — ICS ATTACH;VALUE=URI と同型の死角。修正: `detect_vcard_external_refs` で http/ftp 値を警告 (data:/CID: 対象外) | 表示時フェッチの形状は形式を問わず数えよ |
| D1269 | ~~**送信者ローカル部のゼロ幅/ホモグリフ混入が未検査**~~ **(解消済み)** | P1 | IRONSCALES (2026-05) — From ローカル部にキリル + U+200D (ZWJ) を混ぜ「contracts」に見えるが照合不適合、DMARC 通過。修正: `has_suspicious_local_part` でゼロ幅/書式制御・ラテン混在キリル/ギリシャを検出 → render_risks | 名前はラベルでなく文字列そのものを疑え |
| D1270 | ~~**HTML 本文のリモートリソース参照 (トラッキングピクセル) が非報告**~~ **(解消済み)** | P2 | 描画層で除去されるリモート参照 (img/srcset/link/url()) は「存在したこと」が見えない — 開封確認による生存偵察の兆候。修正: `ExtractedBodyText.remote_resource` → render_risks 注意喚起 | 中和したものも「あったこと」は報告せよ |
| D1271 | ~~**空 Return-Path エンベロープ (Direct Send バイパス) が未検査**~~ **(解消済み)** | P1 | ReliaQuest (2026-09) — 空 `Return-Path: <>` で RejectDirectSend を素通りし内部偽装。修正: `has_empty_return_path` + From が daemon 系でなければ render_risks 警告 | 認証系ヘッダは「値の不在」を疑え |
| D1272 | ~~**Content-Type name= と filename= の不一致が未検査**~~ **(解消済み)** | P2 | パーサ差異 — 検査が name=・保存が filename= を見ると別名で通過。修正: `has_filename_name_mismatch` でパート単位比較 | 二度名付ける仕組みは不一致を疑え |
| D1273 | ~~**装飾英数字 (囲み・太字斜体 Unicode) によるキーワード回避**~~ **(解消済み)** | P2 | フィッシング対策協議会 2026 — 𝐀𝐦𝐚𝐳𝐨𝐧 型の文字種変換で照合回避。修正: `ExtractedBodyText.styled_alphanum` (U+1D400–1D7FF/24B6–24E9/1F130–1F189) → render_risks | 装飾で書かれた字は別の字 |
| D1274 | ~~**Google 翻訳リダイレクト (translate?u= / *.translate.goog) が未剥がし**~~ **(解消済み)** | P1 | 同上報告 — 翻訳 URL をリダイレクト元に、評判判定は Google を見て実宛先を見逃す。修正: `unwrap_protected_url` に translate?u= と <host>.translate.goog 復元を追加 | 中継者の評判は宛先の無罪を証明しない |
| D1275 | ~~**表示名のホモグリフ/混在スクリプト解析が未配線 (dead code)**~~ **(解消済み)** | P1 | `idn_homograph::analyze_display_name` が呼出元ゼロ — 連絡先非一致名の混在スクリプトが素通り。修正: analyze で from.display_name へ適用 (全角ラテンのみは対象外) | 定義の存在は検出の存在を意味しない |
| D1276 | ~~**件名の回避文字 (タグ文字・装飾英数字・ホモグリフ) が未検査**~~ **(解消済み)** | P1 | D1257/D1273 は本文のみ対象 — 件名は照合対象なのに検査の外。修正: `has_suspicious_subject_chars` → render_risks | フィルタ対象の全フィールドに同じ検査を |
| D1277 | ~~**HTML 添付のコメントスタッフィング (走査回避の水増し) が未検査**~~ **(解消済み)** | P1 | SANS ISC 2026-07-10 — `<!-- -->` 水増しで走査入力上限を超える。修正: `SmugglingSignal::CommentPadding` (≥16KB かつコメント 50% 超) | 「読む部分」が少なすぎる添付は読ませないための形状 |
| D1278 | ~~**Date ヘッダの欠落/不正値が未検査**~~ **(解消済み)** | P2 | RFC 5322 必須の orig date 欠落は手作り生成品の兆候 (同 SANS 事例 "Date: None")。修正: `env.date.is_none()` → render_risks | パーサが Option で返す未使用フィールドを点検せよ |
| D1279 | ~~**入れ子メール添付の内側差出人偽装が未可視化**~~ **(解消済み)** | P1 | IRONSCALES 2026-01 — 空本文+認証通過+.eml の内側 From が受信者ドメインを騙る。D1250 は一般注意のみ。修正: `extract_nested_email_identity` → inner_sender/inner_subject 提示 + 宛先/自組織ドメイン一致で警告 | 認証の届かない層の自称値は提示するまでが検出 |
| D1280 | ~~**空本文 + メール添付のみの相関が未検査**~~ **(解消済み)** | P2 | 「外側は無害・内側に集中」の形状。修正: 空本文 × 入れ子メール添付 → render_risks | 「何も書かない」も形状として数える |
| D1281 | ~~**Content-Type の boundary= 重複 (MIME パーサ差異) が未検査**~~ **(解消済み)** | P1 | `boundary=safe; boundary=evil` — 先/後で読む実装で構造差異。修正: `has_ambiguous_boundary` (FWS 展開) → `ambiguous_boundary` → render_risks | パラメータ重複は parser differential の最も安い兆候 |
| D1282 | ~~**件名の不可視文字検査に soft hyphen 系が抜けていた**~~ **(解消済み)** | P2 | SANS ISC 32428 — encoded-word 件名に U+00AD soft hyphen。修正: `has_suspicious_subject_chars` に SOFT HYPHEN/WORD JOINER/CGJ/ALM/Mongolian VS/Hangul filler 追加 | 不可視文字は網羅リストで維持せよ |
| D1283 | ~~**ヘッダの malformed encoded-word が未検査**~~ **(解消済み)** | P2 | `=?UTF-8?B?...` (閉じ無し) 等はパーサ差異偽装の入口 (CVE-2026-63435 系)。修正: `has_malformed_encoded_word` (From/To/Cc/Reply-To/Subject) → `malformed_encoded_word` → render_risks | 形の破損自体が兆候 |
| D1284 | ~~**Content-Location のリモート参照が未検査**~~ **(解消済み)** | P1 | MHTML/related パートで `Content-Location: https://…` → 表示時リモートフェッチ (MHTML smuggling)。修正: `has_remote_content_location` → render_risks | 空パートは参照値を見よ |
| D1285 | ~~**MIME 制御ヘッダの重複・不正 CTE が未検査**~~ **(解消済み)** | P1 | 重複 Content-Type/CTE/Disposition・非標準 CTE 値 — 実装間で採用値がずれる (draft-chen MIME ambiguity/noxxi)。修正: `has_conflicting_mime_headers` → render_risks | 同名ヘッダの回数自体が兆候 |
| D1286 | ~~**インライン uuencode ペイロードが未検査**~~ **(解消済み)** | P2 | `begin 644 x` ブロックは MIME 構造の外 — パート走査を素通り。修正: `has_uuencode_payload` → render_risks | 構造がないこと自体が兆候 |
| D1287 | ~~**非 multipart Content-Type の bogus boundary= が未検査**~~ **(解消済み)** | P1 | `text/plain; boundary=fake` で外側 boundary を無効化 (mailsplit AIKIDO-2026-785486)。修正: `has_bogus_boundary_param` → render_risks | 型に無関係なパラメータは差異の種 |
| D1288 | ~~**プリアンブル/エピローグ内のパート構造が未検査**~~ **(解消済み)** | P1 | boundary の外のパート様ヘッダは無視系スキャナに不可視。修正: `has_orphaned_part_content` → render_risks | 範囲外のヘッダ構造も兆候 |
| D1289 | ~~**MIME-Version 欠落が未検査**~~ **(解消済み)** | P2 | MIME 構造を使うのに宣言無し — 解釈が実装間でずれる。修正: `has_missing_mime_version` → render_risks | 欠落は存在でも測る |
| D1290 | ~~**宣言 boundary の不使用・未終了 multipart が未検査**~~ **(解消済み)** | P1 | `--b` 無使用/`--b--` 無し — 残り本文の解釈がずれる (mailsplit 未終了と同型)。修正: `has_unterminated_multipart` → render_risks | 宣言と実際の不一致は双方向に測る |
| D1291 | ~~**Date タイムスタンプ異常が未検査**~~ **(解消済み)** | P2 | 未来日はソート先頭に張り付く戦術、遠過去は手作り生成品の兆候。修正: `is_anomalous_date` → `anomalous_date` → render_risks | 存在の次は値域を測る |
| D1292 | ~~**一意ヘッダ重複が未検査**~~ **(解消済み)** | P1 | Subject/From/Message-ID が複数 — 先頭/末尾採用が実装で分かれるパーサ差異。修正: `has_duplicate_identity_headers` → render_risks | 「最大1個」の制約も攻撃面 |
| D1293 | ~~**multipart コンテナへの非 identity CTE が未検査**~~ **(解消済み)** | P1 | multipart/* + base64/QP は RFC 2045 §6.4 禁止 — decode 順序で構造がずれる。修正: `has_encoded_multipart_container` → render_risks | 禁止組合せは型との対で測る |
| D1294 | ~~**boundary= 値の前後空白混入が未検査**~~ **(解消済み)** | P1 | `boundary="x "` — trim する/しないで別区切り (mail-parser trailing-ws)。修正: `has_whitespace_boundary` → render_risks | 値の体裁も攻撃面 |
| D1295 | ~~**RFC 2231 添付名パラメータが未検査**~~ **(解消済み)** | P1 | `filename*=utf-8''x`/`filename*0=` — 再構成しないスキャナで拡張子検査を素通り。修正: `has_rfc2231_attachment_params` → render_risks | 別表記の存在自体が兆候 |
| D1296 | ~~**boundary= のエスケープ/閉じないクオートが未検査**~~ **(解消済み)** | P1 | `boundary="a\"b"`/閉じない `"` — 展開方法で別区切り。修正: `has_escaped_boundary_quote` → render_risks | quoted-string の健全性まで測る |
| D1297 | ~~**boundary 値の使い回し (境界衝突) が未検査**~~ **(解消済み)** | P1 | 同一 boundary を外側/入れ子で再利用 — `--b--` の閉じるレベルが実装差。修正: `has_reused_boundary` → render_risks | 値の一意性も測る |
| D1298 | ~~**ヘッダ部の CRLF/裸 LF 混在が未検査**~~ **(解消済み)** | P1 | 裸 LF を認めない実装はヘッダ行を結合 → ヘッダ差異工作。修正: `has_mixed_line_endings` → render_risks | 区切りの一貫性も攻撃面 |
| D1299 | ~~**アドレスドメインの FQDN 末尾ドットが未検査**~~ **(解消済み)** | P1 | `user@example.com.` — DNS 的に同一ホストだが文字列照合は別ドメイン。修正: `has_fqdn_trailing_dot` → render_risks | 同一を指す別表記は照合をすり抜ける |
| D1300 | ~~**アドレスヘッダのコメント内アドレス/URL が未検査**~~ **(解消済み)** | P1 | `From: a@x (billing@y)` — コメント表示実装で見える差出人がずれる。修正: `has_address_comment` → render_risks | 稀な構文の中身まで読む |
| D1301 | ~~**MIME charset= の危険文字コードが未検査**~~ **(解消済み)** | P1 | `charset=utf-7` 本文は ASCII のまま照合をすり抜ける (D978 は meta のみ)。修正: `has_dangerous_charset` → render_risks | 同じ穴は別の書ける場所に残る |
| D1302 | ~~**件名の bidi override/isolate が未検査**~~ **(解消済み)** | P1 | 件名中の RLO/isolate で表示順反転 (trojan-source 系)。修正: has_suspicious_subject_chars に U+202A–202E・U+2066–2069 追加 | 「見え方をずらす」は不可視だけでなく順序改変も含む |
| D1303 | ~~**生メッセージ内の NUL バイトが未検査**~~ **(解消済み)** | P1 | C 文字列実装で以降が切断され見えなくなる。修正: `has_raw_nul_bytes` → render_risks | 全域禁止バイトの存在自体が安い差異指標 |
| D1304 | ~~**ヘッダ部の非 UTF-8 バイト列が未検査**~~ **(解消済み)** | P1 | lossy 置換 vs 生バイト保持で照合結果がずれる。修正: `has_non_utf8_headers` → render_risks | デコード可能性自体が異常信号 |
| D1305 | ~~**ヘッダ名とコロン間の空白混入が未検査**~~ **(解消済み)** | P1 | `Subject : x` — ヘッダ/無名行の解釈分岐。修正: `has_spaced_header_name` → render_risks | 小さな構文違反が解釈分岐を生む |
| D1306 | ~~**一意ヘッダ重複が宛先・日付系を未カバー**~~ **(解消済み)** | P1 | Date/To/Cc/Bcc/Sender/Reply-To 重複で採用値がずれる。修正: has_duplicate_identity_headers 対象拡張 | 同種違反は仕様表の全列をカバー |
| D1307 | ~~**ヘッダ部の裸 CR (\r 単独) が未検査**~~ **(解消済み)** | P1 | Mac クラシック行終端で行分割が実装間でずれる (D1298 の残欠)。修正: `has_bare_cr` → render_risks | 改行変種は CRLF/LF/CR の3種 — 全種カバーが要る |
| D1308 | ~~**mbox 形式 `From ` 行の混入が未検査**~~ **(解消済み)** | P1 | 先頭 `From ` 行を区切り/無名ヘッダで解釈が分かれ以降全部ずれる。修正: `has_mbox_from_line` → render_risks | 格納形式と伝送形式の混在は全体を割る |
| D1309 | ~~**CT/CD パラメータキー重複が未検査**~~ **(解消済み)** | P1 | `filename=a; filename=b` で採用値がずれる (D1281 一般化)。修正: `has_duplicate_mime_params` → render_risks | 特定キーの検査は全キーに一般化する |
| D1310 | ~~**CT の name= ありで Content-Disposition 無しが未検査**~~ **(解消済み)** | P1 | CD のみ添付判定するスキャナが name= を素通り。修正: `has_ct_name_no_disposition` → render_risks | 判定に使う欄と効く欄の齟齬は差異の温床 |
| D1311 | ~~**boundary= の空値が未検査**~~ **(解消済み)** | P1 | `boundary=""` で区切りが `--` に退化、構造解釈が完全にずれる。修正: `has_empty_boundary` → render_risks | 退化形は値域端で見落としやすい |
| D1312 | ~~**MIME-Version の値が 1.0 以外が未検査**~~ **(解消済み)** | P2 | 欠落 (D1289) は検査済みだが `2.0` 等の異常値は未検査 — 厳格実装は MIME として扱わない。修正: `has_odd_mime_version` → render_risks | 有無だけでなく宣言値も見る |
| D1313 | ~~**添付名のパストラバーサル成分が未検査**~~ **(解消済み)** | P1 | `filename="../../evil.exe"` 等で保存先をずらす書込み意図。修正: `has_traversal_filename` → render_risks | ファイル名検査は書込み先の指定も見る |
| D1314 | ~~**998 バイト超のヘッダ行が未検査**~~ **(解消済み)** | P2 | RFC 5322 上限超過で切り詰める実装と全文読む実装がずれる。修正: `has_overlong_header` → render_risks | 規格の数値上限は差異の発生点 |
| D1315 | ~~**QP 本文の不正エスケープが未検査**~~ **(解消済み)** | P2 | `=xy` 等を残す/捨てるデコーダで本文がずれる。修正: `has_invalid_qp_escapes` → render_risks | 符号字句違反は復号差異の直撃点 |
| D1316 | ~~**base64 本文のアルファベット外文字が未検査**~~ **(解消済み)** | P2 | 読み飛ばす/止めるデコーダで添付内容がずれる。修正: `has_invalid_base64_body` → render_risks | 符号化本文の検査は宣言 CTE に追随する |
| D1317 | ~~**boundary の bchars 外文字が未検査**~~ **(解消済み)** | P2 | `boundary="a<b>"` 等で受理/拒否が分かれる字句差異。修正: `has_invalid_boundary_chars` → render_risks (`_` は実運用で広いため許容) | 規格と実態の差を両方知る |
| D1318 | ~~**Windows 予約デバイス名の添付名が未検査**~~ **(解消済み)** | P2 | `NUL.exe` 等は Windows で保存不能 → 環境間で保存挙動がずれる。修正: `has_device_filename` → render_risks | 名が何を指すかは OS 依存 |
| D1319 | ~~**退化添付名が未検査**~~ **(解消済み)** | P2 | `filename=""` 等で自動命名/空欄表示がずれる。修正: `has_degenerate_filename` → render_risks | 実質無名は採番・表示・保存でずれを生む |
| D1320 | ~~**Content-Type の subtype 欠落が未検査**~~ **(解消済み)** | P2 | `Content-Type: text` で既定値適用/非受理が分かれる。修正: `has_typeless_content_type` → render_risks | 「型/種別」は両方必須 — 主値だけはずれる |
| D1321 | ~~**boundary 区切りの前方一致曖昧行が未検査**~~ **(解消済み)** | P2 | `--b`+junk で厳密/prefix 一致がずれる。修正: `has_ambiguous_boundary_line` → render_risks | 区切り一致は行全体の契約 |
| D1322 | ~~**TNEF (winmail.dat) 添付の検査死角**~~ **(解消済み)** | P2 | 本体が独自バイナリ内にあり MIME 検査が届かない。修正: `has_tnef_attachment` → render_risks | 独自カプセル化は検査器に構造的盲点を作る |
| D1323 | ~~**非正規形 IP リテラルホストが未検査**~~ **(解消済み)** | P2 | DWORD/hex/octal/短縮 IP はドメイン評判の対象外。修正: `is_numeric_ip_host` → Suspicious | ドメイン名の形をしていない宛先は評判照合が効かない |
| D1324 | ~~**encoded-word 復号後の制御文字が未検査**~~ **(解消済み)** | P2 | 復号で CR/LF が出ると改行注入。修正: `has_control_encoded_word` → render_risks | 符号化欄は復号後の値まで検査する |
| D1325 | ~~**From の複数アドレス/obs-route 形が未検査**~~ **(解消済み)** | P2 | 複数 mailbox・`<@r:u@h>` で採用アドレスがずれる。修正: `has_multi_addr_from` → render_risks | 一意であるべき欄が「並び」になること自体が兆候 |
| D1326 | ~~**実行形式メディア型の添付宣言が未検査**~~ **(解消済み)** | P2 | x-msdownload/hta/jar 等の CT 値は拡張子検査を素通り。修正: `has_executable_content_type` → render_risks | 「何が入っているか」の宣言は拡張子と別経路 |
| D1327 | ~~**ヘッダ内の非許可制御バイトが未検査**~~ **(解消済み)** | P2 | FF/VT/DEL は表示側で改頁・改行・不可視化 → 件名/差出人欄偽装。修正: `has_ctl_bytes_in_headers` → render_risks | 制御文字は「見えない改行」— 欄の表示形そのものを偽装 |
| D1328 | ~~**7bit 宣言と矛盾する高位バイト本文が未検査**~~ **(解消済み)** | P2 | 明示 7bit 宣言パートの ≥0x80 バイトで高位ビット処理が実装間ずれ。修正: `has_8bit_body_with_7bit_cte` → render_risks | 宣言値と実バイトの不一致は読み手ごとの解釈差分 |
| D1329 | ~~**charset 宣言と本文実バイトの矛盾が未検査**~~ **(解消済み)** | P2 | us-ascii+高位バイト/utf-8+不正列で置換方針がずれる。修正: `has_charset_body_mismatch` → render_risks | charset は「本文の読み方」の宣言 — 実バイトとの不一致は解釈差分 |
| D1330 | ~~**`Name:` 形を持たないヘッダ行が未検査**~~ **(解消済み)** | P2 | コロン無し・空名・名前中非許可文字でヘッダ終端の解釈がずれる。修正: `has_malformed_header_line` → render_risks | 欄の形の崩れは「どこまでが欄か」の読み手間差分 |
| D1331 | ~~**受信メッセージの Bcc 残存が未検査**~~ **(解消済み)** | P2 | 配送時除去の欄が届く = 手作り生成/経路異常 + Bcc 露出。修正: `has_bcc_header` → render_risks | 「届くはずのない欄」が届いていること自体が兆候 |
| D1332 | ~~**Content-Base のリモート URL が未検査**~~ **(解消済み)** | P2 | Content-Location と同型の MHTML リモートフェッチ経路。修正: `has_remote_content_base` → render_risks | 同型ヘッダは対で見る — 片方だけ塞ぐと経路が残る |
| D1333 | ~~**読了通知請求ヘッダが未検査**~~ **(解消済み)** | P2 | MDN/Return-Receipt 系は開封通知の偵察経路 (トラッカーと同型)。修正: `has_receipt_request` → render_risks | 「見たことを送信側が知る」経路はヘッダ形態も兆候 |
| D1334 | ~~**addr-spec を持たない From が未検査**~~ **(解消済み)** | P2 | 表示名のみ/空 From で差出人欄の表示がずれる。修正: `has_degenerate_from_addr` → render_risks | 一意欄の欠落形は「多い」だけでなく「無い」も |
| D1335 | ~~**表示名がメールアドレス形で実アドレスと不一致でも未検査**~~ **(解消済み)** | P2 | `"security@apple.com" <evil@x>` — 表示名のみ表示の実装で差出人誤認。修正: `has_address_display_name` → render_risks | 表示名/実値不一致は文字種だけでなく「表示名自体がアドレス形」でも |
| D1336 | ~~**Message-ID 欠落・形の崩れが未検査**~~ **(解消済み)** | P2 | SHOULD 欄の欠落/不正形は手作り生成品の兆候。修正: `has_odd_message_id` → render_risks | 必須級だけでなく SHOULD 級の欠落も兆候 |
| D1337 | ~~**Content-Disposition の非標準型が未検査**~~ **(解消済み)** | P2 | inline/attachment 以外の型・空値は添付扱いが実装間でずれる。修正: `has_odd_disposition_type` → render_risks | 実装依存の解釈を生む標準外の値自体が兆候 |
| D1338 | ~~**In-Reply-To/References の非 msgid 値が未検査**~~ **(解消済み)** | P2 | 参照できない識別子で「続きの体裁」を作る偽スレッド工作。修正: `has_malformed_thread_refs` → render_risks | 「続きの体裁」は件名の Re: だけでなく参照欄の値でも偽装される |
| D1339 | ~~**宛先欄の全欠落が未検査**~~ **(解消済み)** | P2 | To/Cc 一切無しは宛先を見せない BCC 一斉送信の形。修正: `has_no_recipient_headers` → render_risks | 値の異常だけでなく欄の無い配送形状自体も兆候 |
| D1340 | ~~**緊急性の自称ヘッダが未検査**~~ **(解消済み)** | P2 | X-Priority/Importance/MSMail-Priority の高優先度は「急げ」の自称 = BEC の圧力手段。修正: `has_urgency_claim` → render_risks (DMARC 時沈静) | 心理的圧力もヘッダで自称される |
| D1341 | ~~**encoded-word 復号後の構文文字が未検査**~~ **(解消済み)** | P2 | `<>"()\`・アドレス欄の `@` を含む復号結果で欄構造がずれる。修正: `has_structural_encoded_word` → render_risks | 復号は防御の終点ではなく再解釈の起点 |
| D1342 | ~~**メッセージ先頭の BOM が未検査**~~ **(解消済み)** | P2 | BOM を剥がす実装と第1行に載せる実装で全ヘッダ解釈がずれる。修正: `has_leading_bom` → render_risks | 先頭1バイト目は全ヘッダの原点 |
| D1343 | ~~**multipart/alternative 内の添付メンバーが未検査**~~ **(解消済み)** | P2 | 代替表現の場に attachment 形メンバー → メンバー扱いが実装間でずれる。修正: `has_alternative_attachment` → render_risks | 場違いのパートは構造の誤用 |
| D1344 | ~~**HTTP フレーミングヘッダが未検査**~~ **(解消済み)** | P2 | Content-Length/Transfer-Encoding/Host/Connection → 手作り生成・経路異常の兆候。修正: `has_http_framing_headers` → render_risks | プロトコル違いの欄は届け方が偽物の印 |
| D1345 | ~~**text/rfc822-headers パートが未検査**~~ **(解消済み)** | P2 | ヘッダのみ内容型はヘッダ走査が届かない死角。修正: `has_rfc822_headers_part` → render_risks | 内容としてのヘッダと構造のヘッダは別物 |
| D1346 | ~~**CT/CD パラメータ値内コメントが未検査**~~ **(解消済み)** | P2 | コメント剥がし/値として読むで boundary・filename がずれる。修正: `has_param_value_comment` → render_risks | 値中の注釈は解釈を割く |
| D1347 | ~~**パート宣言の message/* サブタイプが未検査**~~ **(解消済み)** | P2 | 添付側 D1266 のみでパート宣言位置は死角。修正: `has_message_subtype_part` → render_risks | 同じ型でも通る場所が違う |
| D1348 | ~~**multipart/x-mixed-replace が未検査**~~ **(解消済み)** | P2 | push 型で後続パートが表示を置き換える。修正: `has_mixed_replace` → render_risks | 時間と共に変わる文書は静止検査で見えない |
| D1349 | ~~**暗号化内容の検査不能が未通知**~~ **(解消済み)** | P2 | multipart/encrypted・PGP ブロックは一切の走査を素通り。修正: `has_opaque_encrypted_content` → render_risks | 検査できない事実自体が検査結果 |
| D1350 | ~~**Content-Type 無宣言パートが未検査**~~ **(解消済み)** | P2 | 既定値適用とスニッフィングで読み手がずれる。修正: `has_missing_part_content_type` → render_risks | 書かれていない型は解釈が割れる |
| D1351 | ~~**パラメータ値内 encoded-word が未検査**~~ **(解消済み)** | P2 | RFC 2047 を値に混ぜると復号/非復号で添付名がずれる。修正: `has_param_encoded_word` → render_risks | 正規方式の別の場に別方式を混ぜる |
| D1352 | ~~**multipart/digest が未検査**~~ **(解消済み)** | P2 | メンバー既定 message/rfc822 を知らない検査は入れ子を見逃す。修正: `has_digest_container` → render_risks | 既定の中身は宣言されずに届く |
| D1353 | ~~**アドレス dot-atom 違反が未検査**~~ **(解消済み)** | P2 | 厳格実装は拒否・寛容実装は正規化で照合がずれる。修正: `has_malformed_addr_spec` → render_risks | 形の崩れた宛名は読み手で受取人が変わる |
| D1354 | ~~**アドレス欄の < > 不対応が未検査**~~ **(解消済み)** | P2 | route-addr の開閉ずれで抽出される差出人が分かれる。修正: `has_unbalanced_route` → render_risks | 括弧の対応は構造の約束 |
| D1355 | ~~**稀な multipart サブタイプが未検査**~~ **(解消済み)** | P2 | parallel/byteranges 等はパート扱いが実装間でずれる。修正: `has_exotic_multipart_subtype` → render_risks | 珍しい器は開け方が係ごとに違う |
| D1356 | ~~**メディア型トークンの形の崩れが未検査**~~ **(解消済み)** | P2 | text/a/b・text/・空白混入で型解釈がずれる。修正: `has_malformed_media_type` → render_risks | 型名の形が崩れれば読み手次第 |
| D1357 | ~~**添付名の %XX 断片が未検査**~~ **(解消済み)** | P2 | filename= 値の %XX は復号有無で添付名がずれる。修正: `has_percent_encoded_filename` → render_risks | 復号する係としない係で別名になる |
| D1358 | ~~**無名 attachment パートが未検査**~~ **(解消済み)** | P2 | 自動命名と空表示で添付名がずれる。修正: `has_unnamed_attachment` → render_risks | 名無しの荷物は係ごとに別の札が付く |
| D1359 | ~~**アドレスドメインの非 ASCII が未検査**~~ **(解消済み)** | P2 | Unicode 表示と punycode/拒否で差出人が違う顔。修正: `has_non_ascii_addr_domain` → render_risks | 異字の町名は読み手で別の町に見える |
| D1360 | ~~**filename / filename* 不一致が未検査**~~ **(解消済み)** | P2 | * 優先と無視で添付名がずれる。修正: `has_conflicting_filename` → render_risks | 二枚の名札は読む係で別名になる |
| D1361 | ~~**偽返信 (Re: だが threading 無し) が未検査**~~ **(解消済み)** | P2 | 続きの体裁を偽装する手作り品。修正: `has_fake_reply_claim` → render_risks | 綴じ紐の無い「続き」は別物 |
| D1362 | ~~**非宣言 base64 本文ブロックが未検査**~~ **(解消済み)** | P2 | 宣言だけ復号する検査にペイロードが見えない。修正: `has_undeclared_base64_block` → render_risks | 「平文です」の箱に暗号の束 |
| D1363 | ~~**空・未終端グループ構文が未検査**~~ **(解消済み)** | P2 | `To: label:;` は宛先を見せない一斉送信形 (D1339 回避)。修正: `has_empty_group_syntax` → render_risks | 宛先の名札が空なら誰にも読めない |
| D1364 | ~~**Usenet 制御ヘッダ混入が未検査**~~ **(解消済み)** | P3 | Control:/Supersedes: 等はメールで意味を持たず制度混在の兆候。修正: `has_usenet_control_header` → render_risks | 別制度の消印が貼られた封筒 |
| D1365 | ~~**添付名のコロン (Windows ADS) が未検査**~~ **(解消済み)** | P2 | `名:型` は ADS 書込みで格納先偽装。修正: `filename_anomalies` に ads_stream | 二つの名前を重ね書きした荷物 |
| D1366 | ~~**非クオート boundary 値内の `;` 混入が未検査**~~ **(解消済み)** | P2 | `boundary=a;b` で区切り解釈がずれる。修正: `has_boundary_semicolon` → render_risks | 途中に切れ目のある区切り札 |
| D1367 | ~~**本文の ANSI/ターミナル制御列が未検査**~~ **(解消済み)** | P2 | ESC 制御列で表示器の内容改竄・OSC52 クリップボード。修正: `has_ansi_escape_body` → render_risks | 見せられた文字が消える手紙 |
| D1368 | ~~**本文の bidi 上書き制御文字が未検査**~~ **(解消済み)** | P2 | 本文中 U+202A-E で表示順を反転 (件名 D1302 の本文版)。修正: `has_bidi_override_body` → render_risks | 文字順を裏返す墨 |
| D1369 | ~~**Content-ID/Content-Location 重複が未検査**~~ **(解消済み)** | P2 | cid 衝突で参照解決が実装間でずれ別内容を差し込める。修正: `has_duplicate_content_id` → render_risks | 同じ札番号の二つの荷物 |
| D1370 | ~~**差出人欄のドメインリテラルが未検査**~~ **(解消済み)** | P2 | `@[ip]` はドメイン評判の対象外の自称。修正: `has_literal_domain_sender` → render_risks | 座標で住処を名乗る差出人 |
| D1371 | ~~**宣言 base64 の 76 字超行が未検査**~~ **(解消済み)** | P2 | 行長超過で復号結果が実装間でずれる。修正: `has_overlong_base64_line` → render_risks | 規格外の長い帯 |
| D1372 | ~~**同一欄の encoded-word charset 混在が未検査**~~ **(解消済み)** | P2 | 欄内で文字コード混在は復号結果がずれる。修正: `has_mixed_encoded_charset` → render_risks | 二つの文字体系の名札 |
| D1373 | ~~**深すぎる multipart 入れ子が未検査**~~ **(解消済み)** | P2 | 4 階層以上は再帰パーサへのリソース消費工作。修正: `has_deep_multipart_nesting` → render_risks | 箱を開けるたび箱が出る梱包 |
| D1374 | ~~**パートヘッダ内の MIME-Version が未検査**~~ **(解消済み)** | P2 | 外側専用の欄の混入で MIME 判定がずれる。修正: `has_part_mime_version` → render_risks | 荷物の札に便の規格番号 |
| D1375 | ~~**カレンダー非招待系 METHOD (CANCEL 等) が未検査**~~ **(解消済み)** | P2 | 偽 CANCEL で実在会議を削除、偽 REPLY で応答捏造。修正: `detect_method_spoof` → CalendarRisk::MethodSpoof | 「無かったことにせよ」の口上 |
| D1376 | ~~**text/enriched/richtext が未検査**~~ **(解消済み)** | P3 | 廃止済み簡易マークアップで表示器間の見え方がずれる。修正: `has_enriched_text_type` → render_risks | 誰も使わない書式の書類 |
| D1377 | ~~**message/* の base64/QP CTE が未検査**~~ **(解消済み)** | P2 | RFC 2046 §5.2.1 違反 — 符号化 .eml はスキャナに内側が見えない。修正: `has_encoded_message_part` → render_risks | 密封した封筒に入った書類束 |
| D1378 | ~~**multipart/signed の署名パート欠落が未検査**~~ **(解消済み)** | P2 | signed を名乗るのに署名パートが無い検証不能構造。修正: `has_unsigned_signed_container` → render_risks | 「封印済み」だが封印が無い箱 |
| D1379 | ~~**In-Reply-To/References の自己参照が未検査**~~ **(解消済み)** | P2 | 自分の Message-ID を参照する偽造スレッド。修正: `has_self_reply_ref` → render_risks | 自分への返信を名乗る葉書 |
| D1380 | ~~**期限自称ヘッダ (Expires/Reply-By 等) が未検査**~~ **(解消済み)** | P3 | 日付で急かせる圧力表示 (X-Priority の期限版)。修正: `has_deadline_claim` → render_risks | 催促を印字した封筒 |
| D1381 | ~~**SA 判定欄 (X-Spam-Status 等) の自称が未検査**~~ **(解消済み)** | P2 | 「無害と判定済み」を送信側が書き込む。修正: `has_spam_verdict_claim` → render_risks | 無害印を自分で捺す書類 |
| D1382 | ~~**廃止整合性欄 (Content-MD5 等) の自称が未検査**~~ **(解消済み)** | P3 | 「照合済み」の体裁を内容側が書き込む。修正: `has_integrity_claim` → render_risks | 検査済み印を出品側が捺す箱 |
| D1383 | ~~**記録抑制要求ヘッダ (X-No-Archive 等) が未検査**~~ **(解消済み)** | P2 | 「痕跡を残すな」の要求 — 証拠隠滅の兆候。修正: `has_suppression_claim` → render_risks | 読んだら捨てろの葉書 |
| D1384 | ~~**addr-spec 位置の encoded-word が未検査**~~ **(解消済み)** | P2 | アドレス内 `=?…?=` で抽出がずれる。修正: `has_encoded_word_addr_spec` → render_risks | 住所の途中に暗号の宛名 |
| D1385 | ~~**ヘッダ先頭の孤児継続行 (WSP 始まり) が未検査**~~ **(解消済み)** | P2 | 親を持たない折りたたみで欄解釈がずれる。修正: `has_leading_continuation` → render_risks | 上の行を持たない続き行の書類 |
| D1386 | ~~**本文冒頭のヘッダ形連続行が未検査**~~ **(解消済み)** | P2 | 再取り込みで後続ヘッダとして復活する格納差異。修正: `has_body_header_block` → render_risks | 本文の顔をした第二の表紙 |
| D1387 | ~~**RFC 1421 PEM ヘッダ (Proc-Type 等) が未検査**~~ **(解消済み)** | P2 | 現行スキャナが暗号化と認識しない死角。修正: `has_pem_markers` → render_risks | 誰も読めなくなった旧規格の封印 |
| D1388 | ~~**下書き残渣ヘッダ (X-Unsent 等) が未検査**~~ **(解消済み)** | P3 | エクスポート品・手作り生成の兆候 (Bcc 露出も)。修正: `has_draft_residue` → render_risks | 机の中の控えが届いた葉書 |
| D1389 | ~~**Exchange 組織内記録欄 (Organization-* 等) の自称が未検査**~~ **(解消済み)** | P2 | AuthAs: Internal で社内発信の体裁を偽造。修正: `has_exchange_org_claim` → render_risks | 来客が自署する構内通行証 |
| D1390 | ~~**配送記録欄 (Return-Path/Delivered-To) の重複が未検査**~~ **(解消済み)** | P3 | 再注入ループ・系統重複の残渣。修正: `has_dup_delivery_headers` → render_risks | 二度捺された配達証印 |
| D1391 | ~~**添付名のドット・空白始まり (隠れ名) が未検査**~~ **(解消済み)** | P2 | dotfile は一覧に現れない添付。修正: `has_hidden_filename` → render_risks | 透明インクの名札の添付 |
| D1392 | ~~**CT/CD パラメータのクオート不対応が未検査**~~ **(解消済み)** | P2 | 未終端クオートで添付名境界がずれる。修正: `has_unbalanced_param_quote` → render_risks | 閉じられない引用符の書類 |
| D1393 | ~~**添付名の Windows 非合法文字 (* ? \| < >) が未検査**~~ **(解消済み)** | P2 | 保存不能文字で宣言名と保存名がずれる。修正: `has_invalid_filename_chars` → render_risks | 使えない文字の宛名 |
| D1394 | ~~**RFC 2231 連番パラメータの欠番が未検査**~~ **(解消済み)** | P2 | *0/*2 で *1 欠番 — 連結実装差で添付名ずれ。修正: `has_rfc2231_gap` → render_risks | 欠巻の分冊百科 |
| D1395 | ~~**パート Content-ID の角括弧欠落が未検査**~~ **(解消済み)** | P2 | cid: 参照解決が実装間でずれる。修正: `has_unbracketed_content_id` → render_risks | 額縁に入らない図版番号 |
| D1396 | ~~**符号化添付名の制御文字パーセント符号化が未検査**~~ **(解消済み)** | P2 | `filename*=…%0a` で復号後改行を含む名。修正: `has_encoded_control_filename` → render_risks | 名札の裏の第二の名前 |
| D1397 | ~~**Errors-To/Return-Error-To バウンス転送指示が未検査**~~ **(解消済み)** | P3 | 不達通知を盗み見る旧来欄。修正: `has_bounce_directive` → render_risks | 転送先自書の案内 |
| D1398 | ~~**同一パート run 内の CT/CD/CTE/Content-ID 重複が未検査**~~ **(解消済み)** | P2 | 採用値が実装間でずれる。修正: `has_part_header_dup` → render_risks | 箱に二枚のラベル |
| D1399 | ~~**charset 無し text/* + 高位バイト本文が未検査**~~ **(解消済み)** | P2 | 文字コード推測が実装間でずれる。修正: `has_missing_charset_hibit` → render_risks | 言語不明記の手紙 |
| D1400 | ~~**旧式 Encrypted:/Decryptable: 欄の自称が未検査**~~ **(解消済み)** | P3 | 意味を持たない暗号化自称。修正: `has_legacy_encrypted_header` → render_risks | 「封印済」と書かれた透ける封筒 |
| D1401 | ~~**外側 Content-Type/CD/CTE の重複が未検査**~~ **(解消済み)** | P2 | メディア型採用が実装間でずれる。修正: `has_dup_mime_headers` → render_risks | 二度記入の種類欄 |
| D1402 | ~~**boundary パラメータの 70 文字超過が未検査**~~ **(解消済み)** | P2 | 切り詰め実装と区切り解釈がずれる。修正: `has_long_boundary` → render_risks | 枠からはみ出す見出し線 |
| D1403 | ~~**表示名中の URL 文字列が未検査**~~ **(解消済み)** | P2 | 表示名リンク化で誘導経路に。修正: `has_url_display_name` → render_risks | URL を刷った名刺 |
| D1404 | ~~**アドレスドメインのアンダースコア混入が未検査**~~ **(解消済み)** | P3 | 非合法ラベル文字で名指しがずれる。修正: `has_underscore_domain` → render_risks | 区画外記号の宛名 |
| D1405 | Content-Transfer-Encoding の値が単一トークンでない | base64; x 等は先頭読みと未知値扱いで復号がずれる | 値が単一クリーントークンでない CTE を検出 | kaname-render |
| D1406 | Deliver-To/Deliver-Date/X-Deliver-To 等の裸到着記録欄 | 送信側が「配送済み」の体裁を自称 | 外側ヘッダの裸到着記録欄を検出 | kaname-render |
| D1407 | msgid のドメイン部が […] リテラル | 手作り生成品の兆候 (MUA は生成しない) | msgid 欄の @ 直後が [ で始まる形を検出 | kaname-render |
| D1408 | アドレスのローカル/ドメイン部が空 (a@/@b/a@@b) | 抽出と拒否で宛名がずれる | クオート/コメント外 @ の両側 atom 空を検出 | kaname-render |
| D1409 | multipart の preamble に非空内容 | 規格上表示されない領域に注記/ペイロード潜伏 | 宣言 boundary より前の非空行を検出 | kaname-render |
| D1410 | multipart の epilogue に非空内容 | 閉じ boundary の向こうへの潜伏 | 外側閉じ boundary 以降の非空行を検出 | kaname-render |
| D1411 | 非 text/* 型への charset= パラメータ | 無視と適用で解釈がずれる | CT 主型が text/message 以外で charset= を検出 | kaname-render |
| D1412 | Newsgroups/Path/Xref/NNTP-* 経路欄 | メールに無い制度の欄の混入 | 外側ヘッダの NNTP 経路欄を検出 | kaname-render |
| D1413 | Sensitivity: 自称機密度欄 | 「機密案件」の体裁を送信側が自称 | 外側ヘッダの sensitivity 系欄を検出 | kaname-render |
| D1414 | Message-ID/Resent-Message-ID に <…> が複数 | 採用識別子が実装間でずれる | msgid 欄の < 個数を検査 | kaname-render |
| D1415 | From/Sender/Return-Path が mailer-daemon 等の役割名 | 偽配送失敗通知の形 | 差出人欄 addr-spec ローカル部を検査 | kaname-render |
| D1416 | Apparently-From/X-Apparently-Sender 等差出人側見せかけ欄 | 「見せかけ差出人」の体裁を自称 | 外側ヘッダの差出人側 Apparently-* を検出 | kaname-render |
| D1417 | Content-Type メディア型がクオート | 引用符の剥がし/拒否で型解釈がずれる | CT 値先頭の引用符を検出 | kaname-render |
| D1418 | List-* 便益欄があるのに List-Id 無し | 偽 unsubscribe 誘導の体裁 | List-* 欄と List-Id の有無を突き合わせ | kaname-render |
| D1419 | 添付名が 255 バイト超 | 保存名と表示名がずれる | CT/CD 添付名値の長さを検査 | kaname-render |
| D1420 | CT/CD に空名パラメータ (;= / ; =) | 以降パラメータ解釈がずれる | ; 直後の = を検出 | kaname-render |
| D1421 | 本文に単独 `.` 行 (SMTP DATA 終端形) | 切り捨て/表示で以降の見え方がずれる | 本文の孤立ドット行を検出 | kaname-render |
| D1422 | 本文中の mbox `From ` 区切り行 | mbox 格納で第2メッセージが潜む | `From `+`@`+4桁年の行を検出 | kaname-render |
| D1423 | `Reply-To:` の複数アドレス | 返信の見えない分流 | 引用・コメント外の @ 個数とカンマを検査 | kaname-render |
| D1424 | 外側ヘッダの `Content-Disposition:` | メール全体を添付扱いする実装とずれる | 外側ヘッダの CD 行を検出 | kaname-render |
| D1425 | 外側ヘッダに Received: 皆無 | 配送を経ていない手作り生成品の兆候 | 外側ヘッダの received: 行の有無を検査 | kaname-render |
| D1426 | start=<cid> が指す Content-ID 無し | ルート部品の選び方が実装間でずれる | start= 値と宣言 Content-ID を突き合わせ | kaname-render |
| D1427 | List-Id: が <label.host> 形でない | 厳格実装でリスト識別不能・手作り品の兆候 | <…> と内部ドットを検査 | kaname-render |
| D1428 | Resent-Bcc: 欄の残存 | 再送ブロックの隠し宛先露出 | 外側ヘッダの resent-bcc: を検出 | kaname-render |
| D1429 | boundary*= / boundary*0= 拡張記法 | 区切りを読める実装と見失う実装で構造ずれ | CT 行の boundary* 形を検出 | kaname-render |
| D1430 | 添付名が URL 形 (:// 含有) | リンク表示と保存名で添付の顔がずれる | CT/CD 添付名値の :// を検査 | kaname-render |
| D1431 | 緊急度欄の矛盾併記 (急げ+不急) | 優先度表示が実装間でずれる | X-Priority/Priority/Importance の高低両立を検査 | kaname-render |
| D1432 | 外側ヘッダに From: 皆無 | 必須欄欠落で差出人の読みがずれる | from:/resent-from: 行の有無を検査 | kaname-render |
| D1433 | dkim=pass を名乗るのに DKIM-Signature 欄が無い | 検証済み体裁の自称印 | 署名欄不在と dkim=pass 判定の矛盾を検査 | kaname-render |
| D1434 | multipart/signed|encrypted に protocol= 無し | 署名・暗号方式が特定不能 | 両型 CT 行の protocol= 有無を検査 | kaname-render |
| D1435 | Thread-Index/Topic が参照欄無しで存在 | 参照できない「続きの体裁」(偽スレッド) | thread 印と参照欄の不一致を検査 | kaname-render |
| D1436 | addr-spec の %-hack/UUCP ! 経路構文 | 経路解釈する実装としない実装で宛名ずれ | アドレス欄 @ トークン内 %/! を検査 | kaname-render |
| D1437 | Subject が encoded-word 復号で re: 始まり・参照欄無し | 生読み偽返信検査 (D1361) の符号化回避 | 先頭 encoded-word を Q/B 復号し re: 始まり+参照欠落を検査 | kaname-render |
| D1438 | multipart/report に report-type= 無し | 報告種別が特定不能 | CT 行の report-type= 有無を検査 | kaname-render |
| D1439 | 裸の Charset:/Encoding: 宣言欄 (RFC 2978/1154 廃止) | 尊重/無視で本文の読みがずれる | 外側ヘッダの charset:/encoding: 行を検査 | kaname-render |
| D1440 | 非 message/* パートヘッダに From/Subject 等のメッセージ級欄 | パート属性と読む実装と飾り扱いでずれ | パートヘッダ run 内のメッセージ級欄を検査 | kaname-render |
| D1441 | HTTP 応答欄 (Set-Cookie/Location/Refresh/ETag/CSP 等) の混入 | 別制度の記録=連結ミスor誘導の兆候 | 外側ヘッダの HTTP 応答欄を検査 | kaname-render |
| D1442 | multipart/related に type= 無し | ルート部品の型が特定不能 (RFC 2387) | CT 行の type= 有無を検査 | kaname-render |
| D1443 | In-Reply-To に複数 msgid 併記 | 単一返信先欄の統合体裁偽造 | 値内の msgid 数を検査 | kaname-render |
| D1444 | 添付名の末尾 . / 空白 | Windows が保存時に剥がし宣言名とずれる | CT/CD 添付名値の末尾を検査 | kaname-render |
| D1445 | 緊急度欄 (X-Priority/Priority/Importance/X-MSMail-Priority) の規格外値 | 手書き生成の形跡・読み手で強弱ずれ | 値を既定集合と照合 | kaname-render |
| D1446 | From/Sender 等 mailbox 欄のグループ構文 | 先頭メンバを差出人に読む/欄捨てるでずれ | クオート・コメント除去後 `:`…`;` を検査 | kaname-render |
| D1447 | ヘッダ run に `:` を欠く壊れ行混入 | 打ち切り/読み飛ばし/継続で以降全行ずれ | 外側ヘッダ物理行の `:` 有無を検査 | kaname-render |
| D1448 | ヘッダ名に非印刷文字・空白・非ASCII | 厳格実装は欄ごと拒否で読みずれ | 名前部バイト種 (33–126) を検査 | kaname-render |
| D1449 | In-Reply-To/References の重複 | 一意欄の重複で先頭/末尾読みがずれる (D1306 は参照欄対象外) | 外側ヘッダの参照欄行数を検査 | kaname-render |
| D1450 | 識別欄 (From/To/Subject/Message-ID 等) の空値 | 空値と欠落で読みがずれる | 外側ヘッダの識別欄空値を検査 | kaname-render |
| D1451 | MIME 欄 (Content-Type/Disposition/CTE 等) の空値 | 既定値適用 vs 欄捨てで型・添付判定がずれる | 外側+パート全 run の空値を検査 | kaname-render |
| D1452 | charset= 空値 | 既定 charset vs 空文字名で文字解釈がずれる | CT 行の charset パラメータ空値を検査 | kaname-render |
| D1453 | HTTP 要求欄 (Cookie/Authorization/Referer/Accept-* 等) の混入 | 資格情報漏洩・別制度記録の混入 | 外側ヘッダの HTTP 要求欄を検査 | kaname-render |
| D1454 | multipart/alternative の忠実度逆順 (plain が html より後) | 先頭/末尾採用で表示・検査対象がずれる | メンバー CT 並びを検査 | kaname-render |
| D1455 | Content-Disposition 行の boundary= 混入 | boundary を拾う実装が構造を誤読 | CD 行の boundary= を検査 | kaname-render |
| D1456 | From/Sender 値に @ を含む宛名が無い | 名のみ読む/欄捨てるで差出人がずれる | クオート・コメント除去後の @ 有無を検査 | kaname-render |
| D1457 | boundary 値が - 終わり/内部に -- を含む | 開き区切りが閉じ形と紛らわしく構造誤読 | boundary 値の末尾 -/内部 -- を検査 | kaname-render |
| D1458 | Received に節・コメント・日付のいずれも無い | 手書き偽装消印 | Received 値の節/コメント/日付有無を検査 | kaname-render |
| D1459 | 外側 MIME-Version の重複 | 一意欄重複で版解釈がずれる | 外側 MIME-Version 行数を検査 | kaname-render |
| D1460 | 宣言 boundary が本文で不使用 (部品ゼロ multipart) | 全本文が preamble 扱いになるずれ | 宣言 boundary の本文使用を検査 | kaname-render |
| D1461 | In-Reply-To/References に <…> 形 msgid が無い | 厳格実装で参照欄ごと捨てられる | 参照欄値の < 欠落を検査 | kaname-render |
| D1462 | multipart/signed で protocol あり・micalg 無し | ハッシュ方式不明で検証不能の署名体裁 | signed 器の micalg= 欠落を検査 | kaname-render |
| D1463 | 本文 text/* 部品が CD: attachment | 本文が添付として隠れる | text/* 部品の attachment 宣言を検査 | kaname-render |
| D1464 | ヘッダ/本文の区切り空行が無い | 全文がヘッダ/本文のみかで構造がずれる | ヘッダ形行+空行欠落の併存を検査 | kaname-render |
| D1465 | multipart/related の type= が実在メンバー型を指さない | ルート部品解決が実装間でずれる | type= とメンバー CT の一致を検査 | kaname-render |
| D1466 | 添付名の拡張子と宣言 CT の意味的矛盾 (exe+image 等) | 名札偽装で添付の顔がずれる | パート単位の CT/拡張子矛盾を検査 | kaname-render |
| D1467 | 本文 cid: 参照に合う Content-ID 部品が無い | 埋め込み解決失敗で見え方ずれ | cid: 参照と宣言 ID の照合 | kaname-render |
| D1468 | List-Id 無しの List-Post/Subscribe/Help/Archive/Owner | 名乗らぬ偽 ML 窓口 | List-Id 欠落下の ML 欄を検査 | kaname-render |
| D1469 | 添付名が `-` で始まる (RFC2231 %2d 含む) | 保存後オプション誤読 | 先頭ハイフン検査 | kaname-render |
| D1470 | 添付名に $()/${}/バッククォート等シェル式 | 保存名のシェル展開工作 | シェル式混入検査 | kaname-render |
| D1471 | X-Face/Face/X-Image-URL 送信者指定顔写真 | 偽アバターで差出人信用偽装 | 顔写真欄の存在検査 | kaname-render |
| D1472 | boundary 値に空白混入 | 区切り照合の実装間ずれ | 引用符内空白検査 | kaname-render |
| D1473 | ハイフン欠落した標準欄名の綴り違い (MessageID 等) | 欄名正規化で解釈ずれ | 綴り違い欄名の検査 | kaname-render |
| D1474 | CTE 値が引用符付き ("base64") | 剥がす実装と拒否で復号ずれ | 引用符始まり検査 | kaname-render |
| D1475 | Content-Description 値に URL 混入 | 説明欄経由の誘導リンク | URL 存在検査 | kaname-render |
| D1476 | Resent-* 欄が Resent-From/Date を欠く | 体裁だけの転送履歴 | 必須ペア欠落検査 | kaname-render |
| D1477 | X-Original-Message-ID/From/Subject/Date 等の元の値欄 | 真の値露出・元体裁捏造 | X-Original-* 欄検査 | kaname-render |
| D1478 | DomainKey-Signature/X-DKIM 系の廃止・模倣署名欄 | 検証不能な封印体裁 | 旧式署名欄検査 | kaname-render |
| D1479 | Archived-At/X-Archived-At 等の原本参照 URL | 原本体裁の誘導リンク | アーカイブ欄検査 | kaname-render |
| D1480 | Message-ID/参照欄の <<…>> 入れ子括弧 | 括弧層差で照合ずれ | 入れ子括弧検査 | kaname-render |
| D1481 | text/plain 本文の HTML マークアップ混入 | 推測描画 vs 厳守表示のずれ |
| D1482 | filename= が CT / name= が CD の逆配置 | 欄正規 param 読み vs 横断読みのずれ |
| D1483 | boundary が閉じ区切りのみ (部品ゼロ) | 開き無し容器の構造解釈ずれ |
| D1484 | ヘッダ値の encoded-word 外 =XX | QP 復号の有無で表示ずれ |
| D1485 | 本文区切り行が boundary と大小写のみ違う | 厳密比較 vs 正規化の構造ずれ |
| D1486 | CT/CD の `;` が行末裸・連続 | エラー vs 読み飛ばしの型解釈ずれ |
| D1487 | `= 値` の空白挟みパラメータ | 空白を含める実装 vs 飛ばす実装 |
| D1488 | List-Unsubscribe 無しの -Post 欄 | 修飾欄単独の機構偽装 |
| D1489 | パート本文先頭の BOM | BOM 優先 vs charset 優先の解釈ずれ |
| D1490 | `*=`/`name*foo=` 異常連番 param | 厳格捨て vs 寛容拾い |
| D1491 | 閉じ区切り `--b--` の重複・先行 | 閉じで止める vs 拾い続ける構造ずれ |
| D1492 | msgid `<…>` 内の非 ASCII | 識別子採用 vs 棄却のずれ |
| D1493 | param 名と = の間の空白 (`name =v`) | trim する実装 vs 未知キー化 |
| D1494 | alternative の同型メンバー重複 | 最初採用 vs 最後採用のずれ |
| D1495 | 大文字混じり param 名 | 畳む実装 vs 畳まない実装 |
| D1496 | alternative に text/* メンバー無し | 部品描画 vs 添付落としのずれ |
| D1497 | 同名 param の素/拡張併記 (`filename=` + `filename*=`) | 採用規則差で名札がずれる |
| D1498 | Message-ID `<abc>`/`<a@>`/`<>` の住所欠落 | 厳格実装が識別子を捨てる |
| D1499 | obs-route `<@r,@r:u@h>` 経路指定 | 経路解釈の有無で宛名がずれる |
| D1500 | アドレス欄の `<<a@b>>` 入れ子括弧 | 剥がし方の差で宛名がずれる |
| D1501 | CT/CD の空白区切り param 継ぎ (`text/plain charset=…`) | `;` 区切り実装が param を見失う |
| D1502 | CTE の規定外符号化名 (uuencode/binhex 等) | 素通し vs 既定扱いで本文がずれる |
| D1503 | alternative 内の alternative メンバー | 降下 vs 部品扱いで本文がずれる |
| D1504 | `;` 区切りの `=` 無し裸トークン | 値なし param vs ゴミ扱いのずれ |
| D1505 | text/plain+base64 部品の復号 HTML | 復号表示 vs 推測描画でずれる |
| D1506 | filename/name 値の生制御バイト | 除去 vs 残存で名札がずれる |
| D1507 | 差出人ドメインのドット欠落 (a@localhost) | 拒否 vs 組織内推測でずれる |
| D1508 | アドレス欄の空 `<>` | 括弧採用実装で宛先が消える |
| D1509 | text/plain+QP 部品の復号 HTML | 復号表示 vs 推測描画でずれる |
| D1510 | filename/name の生非 ASCII | charset 推測で名札がずれる |
| D1511 | 空の型/サブタイプ (text/, /plain) | 既定値 vs 破棄でずれる |
| D1512 | 型トークン内空白 (text /plain) | 除去 vs 破棄でずれる |
| D1513 | CTE の大文字形 (BASE64) | 厳密比較実装が復号しない |
| D1514 | msgid `<a@b@c>` 複数 @ | 切断位置で識別子がずれる |
| D1515 | パラメータ値内の裸 = | 名値切り分けがずれる |
| D1516 | msgid 括弧内空白 | trim/保持で識別子がずれる |
| D1517 | 宛名ローカル部の非 ASCII | SMTPUTF8 vs ASCII のみでずれる |
| D1518 | 本文の `..` 始まり行 | dot-stuffing 復元差異 |
| D1519 | CD の大文字形 (Attachment) | 厳密比較実装が添付を見逃す |
| D1520 | CTE 値内空白 (base 64) | 除去 vs 破棄で復号有無がずれる |
| D1521 | 宛名欄の未終端コメント | 行末読み vs 破棄でずれる |
| D1522 | msgid の未終端 `<` | 識別子の読み終わりがずれる |
| D1523 | 宛名欄の裸 `;` | 分割 vs 構文エラーでずれる |
| D1524 | `*=` の危険 charset (utf-16/utf-7) | 復号器で名札がずれる |
| D1525 | 宛名欄の未終端クオート | 行末読み vs 破棄でずれる |
| D1526 | 宛名欄の `<`/`>` 崩れ | 行末読み vs 構文エラーでずれる |
| D1527 | encoded-word の危険 charset | 復号器で表示がずれる |
| D1528 | 宛名欄の `@` 無し `<…>` | 括弧採用 vs 全体読みでずれる |
| D1529 | msgid 欄内の encoded-word | 復号照合 vs 生採用でずれる |
| D1530 | `*N=` と `*N*=` の混在 | 連結方法で名札がずれる |
| D1531 | 宛名欄の空白継ぎ裸宛名 | 分割方法で宛先数がずれる |
| D1532 | `Content-ID: <abc>` の @ 無し | cid 厳密照合で解決不能 |
| D1533 | `From::` 二重コロン欄名 | 構文エラー vs 許容で全欄ずれ |
| D1534 | `… JST` 名前付きゾーン | 既知名解釈 vs 破棄で時刻ずれ |
| D1535 | `25 Sep 25` 2桁年 | ピボット規則で世紀ずれ |
| D1536 | `From: (notes)` 注釈のみ | 宛名空 vs 注釈流用でずれ |
| D1537 | `a@b，c@d` 全角区切り | ASCIIのみ切る実装で宛先ずれ |
| D1538 | `<a@b> junk` 括弧後ゴミ | 括弧のみ採用で宛名ずれ |
| D1539 | `<a@b> <c@d>` 連続括弧 | 宛名数の解釈ずれ |
| D1540 | `*/*` ワイルドカード型 | 既定値 vs 破棄で本文ずれ |
| D1541 | `List-Unsubscribe: <javascript:…>` | 解除ボタンで任意スキーム実行 |
| D1542 | `From: "a@b"` クオートのみ | 宛名抽出 vs 流用でずれ |
| D1543 | `To: team: a@b` 未閉鎖グループ | 構文エラー vs 自動閉で宛先ずれ |
| D1544 | `CTE: base64, quoted-printable` | 複数値の採用位置で復号ずれ |
| D1545 | `<a@b> junk` msgid 後ゴミ | 識別子の終端がずれる |
| D1546 | `a@[name]` 非 IP リテラル | 受理 vs 拒否で宛名ずれ |
| D1547 | ゾーン無し Date | ローカル時刻 vs エラーでずれ |
| D1548 | `Content.Type:` ドット欄名 | 欄名許容 vs 拒否でずれ |
| D1549 | `〈a@b〉` 全角括弧宛名 | 正規化 vs 生読みでずれ |
| D1550 | `a@b@c` 二重 @ | 切断位置で宛名ずれ |
| D1551 | `<a@b..c>` 連続ドット | 受理 vs 破棄で照合ずれ |
| D1552 | CT/CD 値中 `=?…?=` | 復号 vs 生採用で型ずれ |
| D1553 | `.a@x`/`a.@x` 端ドット | 拒否 vs 受理で宛名ずれ |
| D1554 | `a@b..c` ドメイン空ラベル | 受理 vs 拒否で宛名ずれ |
| D1555 | `25 Foo 2025` 未知月名 | 月解釈で日付ずれ |
| D1556 | `a..b@x` ローカル空 atom | 拒否 vs 受理で宛名ずれ |
| D1557 | `a/b@x` 裸特殊文字ローカル | 拒否 vs 受理で宛名ずれ |
| D1558 | `a@b.123` 数値 TLD | フィルタ vs 受理で宛名ずれ |
| D1559 | `25:00` 範囲外時刻 | 丸め vs エラーで日付ずれ |
| D1560 | `a@-b.x` 端ハイフンラベル | 拒否 vs 受理で宛名ずれ |
| D1561 | `32 Sep` 範囲外の日 | 丸め vs エラーで日付ずれ |
| D1562 | `a@.b.c` 先頭ドット | 拒否 vs 受理で宛名ずれ |
| D1563 | `<a@.b>` msgid 先頭ドット | 識別子破棄で照合ずれ |
| D1564 | `a@[999.1.1.1]` 範囲外 octet | 拒否 vs 受理で宛名ずれ |
| D1565 | `+2560` 範囲外 TZ | 丸め vs エラーで日付ずれ |
| D1566 | `25 09 2025` 数字月 | 旧式のみ受理でずれ |
| D1567 | `<a..b@x>` msgid 連続ドット | 識別子破棄で照合ずれ |
| D1568 | `a＠b.x` 全角＠ | 正規化 vs 生読みでずれ |
| D1569 | 曜日と日付不一致 | 検証 vs 無視で評価ずれ |
| D1570 | `20x5` 非数字年 | エラー vs 拾いで日付ずれ |
| D1571 | `+0000 EXTRA` ゾーン後 | エラー vs 無視で日付ずれ |
| D1572 | `List-Id: abc` 裸形 | 欄破棄 vs 拾いで ML ずれ |
| D1573 | `text/plain/extra` 二重区切り | 型解釈がずれる |
| D1574 | `a@1.2.3.4` 裸 IPv4 | ドメイン vs リテラルでずれ |
| D1575 | `a。b@x` 全角ピリオド | 正規化 vs 生読みでずれ |
| D1576 | `<.a@x>` ローカル端ドット | 識別子破棄で照合ずれ |
| D1577 | `Sep 25 2025` 月先頭 | 並びずれで日付ずれ |
| D1578 | `"<a@b>"` クオート msgid | 剥がし vs 含めで照合ずれ |
| D1579 | ローカル部 64 字超 | 検査 vs 受理で宛名ずれ |
| D1580 | ドメインラベル 63 字超 | 拒否 vs 受理で宛名ずれ |
| D1581 | `From：x` 全角コロン区切り | 欄なし vs 欄ありでずれ |
| D1582 | `Monday, 25 Sep` 非3文字曜日 | エラー vs 読み飛ばしでずれ |
| D1583 | `a@b　c@d` 全角スペース | 1宛名 vs 2宛名でずれ |
| D1584 | `a@b,,c@d` 空要素 | 無視 vs 欄破棄で宛先ずれ |
| D1585 | ヘッダのコロン無し行 | 打ち切り vs 読み飛ばしでずれ |
| D1586 | Received `;` 日時印無し | 欄破棄 vs 拾いで経過記録ずれ |
| D1587 | `Message_ID:` `_` 綴り欄名 | 文字通り vs 正規化で欄種別ずれ |
| D1588 | `wednesday/midnight` 未知主型 | octet-stream 既定 vs 拒否でずれ |
| D1589 | `From:`/`Date:`/`Subject:` 重複欄 | 先読み vs 後読みで同一性ずれ |
| D1590 | `a@b <c@d>` 額縁前の裸宛名 | 先採用 vs 額縁採用で宛名ずれ |
| D1591 | `Thu 25 Sep` コンマ無し曜日 | エラー vs 読み飛ばしで日付ずれ |
| D1592 | `Sub ject:` 非 ftext 欄名 | 欄破棄 vs 読みで欄構成ずれ |
| D1593 | CT/CD 型本体の `,` | 先採用 vs 欄破棄で型ずれ |
| D1594 | `；`/`＝` 全角 param 句読点 | 潰れ vs 正規化で param ずれ |
| D1595 | `Content-ID` 重複 | cid 解決の先読み/後読みずれ |
| D1596 | `<a b@c>` 識別子内空白 | 込み読み vs 切詰で照合ずれ |
| D1597 | ヘッダ全域 LF のみ改行 | CRLF 必須 vs 寛容で欄構成ずれ |
| D1598 | `To:`/`Cc:`/`Bcc:`/`Reply-To:` 重複 | 結合 vs 先/後採用で宛先ずれ |
| D1599 | ヘッダ内の空白のみ行 | 継続行 vs 終端で欄構成ずれ |
| D1600 | CT/CD param 未終端 `"` | 行末読み vs 破棄で境界/charset ずれ |
| D1601 | `List-*` 欄の裸 URL | `<>` 必須 vs 寛容で解除欄ずれ |
| D1602 | 表示名 `"a@b"` + 別額縁宛名 | 引用部を宛名と誤読する偽装 |
| D1603 | `<a(x)@b>` 識別子内コメント | 剥がす vs 保持で照合ずれ |
| D1604 | `From: John Doe` 語句のみ宛名欄 | 拒否 vs 推測で差出人ずれ |
| D1605 | 先頭行が継続行のみ | ヘッダ起点ずれで欄構成が崩れる |
| D1606 | 非クオート表示名内 `,` | 宛名区切り vs 表示名で宛先集合ずれ |
| D1607 | `List-*` 欄重複 | 先読み/後読みで ML 同一性ずれ |
| D1608 | `List-*` の `<`/`>` 不一致 | 行末読み vs 欄破棄で解除欄ずれ |
| D1609 | クオート値内 `;` | `;` 単純分割で boundary/filename がずれる |
| D1610 | 時刻無き日付欄 | 深夜扱い vs 構文エラーで並びずれ |
| D1611 | アドレス欄の入れ子コメント | 浅い除去器が内側を残す |
| D1612 | encoded-word 連接 | 間の空白を落とす vs 残すで表示ずれ |
| D1613 | メディア型の大文字形 | 厳密比較で型を見逃しずれ |
| D1614 | `filename*=` の `'` 欠落 | 厳格実装破棄 vs 素通しで名札ずれ |
| D1615 | 識別子内の非 IP リテラル | 厳格実装が識別子を捨て照合ずれ |
| D1616 | 空クオート表示名 `""` | 捨てる vs 空採用で差出人表示ずれ |
| D1617 | コメント内のアドレス構造 | 注釈走査で別住所を拾いずれ |
| D1618 | クオート内の `;` | クオート非読み実装で宛名分割ずれ |
| D1619 | `<…>` 内のコメント | 剥がす vs 保持で宛名ずれ |
| D1620 | 空ドメインリテラル `a@[]` | 受理 vs 構文エラーで宛名ずれ |
| D1621 | 空白継ぎの二重メディア型 | 先/後採用で型解釈ずれ |
| D1622 | ドメイン部の DNS 外文字 | 厳格実装拒否で宛名ずれ |
| D1623 | 識別子の全角額縁 | ASCII のみ実装が識別子を見失う |
| D1624 | 裸 param 値の `\` | エスケープ vs 生採用で名札ずれ |
| D1625 | 識別子の空額縁 `<>` | 捨てる vs 残すで照合ずれ |
| D1626 | 識別子 `<…>` 内の %/! | 経路解釈で照合キーずれ |
| D1627 | 額縁の外の裸 `@word` | 表示名の採用ずれ |
| D1628 | 識別子 `<…>` 内の `;` | 区切り優先で照合ずれ |
| D1629 | 宛名区切りの全角 `；` | ASCII のみ分割で宛名が一つに |
| D1630 | 識別子 `<…>` 内の生非 ASCII | 正規化 vs 拒否で照合ずれ |
| D1631 | 識別子 `<…>` 内のクオート | 剥がす vs 生採用でずれ |
| D1632 | Date の1桁時刻 | 丸め vs 構文エラーで日付ずれ |
| D1633 | 宛名 `<…>` 内の `,` | 内側区切り vs 壊れた単一宛名でずれ |
| D1634 | 宛名トークン途中の `"` | クオート開始 vs 字で宛名ずれ |
| D1635 | 識別子の `<` 無し `>` | 字として残す vs 捨てるでずれ |
| D1636 | CT/CD の `;;` 空節 | 無視 vs 欄破棄で読みずれ |
| D1637 | 識別子 `<…>` 内の残存非合法字 | 厳格実装が識別子を捨てる |
| D1638 | 宛名 `<…>` 内の `;` | 区切り vs 壊れた宛名でずれ |
| D1639 | Date の4節時刻 | 切捨て vs 構文エラーで日付ずれ |
| D1640 | 宛名 `<…>` 内途中の `"` | クオート開始 vs 字でずれ |
| D1641 | Sender ありで From 無し | Sender採用 vs 欄破棄で差出人ずれ |
| D1642 | パート側 MIME-Version | パート版を拾う vs 外側のみで判定ずれ |
| D1643 | ローカル部の裸 `\` | エスケープ vs 字で宛名ずれ |
| D1644 | 名札以外 param の生非 ASCII | 生読み vs 破棄で param ずれ |
| D1645 | MIME 欄 (CT/CD/CTE) の空値 | 既定値丸め vs 欄破棄でずれ |
| D1646 | 宛名のクオート付きドメイン `a@"b.c"` | 受理 vs 構文エラーで宛名ずれ |
| D1647 | 名札以外 param の裸の第二 `=` | 値残し vs 破棄で param ずれ |
| D1648 | 4字以上の月名 `September` | 先頭3字受理 vs 全体一致で日付ずれ |
| D1649 | Content-Type の型トークン欠落 | 既定値 vs 欄破棄で本文ずれ |
| D1650 | ドメイン部の空白 `a@b .c` | 継続 vs 終端で宛名ずれ |
| D1651 | param 値の直後空白 `charset= x` | 含める vs 除くで値ずれ |
| D1652 | 空白分断ゾーン `+09 00` | ゾーン終了 vs 継続で日付ずれ |
| D1653 | Date の年欠落 `25 Sep` | 当年みなし vs 構文エラーでずれ |
| D1654 | `-` 区切り日付 `25-Sep-2025` | 分割 vs トークン破棄でずれ |
| D1655 | CTE 値の `;` param | 値の一部 vs `;` で切るで符号化ずれ |
| D1656 | param キーの非 token 文字 | 欄破棄 vs 生読みで値ずれ |
| D1657 | Date の二時刻 `12:00 13:00` | 先読み/後読みで日付ずれ |
| D1658 | クオート boundary の端空白 | 保持 vs trim で区切りずれ |
| D1659 | param 裸値の `:` | 値切断 vs 残存で param ずれ |
| D1660 | Date の二曜日名 | 先採用/後採用で整合ずれ |
| D1661 | `Message-ID:` の `<>` 欠落 | 括弧省略 vs 欄破棄で照合ずれ |
| D1662 | `12:00 0900` 符号なしゾーン | ゾーン採用 vs 余分語で日付ずれ |
| D1663 | `;x="a"b` クオート閉じ後の続き文字 | 読み切り vs 残存で値ずれ |
| D1664 | `2025 Sep 25` 年先頭日付 | 読める vs 読めないで日付ずれ |
| D1665 | `12:00 PM` AM/PM 記号 | 捨てる vs 12時間表記で日付ずれ |
| D1666 | `Message-ID:` の二識別子 | 先採用/後採用で照合ずれ |
| D1667 | `team: a@b; team: c@d;` 重複グループ名 | 結合 vs 上書きで宛先ずれ |
| D1668 | `25/09/2025` `/` 区切り日付 | 読める vs 読めないで日付ずれ |
| D1669 | 親子 multipart の同一 boundary 再利用 | 区切り帰属が実装ごとに揺れる |
| D1670 | `+090`/`+9` ゾーン桁異常 | 丸め vs 破棄で日付ずれ |
| D1671 | `25.09.2025` `.` 区切り日付 | 読める vs 読めないで日付ずれ |
| D1672 | `+0900 -0500` 二数値ゾーン | 先採用/後採用で日付ずれ |
| D1673 | `Received:` の `from` 節欠落 | 欄破棄 vs 残節読みで経路ずれ |
| D1674 | Date 欄ゾーンの `+HH:MM` コロン形 | コロン除去 vs 包含で時差ずれ |
| D1675 | Date 欄の二つの4桁年 | 先採用 vs 後採用で日付ずれ |
| D1676 | `Resent-*` 欄の同名重複 | 先読み vs 後読みで再送経路ずれ |
| D1677 | Date 欄ゾーンの二重符号 `+-0900` | 1符号読み vs 欄破棄で時差ずれ |
| D1678 | Date 欄が時刻のみ | 時刻読み vs 欄破棄で日付ずれ |
| D1679 | 宛名の `@` 終端 | 拒否 vs 名前残しで宛先ずれ |
| D1680 | `boundary=` の空白のみ値 | trim で空値 vs 生採用で区切りずれ |
| D1681 | 宛名欄の空値 | 宛先なし vs 欄無視で宛先ずれ |
| D1682 | 宣言なき `--boundary` 本文区切り行 | 区切り vs 本文文字列で構造ずれ |
| D1683 | Date 欄ゾーンの `+ABCD` 符号英字 | 英字読み vs 欄破棄で時差ずれ |
| D1684 | Date 欄ゾーンの符号のみ `+` | 壊れたゾーン vs 無視で時差ずれ |
| D1685 | 宛名欄の `<` 無し `>` | 残す vs 語破棄で宛先ずれ |
| D1686 | Date 欄の数字+英字融合語 | 分解読み vs 欄破棄で日付ずれ |
| D1687 | `Received:` の空値 | 破棄 vs ホップ数えで経路ずれ |
| D1688 | `Received:` の `from` 節重複 | 最初採用 vs 最後採用で経路ずれ |
| D1689 | Date 欄の二つの日 | 先採用 vs 後採用で日付ずれ |
| D1690 | `Received:` の `;` のみ値 | 空欄破棄 vs 節読みで経路ずれ |
| D1691 | `Received:` の `by` 節欠落 | 必須読み vs 任意読みで経路ずれ |
| D1692 | Date 欄の二つの月名 | 先採用 vs 後採用で日付ずれ |
| D1693 | CT/CD 欄の末尾 `;` | 無視 vs 構文エラーで読みずれ |
| D1694 | `Received:` の `;` 複数 | 先切り vs 後切りで日時印ずれ |
| D1695 | Date 欄の数字曜日 `4,` | 曜日捨て vs 日番号読みで日付ずれ |
| D1696 | CT/CD param の空値 `;charset=` | 空文字採用 vs 破棄で読みずれ |
| D1697 | 宛名の単ラベルドメイン `a@localhost` | FQDN 要求 vs 受理で宛先ずれ |
| D1698 | param `=` 直前の空白 `;key =v` | キー含有 vs 除去で読みずれ |
| D1699 | Date 欄の5桁以上の年 | 4桁切り vs 生採用で日付ずれ |
| D1700 | param 引用値内の `=` | 先=切り vs 引用読みで値ずれ |
| D1701 | 大小写のみ異なる boundary 値 | 区別 vs 同一視で区切りずれ |
| D1702 | `List-Id:` の二識別子 | 先採用 vs 後採用で ML 判定ずれ |
| D1703 | `Received:` の空 `from` 節 | 次語を継ぐ vs 空節で経路ずれ |
| D1704 | param 裸値の `/` | 値採用 vs param 破棄で値ずれ |
| D1705 | `Content-Type:` のサブ型欠落 | 既定丸め vs 欄破棄で型解釈ずれ |
| D1706 | 識別子のドット無しドメイン | FQDN 要求 vs 受理で照合ずれ |
| D1707 | `Received:` の `by` 節重複 | 先採用 vs 後採用で経路ずれ |
| D1708 | `Content-Disposition:` の型欠落 | attachment 既定 vs 欄破棄で添付判定ずれ |
| D1709 | `from` 節のクオート名 | 剥がす vs 生読みで経路ずれ |
| D1710 | `from` 節の裸 `@` | ホスト名 vs 宛名読みで経路ずれ |
| D1711 | `Received:` の `with` 節重複 | 先採用 vs 後採用で経路ずれ |
| D1712 | `Received:` の `for` 節重複 | 先採用 vs 後採用で配送先ずれ |
| D1713 | param 名の `@` | 名継続 vs 欄破棄で param ずれ |
| D1714 | `CTE:` 値の余分な空白 | trim vs 生比較でデコードずれ |
| D1715 | `Received:` の `id` 節重複 | 先採用 vs 後採用で識別子ずれ |
| D1716 | param 名の `/` | 名継続 vs 欄破棄で param ずれ |
| D1717 | `CTE:` 値の二トークン | 先採用 vs 欄破棄でデコードずれ |
| D1718 | 英数字なし boundary | 区切り行綴りの解析ずれ |
| D1719 | `Received:` の `via` 節重複 | 先採用 vs 後採用で経路ずれ |
| D1720 | `Received:` の `by` 節空値 | 次語継ぎ vs 空節で経路ずれ |
| D1721 | `Content-Disposition:` 型二トークン | 先採用 vs 欄破棄で添付判定ずれ |
| D1722 | 識別子 `<a@b@c>` の `@` 二つ | 先割れ vs 後割れ vs 破棄で照合ずれ |
| D1723 | `Received:` の `with` 節空値 | 次語継ぎ vs 空節で経路ずれ |
| D1724 | `Received:` の `id` 節空値 | 次語継ぎ vs 空空節で識別子ずれ |
| D1725 | 同一欄内の `boundary=` 重複 | 先採用 vs 後採用で区切りずれ |
| D1726 | `Received:` の `for` 節空値 | 次語継ぎ vs 空節で配送先ずれ |
| D1727 | `Received:` の `via` 節空値 | 次語継ぎ vs 空節で経路ずれ |
| D1728 | 同一欄内の同名 param 重複 | 先採用 vs 後採用で値ずれ |
| D1729 | 識別子列の `,` | 区切り vs 識別子一部で照合ずれ |
| D1730 | 宛名欄の `;` のみ値 | 欄破棄 vs 空集合で宛先ずれ |
| D1731 | 識別子列の `;` | 区切り vs 識別子一部で照合ずれ |
| D1732 | 宛名欄の `,` のみ値 | 欄破棄 vs 空要素で宛先ずれ |
| D1733 | `Content-Type:` の `text/` 半型 | 既定値 vs 欄破棄で型ずれ |
| D1734 | `CTE:` 値の `,` 区切り | 先採用 vs 欄破棄でデコードずれ |
| D1735 | param 名の `*` 先頭 | 名含有 vs 欄破棄で値ずれ |
| D1736 | `Resent-*` 欄の規格外順序 | 順序無視 vs 欄順推定で再送経路ずれ |
| D1737 | `Received:` の `;` 後日付節欠落 | 無視 vs 欄破棄で日時ずれ |
| D1738 | 宛名欄の二つの異名グループ | 結合 vs 先採用で宛先ずれ |
| D1739 | msgid 系ドメインの端点ドット | 剥く vs 破棄で照合ずれ |
| D1740 | `boundary=` 値の端点ドット | trim vs 生採用で区切りずれ |
| D1741 | `Received:` 節値の `:` | 切る vs 生採用で経路ずれ |
| D1742 | 識別子列の同一 id 重複 | 捨てる vs 連結で照合ずれ |
| D1743 | `Received:` の `;` 先立ち | 空節無視 vs 欄破棄で経路ずれ |
| D1744 | `CTE:` 値の大文字 | 厳密比較で拾えずデコードずれ |
| D1745 | 宛名欄の `<…>` 二組 | 結合 vs 先採用で宛先ずれ |
| D1746 | msgid 系の `@` 無し識別子 | 受理 vs 破棄で照合ずれ |
| D1747 | 宛名欄の `@` 二つ | 先割れ/後割れ/破棄で宛先ずれ |
| D1748 | `Content-Type:` の `//` | 読み飛ばし vs 欄破棄で型ずれ |
| D1749 | `boundary=` 裸値の内部空白 | 切る vs 生採用で区切りずれ |
| D1750 | 宛名欄の `:` のみ値 | 欄破棄 vs 空グループで宛先ずれ |
| D1751 | `References:` 系の先頭 `;`/`,` | 読み飛ばし vs 欄破棄で照合ずれ |
| D1752 | msgid 系の `<…>` 隣接コメント | 剥がす vs 結合で識別子ずれ |
| D1753 | 宛名欄の `>` 先立ち | 語破棄 vs 住所含有で宛先ずれ |
| D1754 | msgid 系の `<@b>`/`<a@>` 側欠落 | 受理 vs 破棄で照合ずれ |
| D1755 | msgid 系の `;` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1756 | `CTE:` の `;` 先立ち | 読み飛ばし vs 欄破棄で復号ずれ |
| D1757 | `References:` 系の `>` 先立ち | 語破棄 vs 識別子含有で照合ずれ |
| D1758 | `Content-Type:` 型本体内の `=` | 型読み vs 欄破棄で型ずれ |
| D1759 | `Content-Disposition:` 型本体内 `=` | 型読み vs 欄破棄で添付判定ずれ |
| D1760 | 宛名ローカル部の `&` | 厳格拒否 vs 採用で宛先ずれ |
| D1761 | `Content-Type:` 型本体内 `:` | 型読み vs 欄破棄で型ずれ |
| D1762 | 宛名欄の同一アドレス重複 | 重複除去 vs 採用で宛先ずれ |
| D1763 | 宛名ローカル部の `~` | 厳格拒否 vs 採用で宛先ずれ |
| D1764 | `Content-Type:` 型本体内の孤立括弧 | 型読み vs 欄破棄で型ずれ |
| D1765 | `Content-Disposition:` 型本体内 `:` | 型読み vs 欄破棄で添付判定ずれ |
| D1766 | `Content-Disposition:` 型本体内の孤立括弧 | 型読み vs 欄破棄で添付判定ずれ (型二語案は spaced_media_type と重複で差替) |
| D1767 | 宛名ローカル部の `{`/`}` | 厳格拒否 vs 採用で宛先ずれ |
| D1768 | `CTE:` 値本体内の孤立括弧 | 値読み vs 欄破棄で復号ずれ |
| D1769 | msgid 系の `,` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1770 | 宛名ローカル部の `^` | 厳格拒否 vs 採用で宛先ずれ |
| D1771 | 宛名ローカル部の `` ` `` | 厳格拒否 vs 採用で宛先ずれ |
| D1772 | msgid 系 (6欄) の額縁内空白 | trim vs 生採用で照合ずれ (D1516 上位互換) |
| D1773 | `Received:` の `by` 節の `@` | ホスト名 vs 宛名読みで経路ずれ |
| D1774 | msgid 系の `=` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1775 | `boundary=` クオート値内の `;` | 引用内許容 vs bchars 検査で区切りずれ |
| D1776 | `Content-Disposition:` の `*` 型 | ワイルドカード受理 vs 欄破棄で添付判定ずれ |
| D1777 | `Received:` の `for` 節の `@` 二つ | 先割れ/後割れ/節破棄で配送先ずれ |
| D1778 | 宛名欄の無名グループ `: a@b;` | 受理 vs 要素破棄で宛先ずれ |
| D1779 | msgid 系の `%` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1780 | `Content-Transfer-Encoding:` 値の `=` | 先割れ vs 欄破棄で復号ずれ |
| D1781 | `Received:` の `from` 節の `!` | bang 経路読み vs 欄破棄で経路ずれ |
| D1782 | param 名の `` ` `` | 名継続 vs 欄破棄で値ずれ |
| D1783 | msgid 系の `:` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1784 | `Content-Type:` 型本体内の `\` | 型継続 vs 欄破棄で型ずれ |
| D1785 | `Received:` の `id` 節の `!` | bang 読み vs 欄破棄で識別子ずれ |
| D1786 | `Content-Disposition:` 型本体内の `\` | 型継続 vs 欄破棄で添付判定ずれ |
| D1787 | msgid 系の二重 `<` 先立ち | 剥がし vs 欄破棄で照合ずれ |
| D1788 | `Content-Transfer-Encoding:` 値の `\` | 値継続 vs 欄破棄で復号ずれ |
| D1789 | `Received:` の `via` 節の `@` | 宛名読み vs ホスト読みで経路ずれ |
| D1790 | msgid 系額縁内の `\` | 外す vs 字とするで照合ずれ |
| D1791 | msgid 系の `>` 先立ち | 語破棄 vs 含有で照合ずれ |
| D1792 | `Content-Type:` 型本体内の `>` | 型継続 vs 欄破棄で型ずれ |
| D1793 | `Received:` の `by` 節の `%` | 旧式経路読み vs 欄破棄で経路ずれ |
| D1794 | `Content-Disposition:` 型本体内の `>` | 型継続 vs 欄破棄で添付判定ずれ |
| D1795 | msgid 系の `?` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1796 | `Content-Type:` 型本体内の `<` | 型継続 vs 欄破棄で型ずれ |
| D1797 | `Received:` の `from` 節の `%` | 旧式経路読み vs 欄破棄で経路ずれ |
| D1798 | `Content-Transfer-Encoding:` 値内の `>` | 値継続 vs 欄破棄で復号ずれ |
| D1799 | msgid 系の `@` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1800 | `Received:` の `id` 節の `%` | 旧式経路読み vs 欄破棄で経路ずれ |
| D1801 | `Content-Disposition:` 型本体内の `<` | 型継続 vs 欄破棄で添付判定ずれ |
| D1802 | 宛名ローカル部の `|` | 拒否 vs 採用で宛名ずれ |
| D1803 | msgid 系の `!` 先立ち | bang 経路読み vs 欄破棄で照合ずれ |
| D1804 | `Received:` の `for` 節の `%` | 旧式経路読み vs 欄破棄で配送先ずれ |
| D1805 | `Content-Transfer-Encoding:` 値内の `<` | 値継続 vs 欄破棄で復号ずれ |
| D1806 | 宛名ローカル部の `$` | 拒否 vs 採用で宛名ずれ |
| D1807 | msgid 系の `/` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1808 | `Content-Type:` 型本体内の `@` | 型継続 vs 欄破棄で型ずれ |
| D1809 | `Received:` の `via` 節の `%` | 旧式経路読み vs 欄破棄で経路ずれ |
| D1810 | param 名の `?` | 名継続 vs 値破棄で param ずれ |
| D1811 | 宛名ローカル部の `%` | UUCP 旧式経路読み vs 拒否で宛名ずれ |
| D1812 | `Content-Type:` 型本体内の `?` | 型継続 vs 欄破棄で型ずれ |
| D1813 | `Received:` の `by` 節の `!` | bang 経路読み vs 欄破棄で経路ずれ |
| D1814 | msgid 系の `#` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1815 | 宛名ローカル部の `#` | 拒否 vs 採用で宛名ずれ |
| D1816 | `Content-Type:` 型本体内の `,` | リスト区切り vs 型継続で型ずれ |
| D1817 | `Received:` の `via` 節の `!` | bang 経路読み vs 欄破棄で経路ずれ |
| D1818 | msgid 系の `&` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1819 | 宛名ローカル部の `*` | 拒否 vs 採用で宛名ずれ |
| D1820 | `Content-Type:` 型本体内の `[` | 括弧継続 vs 欄破棄で型ずれ |
| D1821 | `Received:` の `for` 節の `!` | bang 経路読み vs 欄破棄で配送先ずれ |
| D1822 | msgid 系の `~` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1823 | 宛名ローカル部の `'` | 拒否 vs 採用で宛名ずれ |
| D1824 | `Content-Type:` 型本体内の `]` | 継続 vs 欄破棄で型ずれ |
| D1825 | `Received:` の `with` 節の `%` | 旧式経路読み vs 欄破棄で経路ずれ |
| D1826 | msgid 系の `|` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1827 | `Received:` の `id` 節の `@` | 宛名読み vs 欄破棄で識別子ずれ |
| D1828 | param 名の `!` | 名継続 vs 欄破棄で param ずれ |
| D1829 | `Content-Disposition:` 型本体内の `@` | 型読み vs 欄破棄で添付判定ずれ |
| D1830 | msgid 系の `` ` `` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1831 | param 名の `&` | 名継続 vs 欄破棄で param ずれ |
| D1832 | `Content-Transfer-Encoding:` 値内の `@` | 値継続 vs 欄破棄で復号ずれ |
| D1833 | `Received:` の `with` 節の `!` | bang 経路読み vs 欄破棄で経路ずれ |
| D1834 | msgid 系の `^` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1835 | param 名の `:` | 名継続 vs 欄破棄で param ずれ |
| D1836 | `Content-Transfer-Encoding:` 値内の `%` | 値継続 vs 欄破棄で復号ずれ |
| D1837 | `Received:` の `with` 節の `@` | 宛名読み vs 欄破棄で経路ずれ |
| D1838 | msgid 系の `$` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1839 | param 名の `%` | 名継続 vs 欄破棄で param ずれ |
| D1840 | `Content-Transfer-Encoding:` 値内の `!` | 値継続 vs 欄破棄で復号ずれ |
| D1841 | `Received:` の `via` 節の `=` | 代入式読み vs 欄破棄で経路ずれ |
| D1842 | msgid 系の `)` 先立ち | 読み飛ばし vs 欄破棄で照合ずれ |
| D1843 | param 名の `,` | 名継続 vs 欄破棄で param ずれ |
| D1844 | `Content-Transfer-Encoding:` 値内の `?` | 値継続 vs 欄破棄で復号ずれ |
| D1845 | `Received:` の `by` 節の `=` | 代入式読み vs 欄破棄で経路ずれ |
| D1846 | msgid 系の `(` 先立ち (識別子がコメント内) | コメント読み vs 識別子拾いで照合ずれ |
| D1847 | param 名の `[` | 名継続 vs 欄破棄で param ずれ |
| D1848 | `Content-Transfer-Encoding:` 値内の `/` | 値継続 vs 欄破棄で復号ずれ |
| D1849 | `Received:` の `id` 節の `=` | 代入式読み vs 欄破棄で識別子ずれ |
| D1850 | msgid 系の `'` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1851 | param 名の `]` | 名継続 vs 欄破棄で param ずれ |
| D1852 | `Content-Transfer-Encoding:` 値内の `[` | 値継続 vs 欄破棄で復号ずれ |
| D1853 | `Received:` の `for` 節の `=` | 代入式読み vs 欄破棄で配送先ずれ |
| D1854 | msgid 系の `+` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1855 | param 名の `{` | 名継続 vs 欄破棄で param ずれ |
| D1856 | `Content-Transfer-Encoding:` 値内の `]` | 値継続 vs 欄破棄で復号ずれ |
| D1857 | `Received:` の `with` 節の `=` | 代入式読み vs 欄破棄で経路ずれ |
| D1858 | msgid 系の `"` 先立ち | 引用字列読み vs 識別子拾いで照合ずれ |
| D1859 | param 名の `}` | 名継続 vs 欄破棄で param ずれ |
| D1860 | `Content-Transfer-Encoding:` 値内の `{` | 値継続 vs 欄破棄で復号ずれ |
| D1861 | `Received:` の `from` 節の `=` | 代入式読み vs 欄破棄で経路ずれ |
| D1862 | msgid 系の `-` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1863 | param 名の `|` | 名継続 vs 欄破棄で param ずれ |
| D1864 | `Content-Transfer-Encoding:` 値内の `}` | 値継続 vs 欄破棄で復号ずれ |
| D1865 | `Received:` の `by` 節の `<` | 角括弧読み vs 欄破棄で経路ずれ |
| D1866 | msgid 系の `[` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1867 | param 名の `^` | 名継続 vs 欄破棄で param ずれ |
| D1868 | `Content-Transfer-Encoding:` 値内の `|` | 値継続 vs 欄破棄で復号ずれ |
| D1869 | `Received:` の `via` 節の `<` | 角括弧読み vs 欄破棄で経路ずれ |
| D1870 | msgid 系の `]` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1871 | param 名の `~` | 名継続 vs 欄破棄で param ずれ |
| D1872 | `Content-Transfer-Encoding:` 値内の `^` | 値継続 vs 欄破棄で復号ずれ |
| D1873 | `Received:` の `id` 節の `<` | 角括弧読み vs 欄破棄で識別子ずれ |
| D1874 | msgid 系の `{` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1875 | param 名の `$` | 名継続 vs 欄破棄で param ずれ |
| D1876 | `Content-Transfer-Encoding:` 値内の `~` | 値継続 vs 欄破棄で復号ずれ |
| D1877 | `Received:` の `from` 節の `<` | 角括弧読み vs 欄破棄で経路ずれ |
| D1878 | msgid 系の `}` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1879 | param 名の `#` | 名継続 vs 欄破棄で param ずれ |
| D1880 | `Content-Transfer-Encoding:` 値内の `*` | 値継続 vs 欄破棄で復号ずれ |
| D1881 | `Received:` の `with` 節の `<` | 角括弧読み vs 欄破棄で経路ずれ |
| D1882 | msgid 系の `_` 先立ち | 語継続 vs 欄破棄で照合ずれ |
| D1883 | param 名の `'` | 名継続 vs 欄破棄で param ずれ |
| D1884 | `Content-Transfer-Encoding:` 値内の `#` | 値継続 vs 欄破棄で復号ずれ |
| D1885 | `Received:` の `for` 節の `<` | 角括弧読み vs 欄破棄で配送先ずれ |
| D1886 | param 名の `+` | 名継続 vs 欄破棄で param ずれ |
| D1887 | param 名の `(` | 名継続 vs 欄破棄で param ずれ |
| D1888 | `Content-Transfer-Encoding:` 値内の `$` | 値継続 vs 欄破棄で復号ずれ |
| D1889 | `Received:` の `from` 節の `>` | 角括弧読み vs 欄破棄で経路ずれ |
| D1890 | `Received:` の `by` 節の `>` | 角括弧読み vs 欄破棄で経路ずれ |
| D1891 | param 名の `)` | 名継続 vs 欄破棄で param ずれ |
| D1892 | `Content-Transfer-Encoding:` 値内の `'` | 値継続 vs 欄破棄で復号ずれ |
| D1893 | `Received:` の `via` 節の `>` | 角括弧読み vs 欄破棄で経路ずれ |
| D1894 | `Received:` の `for` 節の `>` | 角括弧読み vs 欄破棄で配送先ずれ |
| D1895 | param 名の `>` | 名継続 vs 欄破棄で param ずれ |
| D1896 | `Content-Transfer-Encoding:` 値内の `"` | 値継続 vs 欄破棄で復号ずれ |
| D1897 | `Received:` の `id` 節の `>` | 角括弧読み vs 欄破棄で識別子ずれ |
| D1898 | `Received:` の `with` 節の `>` | 角括弧読み vs 欄破棄で経路ずれ |
| D1899 | param 名の `<` | 名継続 vs 欄破棄で param ずれ |
| D1900 | `Received:` の `from` 節の `?` | 語継続 vs 欄破棄で経路ずれ |
| D1901 | `Received:` の `by` 節の `#` | 語継続 vs 欄破棄で経路ずれ |
| D1902 | `Received:` の `id` 節の `"` | 引用字列読み vs 欄破棄で識別子ずれ |
| D1903 | `Received:` の `for` 節の `?` | 語継続 vs 欄破棄で配送先ずれ |
| D1904 | `Received:` の `via` 節の `#` | 語継続 vs 欄破棄で経路ずれ |
| D1905 | `Received:` の `with` 節の `:` | 語継続 vs 欄破棄で経路ずれ |
| D1906 | `Received:` の `from` 節の `,` | リスト区切り読み vs 欄破棄で経路ずれ |
| D1907 | `Received:` の `for` 節の `/` | 語継続 vs 欄破棄で配送先ずれ |
| D1908 | `Received:` の `by` 節の `\` | 語継続 vs 欄破棄で経路ずれ |
| D1909 | `Received:` の `via` 節の `'` | 語継続 vs 欄破棄で経路ずれ |
| D1910 | `Received:` の `id` 節の `#` | 語継続 vs 欄破棄で識別子ずれ |
| D1911 | `Received:` の `for` 節の `~` | 語継続 vs 欄破棄で配送先ずれ |
| D1912 | `Received:` の `by` 節の `\|` | 語継続 vs 欄破棄で経路ずれ |
| D1913 | `Received:` の `via` 節の `~` | 語継続 vs 欄破棄で経路ずれ |
| D1914 | `Received:` の `id` 節の `\|` | 語継続 vs 欄破棄で識別子ずれ |
| D1915 | `Received:` の `from` 節の `$` | 語継続 vs 欄破棄で経路ずれ |
| D1916 | `Received:` の `by` 節の `&` | 語継続 vs 欄破棄で経路ずれ |
| D1917 | `Received:` の `via` 節の `$` | 語継続 vs 欄破棄で経路ずれ |
| D1918 | `Received:` の `for` 節の `^` | 語継続 vs 欄破棄で配送先ずれ |
| D1919 | `Received:` の `from` 節の `~` | 語継続 vs 欄破棄で経路ずれ |
| D1920 | `Received:` の `by` 節の `$` | 語継続 vs 欄破棄で経路ずれ |
| D1921 | `Received:` の `with` 節の `&` | 語継続 vs 欄破棄で経路ずれ |
| D1922 | `Received:` の `id` 節の `^` | 語継続 vs 欄破棄で識別子ずれ |
| D1923 | `Received:` の `from` 節の `\|` | 語継続 vs 欄破棄で経路ずれ |
| D1924 | `Received:` の `by` 節の `?` | 語継続 vs 欄破棄で経路ずれ |
| D1925 | `Received:` の `via` 節の `&` | 語継続 vs 欄破棄で経路ずれ |
| D1926 | `Received:` の `for` 節の `$` | 語継続 vs 欄破棄で配送先ずれ |
| D1927 | `Received:` の `with` 節の `?` | 語継続 vs 欄破棄で経路ずれ |
| D1928 | `Received:` の `id` 節の `~` | 語継続 vs 欄破棄で識別子ずれ |
| D1929 | `Received:` の `for` 節の `&` | 語継続 vs 欄破棄で配送先ずれ |
| D1930 | `Received:` の `from` 節の `'` | 語継続 vs 欄破棄で経路ずれ |
| D1931 | `Received:` の `for` 節の `#` | 語継続 vs 欄破棄で配送先ずれ |
| D1932 | `Received:` の `with` 節の `,` | 語継続 vs 欄破棄で経路ずれ |
| D1933 | `Received:` の `id` 節の `$` | 語継続 vs 欄破棄で識別子ずれ |
| D1934 | `Received:` の `by` 節の `,` | 語継続 vs 欄破棄で経路ずれ |
| D1935 | `Received:` の `by` 節の `:` | 語継続 vs 欄破棄で経路ずれ |
| D1936 | `Received:` の `for` 節の `"` | 語継続 vs 欄破棄で配送先ずれ |
| D1937 | `Received:` の `via` 節の `?` | 語継続 vs 欄破棄で経路ずれ |
| D1938 | `Received:` の `with` 節の `"` | 語継続 vs 欄破棄で経路ずれ |
| D1939 | `Received:` の `id` 節の `'` | 語継続 vs 欄破棄で識別子ずれ |
| D1940 | `Received:` の `via` 節の `:` | 語継続 vs 欄破棄で経路ずれ |
| D1941 | `Received:` の `with` 節の `~` | 語継続 vs 欄破棄で経路ずれ |
| D1942 | `Received:` の `for` 節の `'` | 語継続 vs 欄破棄で配送先ずれ |
| D1943 | `Received:` の `id` 節の `?` | 語継続 vs 欄破棄で識別子ずれ |
| D1944 | `Received:` の `via` 節の `,` | 語継続 vs 欄破棄で経路ずれ |
| D1945 | `Received:` の `with` 節の `|` | 語継続 vs 欄破棄で経路ずれ |
| D1946 | `Received:` の `for` 節の `:` | 語継続 vs 欄破棄で配送先ずれ |
| D1947 | `Received:` の `id` 節の `,` | 語継続 vs 欄破棄で識別子ずれ |
| D1948 | `Received:` の `via` 節の `"` | 語継続 vs 欄破棄で経路ずれ |
| D1949 | `Received:` の `with` 節の `$` | 語継続 vs 欄破棄で経路ずれ |
| D1950 | `Received:` の `for` 節の `,` | 語継続 vs 欄破棄で配送先ずれ |
| D1951 | `Received:` の `id` 節の `:` | 語継続 vs 欄破棄で識別子ずれ |
| D1952 | `Received:` の `via` 節の `^` | 語継続 vs 欄破棄で経路ずれ |
| D1953 | `Received:` の `with` 節の `^` | 語継続 vs 欄破棄で経路ずれ |
| D1954 | `Received:` の `for` 節の `|` | 語継続 vs 欄破棄で配送先ずれ |
| D1955 | `Received:` の `id` 節の `&` | 語継続 vs 欄破棄で識別子ずれ |
| D1956 | `Received:` の `via` 節の `|` | 語継続 vs 欄破棄で経路ずれ |
| D1957 | `Received:` の `with` 節の `#` | 語継続 vs 欄破棄で経路ずれ |
| D1958 | `Received:` の `by` 節の `~` | 語継続 vs 欄破棄で経路ずれ |
| D1959 | `Received:` の `from` 節の `#` | 語継続 vs 欄破棄で経路ずれ |
| D1960 | `Received:` の `via` 節の `/` | 語継続 vs 欄破棄で経路ずれ |
| D1961 | `Received:` の `with` 節の `'` | 語継続 vs 欄破棄で経路ずれ |
| D1962 | `Received:` の `by` 節の `'` | 語継続 vs 欄破棄で経路ずれ |
| D1963 | `Received:` の `from` 節の `"` | 語継続 vs 欄破棄で経路ずれ |
| D1964 | `Received:` の `via` 節の `\` | 語継続 vs 欄破棄で経路ずれ |
| D1965 | `Received:` の `from` 節の `&` | 語継続 vs 欄破棄で経路ずれ |
| D1966 | `Received:` の `by` 節の `"` | 語継続 vs 欄破棄で経路ずれ |
| D1967 | `Received:` の `from` 節の `^` | 語継続 vs 欄破棄で経路ずれ |
| D1968 | `Received:` の `with` 節の `*` | 語継続 vs 欄破棄で経路ずれ |
| D1969 | `Received:` の `by` 節の `*` | 語継続 vs 欄破棄で経路ずれ |
| D1970 | `Received:` の `via` 節の `[` | 語継続 vs 欄破棄で経路ずれ |
| D1971 | `Received:` の `from` 節の `:` | 語継続 vs 欄破棄で経路ずれ |
| D1972 | `Received:` の `with` 節の `+` | 語継続 vs 欄破棄で経路ずれ |
| D1973 | `Received:` の `by` 節の `+` | 語継続 vs 欄破棄で経路ずれ |
| D1974 | `Received:` の `via` 節の `]` | 語継続 vs 欄破棄で経路ずれ |
| D1975 | `Received:` の `from` 節の `/` | 語継続 vs 欄破棄で経路ずれ |
| D1976 | `Received:` の `with` 節の `{` | 語継続 vs 欄破棄で経路ずれ |
| D1977 | `Received:` の `by` 節の `[` | 語継続 vs 欄破棄で経路ずれ |
| D1978 | `Received:` の `via` 節の `*` | 語継続 vs 欄破棄で経路ずれ |
| D1979 | `Received:` の `from` 節の `\` | 語継続 vs 欄破棄で経路ずれ |
| D1980 | `Received:` の `with` 節の `}` | 語継続 vs 欄破棄で経路ずれ |
| D1981 | `Received:` の `by` 節の `]` | 語継続 vs 欄破棄で経路ずれ |
| D1982 | `Received:` の `via` 節の `+` | 語継続 vs 欄破棄で経路ずれ |
| D1983 | `Received:` の `via` 節の `{` | 語継続 vs 欄破棄で経路ずれ |
| D1984 | `Received:` の `via` 節の `}` | 語継続 vs 欄破棄で経路ずれ |
| D1985 | `Received:` の `with` 節の `[` | 語継続 vs 欄破棄で経路ずれ |
| D1986 | `Received:` の `with` 節の `]` | 語継続 vs 欄破棄で経路ずれ |
| D1987 | `Received:` の `with` 節の `\` | 語継続 vs 欄破棄で経路ずれ |
| D1988 | `Received:` の `by` 節の `{` | 語継続 vs 欄破棄で経路ずれ |
| D1989 | `Received:` の `by` 節の `}` | 語継続 vs 欄破棄で経路ずれ |
| D1990 | `References:`/`In-Reply-To:` の `(` 始まり値 | コメント内識別子読み vs 欄破棄で糸参照ずれ |
| D1991 | `References:`/`In-Reply-To:` の値頭の `!` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1992 | `References:`/`In-Reply-To:` の値頭の `=` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1993 | `References:`/`In-Reply-To:` の値頭の `:` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1994 | `References:`/`In-Reply-To:` の値頭の `*` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1995 | `References:`/`In-Reply-To:` の値頭の `#` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1996 | `References:`/`In-Reply-To:` の値頭の `$` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1997 | `References:`/`In-Reply-To:` の値頭の `@` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1998 | `References:`/`In-Reply-To:` の値頭の `?` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D1999 | `References:`/`In-Reply-To:` の値頭の `&` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2000 | `References:`/`In-Reply-To:` の値頭の `'` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2001 | `References:`/`In-Reply-To:` の値頭の `+` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2002 | `References:`/`In-Reply-To:` の値頭の `/` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2003 | `References:`/`In-Reply-To:` の値頭の `%` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2004 | `References:`/`In-Reply-To:` の値頭の `-` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2005 | `References:`/`In-Reply-To:` の値頭の `[` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2006 | `References:`/`In-Reply-To:` の値頭の `]` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2007 | `References:`/`In-Reply-To:` の値頭の `^` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2008 | `References:`/`In-Reply-To:` の値頭の `_` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2009 | `References:`/`In-Reply-To:` の値頭の `` ` `` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2010 | `References:`/`In-Reply-To:` の値頭の `~` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2011 | `References:`/`In-Reply-To:` の値頭の `{` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2012 | `References:`/`In-Reply-To:` の値頭の `\|` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2013 | `References:`/`In-Reply-To:` の値頭の `}` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2014 | `References:`/`In-Reply-To:` の値頭の `.` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2015 | `References:`/`In-Reply-To:` の値頭の `\\` | 欄名継続読み vs 識別子拾いで糸参照ずれ |
| D2016 | `References:`/`In-Reply-To:` の `<` 前の英数字語 | 語継続読み vs 角括弧拾いで糸参照ずれ |
| D2017 | `References:`/`In-Reply-To:` の識別子前の閉じコメント | コメント剥がし読み vs 欄破棄で糸参照ずれ |
| D2018 | `References:` の `<a><b>` 連結識別子 | 境目読み vs 一語読みで糸参照ずれ |
| D2019 | `Message-ID:` 系欄の値頭の `*` | 欄名継続読み vs 識別子拾いで識別子ずれ |
| D2020 | `Message-ID:` 系欄の値頭の `\\` | 欄名継続読み vs 識別子拾いで識別子ずれ |
| D2021 | `Message-ID:` 系欄の `<` 前の英数字語 | 語継続読み vs 角括弧拾いで識別子ずれ |
| D2022 | `Message-ID:` 系欄の `<` を欠く値 | 原子読み vs 欄破棄で識別子ずれ |
| D2023 | `Message-ID:` 系欄の `<…>` 内側の `!` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2024 | `Message-ID:` 系欄の `<…>` 内側の `#` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2025 | `Message-ID:` 系欄の `<…>` 内側の `$` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2026 | `Message-ID:` 系欄の `<…>` 内側の `*` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2027 | `Message-ID:` 系欄の `<…>` 内側の `%` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2028 | `Message-ID:` 系欄の `<…>` 内側の `^` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2029 | `Message-ID:` 系欄の `<…>` 内側の `` ` `` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2030 | `Message-ID:` 系欄の `<…>` 内側の `~` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2031 | `Message-ID:` 系欄の `<…>` 内側の `{` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2032 | `Message-ID:` 系欄の `<…>` 内側の `}` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2033 | `Message-ID:` 系欄の `<…>` 内側の `;` | 厳密弾き vs 緩い受理で識別子ずれ |
| D2034 | `Message-ID:` 系欄の `<…>` 内側の非隣接 `<` | 厳密弾き vs 緩い受理で識別子ずれ (`<<` は `nested_msgid`) |
| D2035 | `Message-ID:` 系欄 (refs 以外) の `<a><b>` 連結 | 境目読み vs 一語読みで識別子ずれ (refs は `refs_adjacent_angles`) |
| D2036 | `Message-ID:` 系欄の `<a> w <b>` 対間の語 | 語読み飛ばし vs 欄破棄で識別子ずれ (IRT は `multi_inreply`) |
| D2037 | `Message-ID:` 系欄の値が完全に空 | 欄破棄 vs 空識別子受理で識別子照合ずれ |
| D2038 | `Message-ID:` 系欄 (refs 以外) の同一 `<id>` 反復 | 一意仮定 vs 一覧読みで識別子ずれ (refs は `msgid_ref_dup`) |
| D2039 | References 末尾id ≠ In-Reply-To id | 糸参照ずれ |
| D2040 | ~~References/In-Reply-To が自身の Message-ID を指す~~ (撤回 — D1379 `self_reply_ref` と同一) | — |
| D2041 | Resent-Message-ID == Message-ID | 識別子ずれ |
| D2042 | Resent-Reply-To 欄の残存 | 返信先ずれ |
| D2043 | msgid 系欄 (refs 以外) の識別子前の隔離コメント | 識別子ずれ |
| D2044 | Subject の地域接頭語 (AW/SV/RIF/YNT 等) | 糸認識ずれ |
| D2045 | Resent-* ブロックに受取欄なし | 配送先ずれ |
| D2046 | 非規格 Resent-* 欄名 | 再送ずれ |
| D2047 | Resent-From+Date あるのに Resent-Message-ID が無い | 再送ずれ |
| D2048 | msgid 系欄の大小文字違いの同一識別子反復 | 識別子ずれ |
| D2049 | 外側メッセージ欄の Content-ID | 識別子ずれ |
| D2050 | 宛先系欄の宛先数が 50 件超 | 配送先ずれ |
| D2051 | Sender == From (冗長送信者欄) | 差出人ずれ |
| D2052 | Reply-To == From | 返信先ずれ |
| D2053 | In-Reply-To あるのに References 無し | 糸参照ずれ |
| D2054 | Resent-From == From | 再送ずれ |
| D2055 | Resent-To == To | 再送ずれ |
| D2056 | Resent-To == From (差出人への再送) | 再送ずれ |
| D2057 | Resent-Sender == Sender | 再送ずれ |
| D2058 | Resent-Date == Date | 再送ずれ |
| D2059 | Resent-Cc == Cc | 再送ずれ |
| D2060 | Resent-To == Cc (副宛先の格上げ) | 再送ずれ |
| D2061 | Resent-From == Sender | 再送ずれ |
| D2062 | Resent-Sender == From | 再送ずれ |
| D2063 | Resent-To == Resent-From (自己への再送) | 再送ずれ |
| D2064 | Resent-Cc == Resent-From | 再送ずれ |
| D2065 | Resent-Sender == Resent-From (ブロック内冗長代行) | 再送ずれ |
| D2066 | Resent-Cc == Resent-To (ブロック内役割重複) | 再送ずれ |
| D2067 | Resent-Cc == To (主宛先の降格) | 再送ずれ |
| D2068 | Resent-Cc == From (差出人宛の副宛再送) | 再送ずれ |
| D2069 | Resent-To == Resent-Sender (代行宛の再送) | 再送ずれ |
| D2070 | Resent-Cc == Resent-Sender | 再送ずれ |
| D2071 | To == Cc (受取役割の重複) | 届け先ずれ |
| D2072 | Reply-To == To (受取人への返信ループ) | 返信先ずれ |
| D2073 | From == To (自己送信) | 差出人ずれ |
| D2074 | Reply-To == Sender (代行への返信) | 返信先ずれ |
| D2075 | Reply-To == Cc (副宛への返信) | 返信先ずれ |
| D2076 | Sender == To (宛先と同一の代行) | 届け先ずれ |
| D2077 | Sender == Cc (副宛と同一の代行) | 届け先ずれ |
| D2078 | From == Cc (副宛と同一の差出人) | 届け先ずれ |
| D2079 | Delivered-To != To (宛名の化粧) | 届け先ずれ |
| D2080 | Envelope-To/X-Envelope-To != To | 届け先ずれ |
| D2081 | Delivered-To == Cc (実配達先が副宛) | 届け先ずれ |
| D2082 | Return-Path != From (返送先と差出人の分離) | 差出人ずれ |
| D2083 | Delivered-To == From (自分へ戻る配送) | 届け先ずれ |
| D2084 | Delivered-To == Reply-To (実配と返信口の畳み) | 届け先ずれ |
| D2085 | Envelope-To/X-Envelope-To == Cc | 届け先ずれ |
| D2086 | Delivered-To == Sender (代行宛の配送) | 届け先ずれ |
| D2087 | X-Original-From ≠ From (元の差出人記録との分離) | 差出人ずれ |
| D2088 | X-Original-Subject ≠ Subject (元の件名記録との分離) | 件名ずれ |
| D2089 | X-Original-Message-ID ≠ Message-ID (元の識別子記録との分離) | 糸参照ずれ |
| D2090 | X-Original-Date ≠ Date (元の日時記録との分離) | 履歴ずれ |
| D2091 | X-Original-To ≠ To (元の受取人記録との分離) | 届け先ずれ |
| D2092 | X-Original-Cc ≠ Cc (元の副宛先記録との分離) | 届け先ずれ |
| D2093 | X-Original-Sender ≠ Sender (元の代行記録との分離) | 代行者ずれ |
| D2094 | X-Original-References ≠ References (元の糸参照記録との分離) | 糸参照ずれ |
| D2095 | Disposition-Notification-To ≠ From (開封通知の別口返送) | 通知先ずれ |
| D2096 | Return-Receipt-To ≠ From (受領通知の別口返送) | 通知先ずれ |
| D2097 | X-Confirm-Reading-To ≠ From (閲覧確認の別口返送) | 通知先ずれ |
| D2098 | Disposition-Notification-To ≠ Reply-To (通知欄と返信口の分岐) | 通知先ずれ |
| D2099 | Apparently-To ≠ To (実受取人記録と宛先欄の分離) | 届け先ずれ |
| D2100 | Apparently-To ≠ Delivered-To (配送記録どうしの食い違い) | 届け先ずれ |
| D2101 | X-Original-To ≠ Delivered-To (展開記録と配達記録の食い違い) | 届け先ずれ |
| D2102 | Resent-Reply-To ≠ Reply-To (旧式再送返信欄の食い違い) | 返信先ずれ |
| D2103 | X-Envelope-From/X-Original-Sender 系 ≠ From (エンベロープ差出人記録の分離) | 差出人ずれ |
| D2104 | Apparently-From/Apparently-Sender 系 ≠ From (sendmail 差出人記録の分離) | 差出人ずれ |
| D2105 | Return-Receipt-To ≠ Reply-To (受領通知と返信口の分岐) | 通知先ずれ |
| D2106 | X-Confirm-Reading-To ≠ Reply-To (閲覧確認と返信口の分岐) | 通知先ずれ |
| D2107 | Apparently-Resent-* 残渣欄 (sendmail 再送モード記録) | 再送履歴ずれ |
| D2108 | X-Original-Bcc 記録欄 (隠し宛先の露出) | 届け先ずれ |
| D2109 | X-Original-Cc 記録欄 (元の副宛先の露出) | 届け先ずれ |
| D2110 | X-Original-Reply-To 記録欄 (元の返信口の露出) | 返信先ずれ |
| D2111 | Fcc/X-Fcc 格納欄 (差出控えの残渣) | 差出人ずれ |
| D2112 | X-Forwarded-* 残渣欄 (転送元情報の露出) | 転送履歴ずれ |
| D2113 | Apparently-To == To (受取欄不在時のみ記される記録の矛盾) | 届け先ずれ |
| D2114 | X-Original-To == To (書き換えたはずの記録の矛盾) | 届け先ずれ |
| D2115 | X-Original-From == From (書き換えたはずの記録の矛盾) | 差出人ずれ |
| D2116 | X-Original-Subject == Subject (書き換えたはずの記録の矛盾) | 件名ずれ |
| D2117 | X-Original-Message-ID == Message-ID (書き換えたはずの記録の矛盾) | 識別子ずれ |
| D2118 | X-Original-Date == Date (書き換えたはずの記録の矛盾) | 日時ずれ |
| D2119 | X-Original-Sender == Sender (書き換えたはずの記録の矛盾) | 差出人ずれ |
| D2120 | X-Original-Cc == Cc (書き換えたはずの記録の矛盾) | 届け先ずれ |
| D2121 | X-Original-Reply-To == Reply-To (書き換えたはずの記録の矛盾) | 返信先ずれ |
| D2122 | X-Original-References == References (書き換えたはずの記録の矛盾) | 糸参照ずれ |
| D2123 | X-Original-To ≠ Apparently-To (元受取人記録どうしの食い違い) | 届け先ずれ |
| D2124 | X-Original-To ≠ Envelope-To (展開記録と封書記録の食い違い) | 届け先ずれ |
| D2125 | Envelope-To ≠ Delivered-To (封書記録と配達記録の食い違い) | 届け先ずれ |
| D2126 | Envelope-To ≠ Apparently-To (封書記録と見せ宛記録の食い違い) | 届け先ずれ |
| D2127 | Return-Path ≠ X-Envelope-From 系 (返送先と封書差出人記録の食い違い) | 差出人ずれ |
| D2128 | Return-Path ≠ Apparently-From 系 (返送先と sendmail 差出人記録の食い違い) | 差出人ずれ |
| D2129 | X-Envelope-From 系 ≠ Apparently-From 系 (二つの差出人記録の食い違い) | 差出人ずれ |
| D2130 | X-Original-From ≠ X-Envelope-From 系 (元差出人記録と封書記録の食い違い) | 差出人ずれ |
| D2131 | Envelope-To/X-Envelope-To の重複出現 (封書受取人記録の多重化) | 届け先ずれ |
| D2132 | Apparently-To/X-Apparently-To の重複出現 (見せ宛記録の多重化) | 届け先ずれ |
| D2133 | X-Envelope-From 系の重複出現 (封書差出人記録の多重化) | 差出人ずれ |
| D2134 | Apparently-From/Sender 系の重複出現 (表差出人記録の多重化) | 差出人ずれ |
| D2135 | X-Original-To の重複出現 (元宛先記録の多重化) | 届け先履歴ずれ |
| D2136 | X-Original-From の重複出現 (元差出人記録の多重化) | 差出人履歴ずれ |
| D2137 | X-Original-Message-ID の重複出現 (元識別子記録の多重化) | 識別子履歴ずれ |
| D2138 | X-Original-Subject の重複出現 (元件名記録の多重化) | 件名履歴ずれ |
| D2139 | X-Original-Cc の重複出現 (元副宛先記録の多重化) | 副宛先履歴ずれ |
| D2140 | X-Original-Reply-To の重複出現 (元返信口記録の多重化) | 返信先履歴ずれ |
| D2141 | X-Original-Date の重複出現 (元日時記録の多重化) | 日時履歴ずれ |
| D2142 | X-Original-References の重複出現 (元糸参照記録の多重化) | 参照履歴ずれ |
| D2143 | Disposition-Notification-To の重複出現 (開封通知要求先の多重化) | 通知行き先ずれ |
| D2144 | Return-Receipt-To の重複出現 (受領通知要求先の多重化) | 通知行き先ずれ |
| D2145 | X-Confirm-Reading-To の重複出現 (閲覧確認要求先の多重化) | 通知行き先ずれ |
| D2146 | Resent-Reply-To の重複出現 (旧式再送返信口の多重化) | 返信先ずれ |
| D2147 | Envelope-To/X-Envelope-To の空値 (封書受取人記録の空欄) | 届け先ずれ |
| D2148 | Apparently-To/X-Apparently-To の空値 (見せ宛記録の空欄) | 届け先ずれ |
| D2149 | X-Envelope-From 系の空値 (封書差出人記録の空欄) | 差出人ずれ |
| D2150 | Apparently-From/Sender 系の空値 (表差出人記録の空欄) | 差出人ずれ |
| D2151 | Disposition-Notification-To の空値 (開封通知要求先の空欄) | 通知行き先ずれ |
| D2152 | Return-Receipt-To の空値 (受領通知要求先の空欄) | 通知行き先ずれ |
| D2153 | X-Confirm-Reading-To の空値 (閲覧確認要求先の空欄) | 通知行き先ずれ |
| D2154 | Resent-Reply-To の空値 (旧式再送返信口の空欄) | 返信先ずれ |
| D2155 | X-Original-To の空値 (元受取人記録の空欄) | 届け先履歴ずれ |
| D2156 | X-Original-From の空値 (元差出人記録の空欄) | 差出人履歴ずれ |
| D2157 | X-Original-Message-ID の空値 (元識別子記録の空欄) | 識別子履歴ずれ |
| D2158 | X-Original-Subject の空値 (元件名記録の空欄) | 件名履歴ずれ |
| D2159 | X-Original-Cc の空値 (元副宛先記録の空欄) | 届け先履歴ずれ |
| D2160 | X-Original-Reply-To の空値 (元返信口記録の空欄) | 返信先履歴ずれ |
| D2161 | X-Original-Date の空値 (元日時記録の空欄) | 日時履歴ずれ |
| D2162 | X-Original-References の空値 (元糸参照記録の空欄) | 糸参照履歴ずれ |
| D2163 | X-Original-Bcc の空値 (元隠し宛先記録の空欄) | 届け先履歴ずれ |
| D2164 | Fcc/X-Fcc の空値 (送信控え欄の空欄) | 控え行き先ずれ |
| D2165 | X-Forwarded-* 群の空値 (転送元記録の空欄) | 転送履歴ずれ |
| D2166 | Apparently-Resent-* 群の空値 (再送残渣記録の空欄) | 再送履歴ずれ |
| D2167 | X-Original-To-Headers の空値 (元宛先欄記録の空欄) | 届け先履歴ずれ |
| D2168 | X-Original-Rcpt-To 系の空値 (元受取人記録の空欄) | 届け先履歴ずれ |
| D2169 | X-Original-Authentication-Results の空値 (元認証結果記録の空欄) | 認証履歴ずれ |
| D2170 | X-OriginalArrivalTime 系の空値 (元到着時刻記録の空欄) | 日時履歴ずれ |
| D2171 | Authentication-Results 系の空値 (認証結果欄の空欄) | 認証評価ずれ |
| D2172 | DKIM-Signature の空値 (署名欄の空欄) | 署名評価ずれ |
| D2173 | Received-SPF の空値 (SPF判定欄の空欄) | 認証評価ずれ |
| D2174 | 優先度欄 (X-Priority/X-MSMail-Priority/Priority/Importance) の空値 | 緊急度表示ずれ |
| D2175 | Envelope-To 系の宛名でない値 (封書宛先記録の非宛名値) | 届け先ずれ |
| D2176 | Apparently-To 系の宛名でない値 (見せ宛記録の非宛名値) | 届け先ずれ |
| D2177 | 封書差出人記録欄の宛名でない値 | 差出人ずれ |
| D2178 | Apparently-From/Sender 系の宛名でない値 (表差出人記録の非宛名値) | 差出人ずれ |
| D2179 | X-Original-To の宛名でない値 (元宛先記録の非宛名値) | 届け先履歴ずれ |
| D2180 | X-Original-From の宛名でない値 (元差出人記録の非宛名値) | 差出人履歴ずれ |
| D2181 | X-Original-Cc の宛名でない値 (元副宛先記録の非宛名値) | 届け先履歴ずれ |
| D2182 | X-Original-Reply-To の宛名でない値 (元返信口記録の非宛名値) | 返信先履歴ずれ |
| D2183 | Disposition-Notification-To の宛名でない値 (開封通知先の非宛名値) | 通知行先ずれ |
| D2184 | Return-Receipt-To の宛名でない値 (受領通知先の非宛名値) | 通知行先ずれ |
| D2185 | X-Confirm-Reading-To の宛名でない値 (閲覧確認先の非宛名値) | 確認行先ずれ |
| D2186 | Resent-Reply-To の宛名でない値 (再送返信口の非宛名値) | 返信先ずれ |
| D2187 | Delivered-To の宛名でない値 (配達記録の非宛名値) | 届け先履歴ずれ |
| D2188 | Errors-To の宛名でない値 (返送先記録の非宛名値) | 返送先評価ずれ |
| D2189 | X-Original-Rcpt-To 系の宛名でない値 (元受取人記録の非宛名値) | 届け先履歴ずれ |
| D2190 | Apparently-Resent-* 系の宛名でない値 (再送残渣の非宛名値) | 残渣評価ずれ |
| D2191 | Envelope-To 系の複数値 (封書宛先記録のカンマ連結値) | 届け先ずれ |
| D2192 | Delivered-To の複数値 (配達記録のカンマ連結値) | 届け先履歴ずれ |
| D2193 | 封書差出人記録欄の複数値 | 差出人ずれ |
| D2194 | Errors-To の複数値 (返送先記録のカンマ連結値) | 返送先評価ずれ |
| D2195 | Apparently-To 系の複数値 (見せ宛記録のカンマ連結値) | 届け先ずれ |
| D2196 | Apparently-From/Sender 系の複数値 (表差出人記録のカンマ連結値) | 差出人ずれ |
| D2197 | X-Original-To の複数値 (元宛先記録のカンマ連結値) | 届け先履歴ずれ |
| D2198 | X-Original-From の複数値 (元差出人記録のカンマ連結値) | 差出人履歴ずれ |
| D2199 | X-Original-Cc の複数値 (元副宛記録のカンマ連結値) | 届け先履歴ずれ |
| D2200 | X-Original-Reply-To の複数値 (元返信口記録のカンマ連結値) | 返信先ずれ |
| D2201 | Disposition-Notification-To の複数値 (開封通知先記録のカンマ連結値) | 通知先ずれ |
| D2202 | Return-Receipt-To の複数値 (受領通知先記録のカンマ連結値) | 通知先ずれ |
| D2203 | X-Confirm-Reading-To の複数値 (閲覧確認先記録のカンマ連結値) | 通知先ずれ |
| D2204 | Resent-Reply-To の複数値 (再送返信口記録のカンマ連結値) | 返信先ずれ |
| D2205 | Apparently-Resent-* 系の複数値 (再送残渣記録のカンマ連結値) | 再送記録ずれ |
| D2206 | X-Original-Rcpt-To 系の複数値 (元受取人記録のカンマ連結値) | 届け先履歴ずれ |
| D2207 | Envelope-To 系の囲い値 (生宛名記録の括弧・引用形) | 届け先ずれ |
| D2208 | Delivered-To の囲い値 (配達記録の括弧・引用形) | 届け先履歴ずれ |
| D2209 | X-Envelope-From 系の囲い値 (封書差出人記録の括弧・引用形) | 差出人ずれ |
| D2210 | Errors-To の囲い値 (返送先記録の括弧・引用形) | 返送先評価ずれ |
| D2211 | Apparently-To 系の囲い値 (見せ宛記録の括弧・引用形) | 届け先ずれ |
| D2212 | Apparently-From/Sender 系の囲い値 (表差出人記録の括弧・引用形) | 差出人ずれ |
| D2213 | X-Original-To の囲い値 (元宛先記録の括弧・引用形) | 届け先履歴ずれ |
| D2214 | X-Original-From の囲い値 (元差出人記録の括弧・引用形) | 差出人履歴ずれ |
| D2215 | X-Original-Cc の囲い値 (元副宛記録の括弧・引用形) | 届け先履歴ずれ |
| D2216 | X-Original-Reply-To の囲い値 (元返信口記録の括弧・引用形) | 返信先ずれ |
| D2217 | Disposition-Notification-To の囲い値 (開封通知先記録の括弧・引用形) | 通知先ずれ |
| D2218 | Return-Receipt-To の囲い値 (受領通知先記録の括弧・引用形) | 通知先ずれ |
| D2219 | X-Confirm-Reading-To の囲い値 (閲覧確認先記録の括弧・引用形) | 通知先ずれ |
| D2220 | Resent-Reply-To の囲い値 (再送返信口記録の括弧・引用形) | 返信先ずれ |
| D2221 | Apparently-Resent-* 系の囲い値 (再送残渣記録の括弧・引用形) | 再送記録ずれ |
| D2222 | X-Original-Rcpt-To 系の囲い値 (元受取人記録の括弧・引用形) | 届け先履歴ずれ |
| D2223 | Envelope-To 系の空白入り値 (封書宛先記録の a @x 形) | 届け先ずれ |
| D2224 | Delivered-To の空白入り値 (配達記録の a @x 形) | 配達履歴ずれ |
| D2225 | X-Envelope-From 系の空白入り値 (封書差出人記録の a @x 形) | 差出人履歴ずれ |
| D2226 | Errors-To の空白入り値 (返送先記録の a @x 形) | 返送先ずれ |
| D2227 | Apparently-To 系の空白入り値 (見せ宛記録の a @x 形) | 受取人履歴ずれ |
| D2228 | Apparently-From 系の空白入り値 (表差出人記録の a @x 形) | 差出人履歴ずれ |
| D2229 | X-Original-To の空白入り値 (元宛先記録の a @x 形) | 元受取人ずれ |
| D2230 | X-Original-From の空白入り値 (元差出人記録の a @x 形) | 元差出人ずれ |
| D2231 | X-Original-Cc の空白入り値 (元副宛記録の a @x 形) | 副宛履歴ずれ |
| D2232 | X-Original-Reply-To の空白入り値 (元返信口記録の a @x 形) | 返信先履歴ずれ |
| D2233 | Disposition-Notification-To の空白入り値 (開封通知先記録の a @x 形) | 通知先ずれ |
| D2234 | Return-Receipt-To の空白入り値 (受領通知先記録の a @x 形) | 通知先ずれ |
| D2235 | X-Confirm-Reading-To の空白入り値 (閲覧確認先記録の a @x 形) | 通知先ずれ |
| D2236 | Resent-Reply-To の空白入り値 (再送返信口記録の a @x 形) | 返信先ずれ |
| D2237 | Apparently-Resent-* 系の空白入り値 (再送残渣記録の a @x 形) | 再送記録ずれ |
| D2238 | X-Original-Rcpt-To 系の空白入り値 (元受取人記録の a @x 形) | 届け先履歴ずれ |
| D2239 | Envelope-To 系のドット違反値 (封書宛先記録の a..b@x 形) | 届け先ずれ |
| D2240 | Delivered-To のドット違反値 (配達記録の dot-atom 違反) | 配達履歴ずれ |
| D2241 | X-Envelope-From 系のドット違反値 (封書差出人記録の dot-atom 違反) | 差出人履歴ずれ |
| D2242 | Errors-To のドット違反値 (返送先記録の dot-atom 違反) | 返送先ずれ |
| D2243 | Apparently-To 系のドット違反値 (見せ宛記録の dot-atom 違反) | 受取人履歴ずれ |
| D2244 | Apparently-From 系のドット違反値 (表差出人記録の dot-atom 違反) | 差出人履歴ずれ |
| D2245 | X-Original-To のドット違反値 (元宛先記録の dot-atom 違反) | 元受取人ずれ |
| D2246 | X-Original-From のドット違反値 (元差出人記録の dot-atom 違反) | 元差出人ずれ |
| D2247 | X-Original-Cc のドット違反値 (元副宛記録の dot-atom 違反) | 副宛履歴ずれ |
| D2248 | X-Original-Reply-To のドット違反値 (元返信口記録の dot-atom 違反) | 返信先履歴ずれ |
| D2249 | Disposition-Notification-To のドット違反値 (開封通知先記録の dot-atom 違反) | 通知先ずれ |
| D2250 | Return-Receipt-To のドット違反値 (受領通知先記録の dot-atom 違反) | 通知先ずれ |
| D2251 | X-Confirm-Reading-To のドット違反値 (閲覧確認先記録の dot-atom 違反) | 確認先ずれ |
| D2252 | Resent-Reply-To のドット違反値 (再送返信口記録の dot-atom 違反) | 返信先ずれ |
| D2253 | Apparently-Resent-* のドット違反値 (再送残渣記録の dot-atom 違反) | 再送履歴ずれ |
| D2254 | X-Original-Rcpt-To のドット違反値 (元受取人記録の dot-atom 違反) | 受取人履歴ずれ |
| D2255 | Envelope-To の複数@値 (封書宛先記録の addr-spec 違反) | 封書宛先ずれ |
| D2256 | Delivered-To の複数@値 (配達記録の addr-spec 違反) | 配達履歴ずれ |
| D2257 | X-Envelope-From の複数@値 (封書差出人記録の addr-spec 違反) | 差出人履歴ずれ |
| D2258 | Errors-To の複数@値 (返送先記録の addr-spec 違反) | 返送先ずれ |
| D2259 | Apparently-To の複数@値 (見せ宛記録の addr-spec 違反) | 受取人履歴ずれ |
| D2260 | Apparently-From の複数@値 (表差出人記録の addr-spec 違反) | 差出人履歴ずれ |
| D2261 | X-Original-To の複数@値 (元宛先記録の addr-spec 違反) | 元受取人ずれ |
| D2262 | X-Original-From の複数@値 (元差出人記録の addr-spec 違反) | 元差出人ずれ |
| D2263 | X-Original-Cc の複数@値 (元副宛記録の addr-spec 違反) | 副宛履歴ずれ |
| D2264 | X-Original-Reply-To の複数@値 (元返信口記録の addr-spec 違反) | 返信先履歴ずれ |
| D2265 | Disposition-Notification-To の複数@値 (開封通知先記録の addr-spec 違反) | 通知先ずれ |
| D2266 | Return-Receipt-To の複数@値 (受領通知先記録の addr-spec 違反) | 通知先ずれ |
| D2267 | X-Confirm-Reading-To の複数@値 (閲覧確認先記録の addr-spec 違反) | 確認先ずれ |
| D2268 | Resent-Reply-To の複数@値 (再送返信口記録の addr-spec 違反) | 返信先ずれ |
| D2269 | Apparently-Resent-* の複数@値 (再送残渣記録の addr-spec 違反) | 再送履歴ずれ |
| D2270 | X-Original-Rcpt-To の複数@値 (元受取人記録の addr-spec 違反) | 受取人履歴ずれ |
| D2271 | Envelope-To の片側欠落宛名 (封書宛先記録の addr-spec 違反) | 封書宛先ずれ |
| D2272 | Delivered-To の片側欠落宛名 (配達記録の addr-spec 違反) | 配達履歴ずれ |
| D2273 | X-Envelope-From の片側欠落宛名 (封書差出人記録の addr-spec 違反) | 差出人履歴ずれ |
| D2274 | Errors-To の片側欠落宛名 (返送先記録の addr-spec 違反) | 返送先ずれ |
| D2275 | Apparently-To の片側欠落宛名 (見せ宛記録の addr-spec 違反) | 見せ宛履歴ずれ |
| D2276 | Apparently-From の片側欠落宛名 (表差出人記録の addr-spec 違反) | 表差出人ずれ |
| D2277 | X-Original-To の片側欠落宛名 (元宛先記録の addr-spec 違反) | 元宛先ずれ |
| D2278 | X-Original-From の片側欠落宛名 (元差出人記録の addr-spec 違反) | 元差出人ずれ |
| D2279 | X-Original-Cc の片側欠落宛名 (元副宛記録の addr-spec 違反) | 元副宛先ずれ |
| D2280 | X-Original-Reply-To の片側欠落宛名 (元返信口記録の addr-spec 違反) | 元返信口ずれ |
| D2281 | Disposition-Notification-To の片側欠落宛名 (開封通知先記録の addr-spec 違反) | 通知先ずれ |
| D2282 | Return-Receipt-To の片側欠落宛名 (受領通知先記録の addr-spec 違反) | 受領通知先ずれ |
| D2283 | X-Confirm-Reading-To の片側欠落宛名 (閲覧確認先記録の addr-spec 違反) | 確認先ずれ |
| D2284 | Resent-Reply-To の片側欠落宛名 (再送返信口記録の addr-spec 違反) | 再送返信先ずれ |
| D2285 | Apparently-Resent-* の片側欠落宛名 (再送残渣記録の addr-spec 違反) | 再送履歴ずれ |
| D2286 | X-Original-Rcpt-To の片側欠落宛名 (元受取人記録の addr-spec 違反) | 受取人履歴ずれ |
| D2287 | Envelope-To のセミコロン入り宛名値 (封書宛先記録の区切り異形) | 封書宛先ずれ |
| D2288 | Delivered-To のセミコロン入り宛名値 (配達記録の区切り異形) | 配達履歴ずれ |
| D2289 | X-Envelope-From のセミコロン入り宛名値 (封書差出人記録の区切り異形) | 差出人履歴ずれ |
| D2290 | Errors-To のセミコロン入り宛名値 (返送先記録の区切り異形) | 返送先ずれ |
| D2291 | Apparently-To のセミコロン入り宛名値 (見せ宛記録の区切り異形) | 見せ宛履歴ずれ |
| D2292 | Apparently-From のセミコロン入り宛名値 (表差出人記録の区切り異形) | 表差出人ずれ |
| D2293 | X-Original-To のセミコロン入り宛名値 (元宛先記録の区切り異形) | 元宛先ずれ |
| D2294 | X-Original-From のセミコロン入り宛名値 (元差出人記録の区切り異形) | 元差出人ずれ |
| D2295 | X-Original-Cc のセミコロン入り宛名値 (元副宛記録の区切り異形) | 元副宛先ずれ |
| D2296 | X-Original-Reply-To のセミコロン入り宛名値 (元返信口記録の区切り異形) | 元返信口ずれ |
| D2297 | Disposition-Notification-To のセミコロン入り宛名値 (開封通知先記録の区切り異形) | 開封通知先ずれ |
| D2298 | Return-Receipt-To のセミコロン入り宛名値 (受領通知先記録の区切り異形) | 受領通知先ずれ |
| D2299 | X-Confirm-Reading-To のセミコロン入り宛名値 (閲覧確認先記録の区切り異形) | 閲覧確認先ずれ |
| D2300 | Resent-Reply-To のセミコロン入り宛名値 (再送返信口記録の区切り異形) | 再送返信先ずれ |
| D2301 | Apparently-Resent のセミコロン入り宛名値 (再送残渣記録の区切り異形) | 再送残渣ずれ |
| D2302 | X-Original-Rcpt-To 系のセミコロン入り宛名値 (元受取人記録の区切り異形) | 元受取人ずれ |
| D2303 | Envelope-To 系のパーセント経路宛名値 (封書宛先記録の経路異形) | 封書宛先ずれ |
| D2304 | Delivered-To のパーセント経路宛名値 (配達記録の経路異形) | 配達履歴ずれ |
| D2305 | X-Envelope-From 系のパーセント経路宛名値 (封書差出人記録の経路異形) | 差出人履歴ずれ |
| D2306 | Errors-To のパーセント経路宛名値 (返送先記録の経路異形) | 返送先ずれ |
| D2307 | Apparently-To のパーセント経路宛名値 (見せ宛記録の経路異形) | 見せ宛履歴ずれ |
| D2308 | Apparently-From のパーセント経路宛名値 (表差出人記録の経路異形) | 表差出人ずれ |
| D2309 | X-Original-To のパーセント経路宛名値 (元宛先記録の経路異形) | 元宛先ずれ |
| D2310 | X-Original-From のパーセント経路宛名値 (元差出人記録の経路異形) | 元差出人ずれ |
| D2311 | X-Original-Cc のパーセント経路宛名値 (元副宛記録の経路異形) | 元副宛先ずれ |
| D2312 | X-Original-Reply-To のパーセント経路宛名値 (元返信口記録の経路異形) | 元返信口ずれ |
| D2313 | Disposition-Notification-To のパーセント経路宛名値 (開封通知先記録の経路異形) | 開封通知先ずれ |
| D2314 | Return-Receipt-To のパーセント経路宛名値 (受領通知先記録の経路異形) | 受領通知先ずれ |
| D2315 | X-Confirm-Reading-To のパーセント経路宛名値 (閲覧確認先記録の経路異形) | 閲覧確認先ずれ |
| D2316 | Resent-Reply-To のパーセント経路宛名値 (再送返信口記録の経路異形) | 再送返信先ずれ |
| D2317 | Apparently-Resent のパーセント経路宛名値 (再送残渣記録の経路異形) | 再送残渣ずれ |
| D2318 | X-Original-Rcpt-To 系のパーセント経路宛名値 (元受取人記録の経路異形) | 元受取人ずれ |
| D2319 | Envelope-To 系のバン経路宛名値 (封書宛先記録の経路異形) | 封書宛先ずれ |
| D2320 | Delivered-To のバン経路宛名値 (配達記録の経路異形) | 配達履歴ずれ |
| D2321 | X-Envelope-From 系のバン経路宛名値 (封書差出人記録の経路異形) | 差出人履歴ずれ |
| D2322 | Errors-To のバン経路宛名値 (返送先記録の経路異形) | 返送先ずれ |
| D2323 | Apparently-To 系のバン経路宛名値 (見せ宛記録の経路異形) | 見せ宛ずれ |
| D2324 | Apparently-From 系のバン経路宛名値 (表差出人記録の経路異形) | 表札ずれ |
| D2325 | X-Original-To のバン経路宛名値 (元宛先記録の経路異形) | 元宛先ずれ |
| D2326 | X-Original-From のバン経路宛名値 (元差出人記録の経路異形) | 元差出人ずれ |
| D2327 | X-Original-Cc のバン経路宛名値 (元副宛記録の経路異形) | 元副宛ずれ |
| D2328 | X-Original-Reply-To のバン経路宛名値 (元返信口記録の経路異形) | 元返信口ずれ |
| D2329 | Disposition-Notification-To のバン経路宛名値 (開封通知先記録の経路異形) | 開封通知先ずれ |
| D2330 | Return-Receipt-To のバン経路宛名値 (受領通知先記録の経路異形) | 受領通知先ずれ |
| D2331 | X-Confirm-Reading-To のバン経路宛名値 (閲覧確認先記録の経路異形) | 閲覧確認先ずれ |
| D2332 | Resent-Reply-To のバン経路宛名値 (再送返信口記録の経路異形) | 再送返信口ずれ |
| D2333 | Apparently-Resent-* 系のバン経路宛名値 (再送残渣記録の経路異形) | 再送残渣ずれ |
| D2334 | X-Original-Rcpt-To 系のバン経路宛名値 (元受取人記録の経路異形) | 元受取人ずれ |
| D2335 | Envelope-To 系のドメインリテラル宛名値 (封書宛先記録のリテラル異形) | 封書宛先ずれ |
| D2336 | Delivered-To のドメインリテラル宛名値 (配達記録のリテラル異形) | 配達履歴ずれ |
| D2337 | X-Envelope-From 系のドメインリテラル宛名値 (封書差出人記録のリテラル異形) | 差出人履歴ずれ |
| D2338 | Errors-To のドメインリテラル宛名値 (返送先記録のリテラル異形) | 返送先ずれ |
| D2339 | Apparently-To 系のドメインリテラル宛名値 (見せ宛記録のリテラル異形) | 見せ宛ずれ |
| D2340 | Apparently-From 系のドメインリテラル宛名値 (表差出人記録のリテラル異形) | 表札ずれ |
| D2341 | X-Original-To のドメインリテラル宛名値 (元宛先記録のリテラル異形) | 元宛先ずれ |
| D2342 | X-Original-From のドメインリテラル宛名値 (元差出人記録のリテラル異形) | 元差出人ずれ |
| D2343 | X-Original-Cc のドメインリテラル宛名値 (元副宛記録のリテラル異形) | 元副宛ずれ |
| D2344 | X-Original-Reply-To のドメインリテラル宛名値 (元返信口記録のリテラル異形) | 元返信口ずれ |
| D2345 | Disposition-Notification-To のドメインリテラル宛名値 (開封通知先記録のリテラル異形) | 開封通知先ずれ |
| D2346 | Return-Receipt-To のドメインリテラル宛名値 (受領通知先記録のリテラル異形) | 受領通知先ずれ |
| D2347 | X-Confirm-Reading-To のドメインリテラル宛名値 (閲覧確認先記録のリテラル異形) | 閲覧確認先ずれ |
| D2348 | Resent-Reply-To のドメインリテラル宛名値 (再送返信口記録のリテラル異形) | 再送返信口ずれ |
| D2349 | Apparently-Resent-* 系のドメインリテラル宛名値 (再送残渣記録のリテラル異形) | 再送残渣ずれ |
| D2350 | X-Original-Rcpt-To 系のドメインリテラル宛名値 (元受取人記録のリテラル異形) | 元受取人ずれ |
| D2351 | Envelope-To/X-Envelope-To の非 ASCII 宛名値 (封書宛先記録の EAI/国際化異形) | 封書宛先ずれ |
| D2352 | Delivered-To の非 ASCII 宛名値 (配達記録の EAI/国際化異形) | 配達履歴ずれ |
| D2353 | X-Envelope-From/X-MailFrom 等の非 ASCII 宛名値 (封書差出人記録の EAI/国際化異形) | 差出人履歴ずれ |
| D2354 | Errors-To の非 ASCII 宛名値 (返送先記録の EAI/国際化異形) | 返送先ずれ |
| D2355 | Apparently-To/X-Apparently-To 系の非 ASCII 宛名値 (見せ宛記録の EAI/国際化異形) | 見せ宛ずれ |
| D2356 | Apparently-From/Apparently-Sender 系の非 ASCII 宛名値 (表差出人記録の EAI/国際化異形) | 表差出人ずれ |
| D2357 | X-Original-To の非 ASCII 宛名値 (元宛先記録の EAI/国際化異形) | 元宛先ずれ |
| D2358 | X-Original-From の非 ASCII 宛名値 (元差出人記録の EAI/国際化異形) | 元差出人ずれ |
| D2359 | X-Original-Cc の非 ASCII 宛名値 (元副宛記録の EAI/国際化異形) | 元副宛ずれ |
| D2360 | X-Original-Reply-To の非 ASCII 宛名値 (元返信口記録の EAI/国際化異形) | 元返信口ずれ |
| D2361 | Disposition-Notification-To の非 ASCII 宛名値 (開封通知先記録の EAI/国際化異形) | 開封通知先ずれ |
| D2362 | Return-Receipt-To の非 ASCII 宛名値 (受領通知先記録の EAI/国際化異形) | 受領通知先ずれ |
| D2363 | X-Confirm-Reading-To の非 ASCII 宛名値 (閲覧確認先記録の EAI/国際化異形) | 閲覧確認先ずれ |
| D2364 | Resent-Reply-To の非 ASCII 宛名値 (再送返信口記録の EAI/国際化異形) | 再送返信口ずれ |
| D2365 | Apparently-Resent-* 系の非 ASCII 宛名値 (再送残渣記録の EAI/国際化異形) | 再送残渣ずれ |
| D2366 | X-Original-Rcpt-To 系の非 ASCII 宛名値 (元受取人記録の EAI/国際化異形) | 元受取人ずれ |
| D2367 | Envelope-To/X-Envelope-To の端ハイフンラベル宛名値 (封書宛先記録の DNS ラベル違反) | 封書宛先ずれ |
| D2368 | Delivered-To の端ハイフンラベル宛名値 (配達記録の DNS ラベル違反) | 配達履歴ずれ |
| D2369 | X-Envelope-From/X-MailFrom 等の端ハイフンラベル宛名値 (封書差出人記録の DNS ラベル違反) | 差出人履歴ずれ |
| D2370 | Errors-To の端ハイフンラベル宛名値 (返送先記録の DNS ラベル違反) | 返送先ずれ |
| D2371 | Apparently-To/X-Apparently-To の端ハイフンラベル宛名値 (見せ宛記録の DNS ラベル違反) | 見せ宛ずれ |
| D2372 | Apparently-From/Apparently-Sender 系の端ハイフンラベル宛名値 (表差出人記録の DNS ラベル違反) | 表差出人ずれ |
| D2373 | X-Original-To の端ハイフンラベル宛名値 (元宛先記録の DNS ラベル違反) | 元宛先ずれ |
| D2374 | X-Original-From の端ハイフンラベル宛名値 (元差出人記録の DNS ラベル違反) | 元差出人ずれ |
| D2375 | X-Original-Cc の端ハイフンラベル宛名値 (元副宛記録の DNS ラベル違反) | 元副宛ずれ |
| D2376 | X-Original-Reply-To の端ハイフンラベル宛名値 (元返信口記録の DNS ラベル違反) | 元返信先ずれ |
| D2377 | Disposition-Notification-To の端ハイフンラベル宛名値 (開封通知先記録の DNS ラベル違反) | 通知先ずれ |
| D2378 | Return-Receipt-To の端ハイフンラベル宛名値 (受領通知先記録の DNS ラベル違反) | 受領通知先ずれ |
| D2379 | X-Confirm-Reading-To の端ハイフンラベル宛名値 (閲覧確認先記録の DNS ラベル違反) | 閲覧確認先ずれ |
| D2380 | Resent-Reply-To の端ハイフンラベル宛名値 (再送返信口記録の DNS ラベル違反) | 再送返信先ずれ |
| D2381 | Apparently-Resent-* 系の端ハイフンラベル宛名値 (再送残渣記録の DNS ラベル違反) | 再送記録ずれ |
| D2382 | X-Original-Rcpt-To 系の端ハイフンラベル宛名値 (元受取人記録の DNS ラベル違反) | 元受取人ずれ |
| D2383 | X-Confirm-Reading-To の逆斜線宛名値 (閲覧確認先記録の脱字異形) | 閲覧確認先ずれ |
| D2384 | Resent-Reply-To の逆斜線宛名値 (再送返信口記録の脱字異形) | 再送返信先ずれ |
| D2385 | Apparently-Resent-* 系の逆斜線宛名値 (再送残渣記録の脱字異形) | 再送記録ずれ |
| D2386 | X-Original-Rcpt-To 系の逆斜線宛名値 (元受取人記録の脱字異形) | 元受取人ずれ |
| D2387 | Apparently-To/X-Apparently-To 系の逆斜線宛名値 (見せ宛記録の脱字異形) | 見せ宛ずれ |
| D2388 | Apparently-From/Apparently-Sender 系の逆斜線宛名値 (表差出人記録の脱字異形) | 表差出人ずれ |
| D2389 | X-Original-To の逆斜線宛名値 (元宛先記録の脱字異形) | 元宛先ずれ |
| D2390 | X-Original-From の逆斜線宛名値 (元差出人記録の脱字異形) | 元差出人ずれ |
| D2391 | X-Original-Cc 系の逆斜線宛名値 (元副宛記録の脱字異形) | 元副宛ずれ |
| D2392 | X-Original-Reply-To の逆斜線宛名値 (元返信口記録の脱字異形) | 元返信先ずれ |
| D2393 | Disposition-Notification-To の逆斜線宛名値 (開封通知先記録の脱字異形) | 通知先ずれ |
| D2394 | Return-Receipt-To の逆斜線宛名値 (受領通知先記録の脱字異形) | 受領通知先ずれ |
| D2395 | Envelope-To/X-Envelope-To 系の逆斜線宛名値 (封書宛先記録の脱字異形) | 封書宛先ずれ |
| D2396 | Delivered-To の逆斜線宛名値 (配達履歴記録の脱字異形) | 配達履歴ずれ |
| D2397 | X-Envelope-From/X-MailFrom 等の逆斜線宛名値 (封書差出人記録の脱字異形) | 差出人履歴ずれ |
| D2398 | Errors-To の逆斜線宛名値 (返送先記録の脱字異形) | 返送先ずれ |
| D2399 | Envelope-To/X-Envelope-To 系のコロン宛名値 (封書宛先記録の接頭辞異形) | 封書宛先ずれ |
| D2400 | Delivered-To のコロン宛名値 (配達履歴記録の接頭辞異形) | 配達履歴ずれ |
| D2401 | X-Envelope-From/X-MailFrom 等のコロン宛名値 (封書差出人記録の接頭辞異形) | 差出人履歴ずれ |
| D2402 | Errors-To のコロン宛名値 (返送先記録の接頭辞異形) | 返送先ずれ |
| D2403 | Apparently-To/X-Apparently-To 系のコロン宛名値 (見せ宛記録の接頭辞異形) | 見せ宛ずれ |
| D2404 | Apparently-From/Apparently-Sender 系のコロン宛名値 (表差出人記録の接頭辞異形) | 表差出人ずれ |
| D2405 | X-Original-To のコロン宛名値 (元宛先記録の接頭辞異形) | 元宛先ずれ |
| D2406 | X-Original-From のコロン宛名値 (元差出人記録の接頭辞異形) | 元差出人ずれ |
| D2407 | X-Original-Cc のコロン宛名値 (元副宛記録の接頭辞異形) | 元副宛ずれ |
| D2408 | X-Original-Reply-To のコロン宛名値 (元返信口記録の接頭辞異形) | 元返信先ずれ |
| D2409 | Disposition-Notification-To のコロン宛名値 (開封通知先記録の接頭辞異形) | 通知先ずれ |
| D2410 | Return-Receipt-To のコロン宛名値 (受領通知先記録の接頭辞異形) | 受領先ずれ |
| D2411 | X-Confirm-Reading-To のコロン宛名値 (閲覧確認先記録の接頭辞異形) | 確認先ずれ |
| D2412 | Resent-Reply-To のコロン宛名値 (再送返信口記録の接頭辞異形) | 再送返信先ずれ |
| D2413 | Apparently-Resent-* 系のコロン宛名値 (再送残渣記録の接頭辞異形) | 再送履歴ずれ |
| D2414 | X-Original-Rcpt-To 系のコロン宛名値 (元受取人記録の接頭辞異形) | 元受取人ずれ |
| D2415 | Envelope-To/X-Envelope-To 系の逆括弧宛名値 (封書宛先記録の孤立括弧閉じ異形) | 封書宛先ずれ |
| D2416 | Delivered-To の逆括弧宛名値 (配達履歴記録の孤立括弧閉じ異形) | 配達履歴ずれ |
| D2417 | X-Envelope-From/X-MailFrom 等の逆括弧宛名値 (封書差出人記録の孤立括弧閉じ異形) | 差出人履歴ずれ |
| D2418 | Errors-To の逆括弧宛名値 (返送先記録の孤立括弧閉じ異形) | 返送先ずれ |
| D2419 | Apparently-To/X-Apparently-To 系の逆括弧宛名値 (見せ宛記録の孤立括弧閉じ異形) | 見せ宛ずれ |
| D2420 | Apparently-From/Apparently-Sender 系の逆括弧宛名値 (表差出人記録の孤立括弧閉じ異形) | 表差出人ずれ |
| D2421 | X-Original-To の逆括弧宛名値 (元宛先記録の孤立括弧閉じ異形) | 元宛先ずれ |
| D2422 | X-Original-From の逆括弧宛名値 (元差出人記録の孤立括弧閉じ異形) | 元差出人ずれ |
| D2423 | X-Original-Cc の逆括弧宛名値 (元副宛記録の孤立括弧閉じ異形) | 元副宛ずれ |
| D2424 | X-Original-Reply-To の逆括弧宛名値 (元返信口記録の孤立括弧閉じ異形) | 元返信先ずれ |
| D2425 | Disposition-Notification-To の逆括弧宛名値 (開封通知先記録の孤立括弧閉じ異形) | 開封先ずれ |
| D2426 | Return-Receipt-To の逆括弧宛名値 (受領通知先記録の孤立括弧閉じ異形) | 受領先ずれ |
| D2427 | X-Confirm-Reading-To の逆括弧宛名値 (閲覧確認先記録の孤立括弧閉じ異形) | 閲覧確認先ずれ |
| D2428 | Resent-Reply-To の逆括弧宛名値 (再送返信口記録の孤立括弧閉じ異形) | 再送返信先ずれ |
| D2429 | Apparently-Resent-* 系の逆括弧宛名値 (再送残渣記録の孤立括弧閉じ異形) | 再送履歴ずれ |
| D2430 | X-Original-Rcpt-To 系の逆括弧宛名値 (元受取人記録の孤立括弧閉じ異形) | 元受取人ずれ |
| D2431 | Envelope-To/X-Envelope-To 系の逆角括弧宛名値 (封書宛先記録の孤立角括弧閉じ異形) | 封書宛先ずれ |
| D2432 | Delivered-To の逆角括弧宛名値 (配達履歴記録の孤立角括弧閉じ異形) | 配達履歴ずれ |
| D2433 | X-Envelope-From/X-MailFrom 等の逆角括弧宛名値 (封書差出人記録の孤立角括弧閉じ異形) | 差出人履歴ずれ |
| D2434 | Errors-To の逆角括弧宛名値 (返送先記録の孤立角括弧閉じ異形) | 返送先ずれ |
| D2435 | Apparently-To/X-Apparently-To 系の逆角括弧宛名値 (見せ宛記録の孤立角括弧閉じ異形) | 見せ宛ずれ |
| D2436 | Apparently-From/Apparently-Sender 系の逆角括弧宛名値 (表差出人記録の孤立角括弧閉じ異形) | 表差出人ずれ |
| D2437 | X-Original-To の逆角括弧宛名値 (元宛先記録の孤立角括弧閉じ異形) | 元宛先ずれ |
| D2438 | X-Original-From の逆角括弧宛名値 (元差出人記録の孤立角括弧閉じ異形) | 元差出人ずれ |
| D2439 | X-Original-Cc の逆角括弧宛名値 (元副宛記録の孤立角括弧閉じ異形) | 元副宛ずれ |
| D2440 | X-Original-Reply-To の逆角括弧宛名値 (元返信口記録の孤立角括弧閉じ異形) | 元返信先ずれ |
| D2441 | Disposition-Notification-To の逆角括弧宛名値 (開封通知先記録の孤立角括弧閉じ異形) | 開封先ずれ |
| D2442 | Return-Receipt-To の逆角括弧宛名値 (受領通知先記録の孤立角括弧閉じ異形) | 受領先ずれ |
| D2443 | X-Confirm-Reading-To の逆角括弧宛名値 (閲覧確認先記録の孤立角括弧閉じ異形) | 閲覧先ずれ |
| D2444 | Resent-Reply-To の逆角括弧宛名値 (再送返信口記録の孤立角括弧閉じ異形) | 再送先ずれ |
| D2445 | Apparently-Resent-* 系の逆角括弧宛名値 (再送残渣記録の孤立角括弧閉じ異形) | 再送宛ずれ |
| D2446 | X-Original-Rcpt-To 系の逆角括弧宛名値 (元受取人記録の孤立角括弧閉じ異形) | 元受取人ずれ |
| D2447 | Envelope-To/X-Envelope-To 系の逆波括弧宛名値 (封書宛先記録の孤立波括弧閉じ異形) | 封書宛先ずれ |
| D2448 | Delivered-To の逆波括弧宛名値 (配達履歴記録の孤立波括弧閉じ異形) | 配達先ずれ |
| D2449 | X-Envelope-From/X-MailFrom 等の逆波括弧宛名値 (封書差出人記録の孤立波括弧閉じ異形) | 封書差出人ずれ |
| D2450 | Errors-To の逆波括弧宛名値 (返送先記録の孤立波括弧閉じ異形) | 返送先ずれ |
| D2451 | Apparently-To/X-Apparently-To 系の逆波括弧宛名値 (見せ宛記録の孤立波括弧閉じ異形) | 見せ宛ずれ |
| D2452 | Apparently-From/Apparently-Sender 系の逆波括弧宛名値 (表差出人記録の孤立波括弧閉じ異形) | 表差出人ずれ |
| D2453 | X-Original-To の逆波括弧宛名値 (元宛先記録の孤立波括弧閉じ異形) | 元宛先ずれ |
| D2454 | X-Original-From の逆波括弧宛名値 (元差出人記録の孤立波括弧閉じ異形) | 元差出人ずれ |
| D2455 | X-Original-Cc の逆波括弧宛名値 (元副宛記録の孤立波括弧閉じ異形) | 元副宛ずれ |
| D2456 | X-Original-Reply-To の逆波括弧宛名値 (元返信口記録の孤立波括弧閉じ異形) | 元返信先ずれ |
| D2457 | Disposition-Notification-To の逆波括弧宛名値 (開封通知先記録の孤立波括弧閉じ異形) | 開封先ずれ |
| D2458 | Return-Receipt-To の逆波括弧宛名値 (受領通知先記録の孤立波括弧閉じ異形) | 受領先ずれ |
| D2459 | X-Confirm-Reading-To の逆波括弧宛名値 (閲覧確認先記録の孤立波括弧閉じ異形) | 閲覧先ずれ |
| D2460 | Resent-Reply-To の逆波括弧宛名値 (再送返信口記録の孤立波括弧閉じ異形) | 再送先ずれ |
| D2461 | Apparently-Resent-* 系の逆波括弧宛名値 (再送残渣記録の孤立波括弧閉じ異形) | 再送宛ずれ |
| D2462 | X-Original-Rcpt-To 系の逆波括弧宛名値 (元受取人記録の孤立波括弧閉じ異形) | 元受取人ずれ |
| D2463 | Envelope-To/X-Envelope-To 系の逆引用符宛名値 (封書宛先記録の孤立引用符異形) | 封書宛先ずれ |
| D2464 | Delivered-To の逆引用符宛名値 (配達履歴記録の孤立引用符異形) | 配達履歴ずれ |
| D2465 | X-Envelope-From/X-MailFrom 等の逆引用符宛名値 (封書差出人記録の孤立引用符異形) | 封書差出人ずれ |
| D2466 | Errors-To の逆引用符宛名値 (返送先記録の孤立引用符異形) | 返送先ずれ |
| D2467 | Apparently-To/X-Apparently-To 系の逆引用符宛名値 (見せ宛記録の孤立引用符異形) | 見せ宛ずれ |
| D2468 | Apparently-From/Apparently-Sender 系の逆引用符宛名値 (表差出人記録の孤立引用符異形) | 表差出人ずれ |
| D2469 | X-Original-To の逆引用符宛名値 (元宛先記録の孤立引用符異形) | 元宛先ずれ |
| D2470 | X-Original-From の逆引用符宛名値 (元差出人記録の孤立引用符異形) | 元差出人ずれ |
| D2471 | X-Original-Cc の逆引用符宛名値 (元副宛記録の孤立引用符異形) | 元副宛ずれ |
| D2472 | X-Original-Reply-To の逆引用符宛名値 (元返信口記録の孤立引用符異形) | 元返信先ずれ |
| D2473 | Disposition-Notification-To の逆引用符宛名値 (開封通知先記録の孤立引用符異形) | 開封先ずれ |
| D2474 | Return-Receipt-To の逆引用符宛名値 (受領通知先記録の孤立引用符異形) | 受領先ずれ |
| D2475 | X-Confirm-Reading-To の逆引用符宛名値 (閲覧確認先記録の孤立引用符異形) | 閲覧先ずれ |
| D2476 | Resent-Reply-To の逆引用符宛名値 (再送返信口記録の孤立引用符異形) | 再送先ずれ |
| D2477 | Apparently-Resent-* 系の逆引用符宛名値 (再送残渣記録の孤立引用符異形) | 再送宛ずれ |
| D2478 | X-Original-Rcpt-To 系の逆引用符宛名値 (元受取人記録の孤立引用符異形) | 元受取人ずれ |
| D2479 | Envelope-To/X-Envelope-To 系の疑問符宛名値 (封書宛先記録の孤立疑問符異形) | 封書宛先ずれ |
| D2480 | Delivered-To の疑問符宛名値 (配達履歴記録の孤立疑問符異形) | 配達履歴ずれ |
| D2481 | X-Envelope-From/X-MailFrom 等の疑問符宛名値 (封書差出人記録の孤立疑問符異形) | 封書差出人ずれ |
| D2482 | Errors-To の疑問符宛名値 (返送先記録の孤立疑問符異形) | 返送先ずれ |
| D2483 | Apparently-To/X-Apparently-To 系の疑問符宛名値 (見せ宛記録の孤立疑問符異形) | 見せ宛ずれ |
| D2484 | Apparently-From/Apparently-Sender 系の疑問符宛名値 (表差出人記録の孤立疑問符異形) | 表差出人ずれ |
| D2485 | X-Original-To の疑問符宛名値 (元宛先記録の孤立疑問符異形) | 元宛先ずれ |
| D2486 | X-Original-From の疑問符宛名値 (元差出人記録の孤立疑問符異形) | 元差出人ずれ |
| D2487 | X-Original-Cc の疑問符宛名値 (元副宛記録の孤立疑問符異形) | 元副宛ずれ |
| D2488 | X-Original-Reply-To の疑問符宛名値 (元返信口記録の孤立疑問符異形) | 元返信口ずれ |
| D2489 | Disposition-Notification-To の疑問符宛名値 (開封通知先記録の孤立疑問符異形) | 開封通知先ずれ |
| D2490 | Return-Receipt-To の疑問符宛名値 (受領通知先記録の孤立疑問符異形) | 受領通知先ずれ |
| D2491 | X-Confirm-Reading-To の疑問符宛名値 (閲覧確認先記録の孤立疑問符異形) | 閲覧確認先ずれ |
| D2492 | Resent-Reply-To の疑問符宛名値 (再送返信口記録の孤立疑問符異形) | 再送返信口ずれ |
| D2493 | Apparently-Resent-* 系の疑問符宛名値 (再送残渣記録の孤立疑問符異形) | 再送残渣ずれ |
| D2494 | X-Original-Rcpt-To 系の疑問符宛名値 (元受取人記録の孤立疑問符異形) | 元受取人ずれ |
| D2495 | Envelope-To/X-Envelope-To 系のプラス宛名値 (封書宛先記録のドメイン側孤立プラス異形) | 封書宛先ずれ |
| D2496 | Delivered-To のプラス宛名値 (配達履歴記録のドメイン側孤立プラス異形) | 配達履歴ずれ |
| D2497 | X-Envelope-From/X-MailFrom 等のプラス宛名値 (封書差出人記録のドメイン側孤立プラス異形) | 封書差出人ずれ |
| D2498 | Errors-To のプラス宛名値 (返送先記録のドメイン側孤立プラス異形) | 返送先ずれ |
| D2499 | Apparently-To/X-Apparently-To 系のプラス宛名値 (見せ宛記録のドメイン側孤立プラス異形) | 見せ宛ずれ |
| D2500 | Apparently-From/Apparently-Sender 系のプラス宛名値 (表差出人記録のドメイン側孤立プラス異形) | 表差出人ずれ |
| D2501 | X-Original-To のプラス宛名値 (元宛先記録のドメイン側孤立プラス異形) | 元宛先ずれ |
| D2502 | X-Original-From のプラス宛名値 (元差出人記録のドメイン側孤立プラス異形) | 元差出人ずれ |
| D2503 | X-Original-Cc のプラス宛名値 (元副宛記録のドメイン側孤立プラス異形) | 元副宛ずれ |
| D2504 | X-Original-Reply-To のプラス宛名値 (元返信口記録のドメイン側孤立プラス異形) | 元返信口ずれ |
| D2505 | Disposition-Notification-To のプラス宛名値 (開封通知先記録のドメイン側孤立プラス異形) | 開封通知先ずれ |
| D2506 | Return-Receipt-To のプラス宛名値 (受領通知先記録のドメイン側孤立プラス異形) | 受領通知先ずれ |
| D2507 | X-Confirm-Reading-To のプラス宛名値 (閲覧確認先記録のドメイン側孤立プラス異形) | 閲覧確認先ずれ |
| D2508 | Resent-Reply-To のプラス宛名値 (再送返信口記録のドメイン側孤立プラス異形) | 再送返信口ずれ |
| D2509 | Apparently-Resent-* 系のプラス宛名値 (再送残渣記録のドメイン側孤立プラス異形) | 再送残渣ずれ |
| D2510 | X-Original-Rcpt-To 系のプラス宛名値 (元受取人記録のドメイン側孤立プラス異形) | 元受取人ずれ |
| D2511 | Envelope-To/X-Envelope-To 系のイコール宛名値 (封書宛先記録のドメイン側孤立イコール異形) | 封書宛先ずれ |
| D2512 | Delivered-To のイコール宛名値 (配達履歴記録のドメイン側孤立イコール異形) | 配達履歴ずれ |
| D2513 | X-Envelope-From/X-MailFrom 等のイコール宛名値 (封書差出人記録のドメイン側孤立イコール異形) | 封書差出人ずれ |
| D2514 | Errors-To のイコール宛名値 (返送先記録のドメイン側孤立イコール異形) | 返送先ずれ |
| D2515 | Apparently-To/X-Apparently-To 系のイコール宛名値 (見せ宛記録のドメイン側孤立イコール異形) | 見せ宛ずれ |
| D2516 | Apparently-From/Apparently-Sender 系のイコール宛名値 (表差出人記録のドメイン側孤立イコール異形) | 表差出人ずれ |
| D2517 | X-Original-To のイコール宛名値 (元宛先記録のドメイン側孤立イコール異形) | 元宛先ずれ |
| D2518 | X-Original-From のイコール宛名値 (元差出人記録のドメイン側孤立イコール異形) | 元差出人ずれ |
| D2559 | Envelope-To/X-Envelope-To 系の縦線宛名値 (封書宛先記録のドメイン側孤立縦線異形) | 封書宛先ずれ |
| D2560 | Delivered-To の縦線宛名値 (配達履歴記録のドメイン側孤立縦線異形) | 配達履歴ずれ |
| D2561 | X-Envelope-From/X-MailFrom 等の縦線宛名値 (封書差出人記録のドメイン側孤立縦線異形) | 封書差出人ずれ |
| D2562 | Errors-To の縦線宛名値 (返送先記録のドメイン側孤立縦線異形) | 返送先ずれ |
| D2519 | X-Original-Cc のイコール宛名値 (元副宛記録のドメイン側孤立イコール異形) | 元副宛ずれ |
| D2520 | X-Original-Reply-To のイコール宛名値 (元返信口記録のドメイン側孤立イコール異形) | 元返信口ずれ |
| D2521 | Disposition-Notification-To のイコール宛名値 (開封通知先記録のドメイン側孤立イコール異形) | 開封通知先ずれ |
| D2522 | Return-Receipt-To のイコール宛名値 (受領通知先記録のドメイン側孤立イコール異形) | 受領通知先ずれ |
| D2555 | X-Confirm-Reading-To のアンパサンド宛名値 (閲覧確認先記録のドメイン側孤立アンパサンド異形) | 閲覧確認先ずれ |
| D2556 | Resent-Reply-To のアンパサンド宛名値 (再送返信口記録のドメイン側孤立アンパサンド異形) | 再送返信口ずれ |
| D2557 | Apparently-Resent-* 系のアンパサンド宛名値 (再送残渣記録のドメイン側孤立アンパサンド異形) | 再送残渣ずれ |
| D2558 | X-Original-Rcpt-To 系のアンパサンド宛名値 (元受取人記録のドメイン側孤立アンパサンド異形) | 元受取人ずれ |
| D2523 | X-Confirm-Reading-To のイコール宛名値 (閲覧確認先記録のドメイン側孤立イコール異形) | 閲覧確認先ずれ |
| D2524 | Resent-Reply-To のイコール宛名値 (再送返信口記録のドメイン側孤立イコール異形) | 再送返信口ずれ |
| D2525 | Apparently-Resent-* 系のイコール宛名値 (再送残渣記録のドメイン側孤立イコール異形) | 再送残渣ずれ |
| D2526 | X-Original-Rcpt-To 系のイコール宛名値 (元受取人記録のドメイン側孤立イコール異形) | 元受取人ずれ |
| D2547 | Apparently-To/X-Apparently-To 系のアンパサンド宛名値 (見せ宛記録のドメイン側孤立アンパサンド異形) | 見せ宛ずれ |
| D2548 | Apparently-From/Apparently-Sender 系のアンパサンド宛名値 (表差出人記録のドメイン側孤立アンパサンド異形) | 表差出人ずれ |
| D2549 | X-Original-To のアンパサンド宛名値 (元宛先記録のドメイン側孤立アンパサンド異形) | 元宛先ずれ |
| D2550 | X-Original-From のアンパサンド宛名値 (元差出人記録のドメイン側孤立アンパサンド異形) | 元差出人ずれ |
| D2535 | X-Original-Cc の開き波括弧宛名値 (元副宛記録のドメイン側孤立開き波括弧異形) | 元副宛ずれ |
| D2536 | X-Original-Reply-To の開き波括弧宛名値 (元返信口記録のドメイン側孤立開き波括弧異形) | 元返信口ずれ |
| D2537 | Disposition-Notification-To の開き波括弧宛名値 (開封通知先記録のドメイン側孤立開き波括弧異形) | 開封通知先ずれ |
| D2538 | Return-Receipt-To の開き波括弧宛名値 (受領通知先記録のドメイン側孤立開き波括弧異形) | 受領通知先ずれ |
| D2531 | Apparently-To/X-Apparently-To 系の開き波括弧宛名値 (見せ宛記録のドメイン側孤立開き波括弧異形) | 見せ宛ずれ |
| D2532 | Apparently-From/Apparently-Sender 系の開き波括弧宛名値 (表差出人記録のドメイン側孤立開き波括弧異形) | 表差出人ずれ |
| D2533 | X-Original-To の開き波括弧宛名値 (元宛先記録のドメイン側孤立開き波括弧異形) | 元宛先ずれ |
| D2534 | X-Original-From の開き波括弧宛名値 (元差出人記録のドメイン側孤立開き波括弧異形) | 元差出人ずれ |
| D2531 | Apparently-To/X-Apparently-To 系の開き波括弧宛名値 (見せ宛記録のドメイン側孤立開き波括弧異形) | 見せ宛ずれ |
| D2532 | Apparently-From/Apparently-Sender 系の開き波括弧宛名値 (表差出人記録のドメイン側孤立開き波括弧異形) | 表差出人ずれ |
| D2533 | X-Original-To の開き波括弧宛名値 (元宛先記録のドメイン側孤立開き波括弧異形) | 元宛先ずれ |
| D2534 | X-Original-From の開き波括弧宛名値 (元差出人記録のドメイン側孤立開き波括弧異形) | 元差出人ずれ |
| D2527 | Envelope-To/X-Envelope-To 系の開き波括弧宛名値 (封書宛先記録のドメイン側孤立開き波括弧異形) | 封書宛先ずれ |
| D2528 | Delivered-To の開き波括弧宛名値 (配達履歴記録のドメイン側孤立開き波括弧異形) | 配達履歴ずれ |
| D2529 | X-Envelope-From/X-MailFrom 等の開き波括弧宛名値 (封書差出人記録のドメイン側孤立開き波括弧異形) | 封書差出人ずれ |
| D2530 | Errors-To の開き波括弧宛名値 (返送先記録のドメイン側孤立開き波括弧異形) | 返送先ずれ |
| D2551 | X-Original-Cc のアンパサンド宛名値 (元副宛記録のドメイン側孤立アンパサンド異形) | 元副宛ずれ |
| D2552 | X-Original-Reply-To のアンパサンド宛名値 (元返信口記録のドメイン側孤立アンパサンド異形) | 元返信口ずれ |
| D2553 | Disposition-Notification-To のアンパサンド宛名値 (開封通知先記録のドメイン側孤立アンパサンド異形) | 開封通知先ずれ |
| D2554 | Return-Receipt-To のアンパサンド宛名値 (受領通知先記録のドメイン側孤立アンパサンド異形) | 受領通知先ずれ |
| D2543 | Envelope-To/X-Envelope-To 系のアンパサンド宛名値 (封書宛先記録のドメイン側孤立アンパサンド異形) | 封書宛先ずれ |
| D2544 | Delivered-To のアンパサンド宛名値 (配達履歴記録のドメイン側孤立アンパサンド異形) | 配達履歴ずれ |
| D2545 | X-Envelope-From/X-MailFrom 等のアンパサンド宛名値 (封書差出人記録のドメイン側孤立アンパサンド異形) | 封書差出人ずれ |
| D2546 | Errors-To のアンパサンド宛名値 (返送先記録のドメイン側孤立アンパサンド異形) | 返送先ずれ |
| D2539 | X-Confirm-Reading-To の開き波括弧宛名値 (閲覧確認先記録のドメイン側孤立開き波括弧異形) | 閲覧確認先ずれ |
| D2540 | Resent-Reply-To の開き波括弧宛名値 (再送返信口記録のドメイン側孤立開き波括弧異形) | 再送返信口ずれ |
| D2541 | Apparently-Resent-* 系の開き波括弧宛名値 (再送残渣記録のドメイン側孤立開き波括弧異形) | 再送残渣ずれ |
| D2542 | X-Original-Rcpt-To 系の開き波括弧宛名値 (元受取人記録のドメイン側孤立開き波括弧異形) | 元受取人ずれ |
| D2563 | Apparently-To/X-Apparently-To 系の縦線宛名値 (見せ宛記録のドメイン側孤立縦線異形) | 見せ宛ずれ |
| D2564 | Apparently-From/Apparently-Sender 系の縦線宛名値 (表差出人記録のドメイン側孤立縦線異形) | 表差出人ずれ |
| D2565 | X-Original-To の縦線宛名値 (元宛先記録のドメイン側孤立縦線異形) | 元宛先ずれ |
| D2566 | X-Original-From の縦線宛名値 (元差出人記録のドメイン側孤立縦線異形) | 元差出人ずれ |
| D2571 | X-Confirm-Reading-To の縦線宛名値 (閲覧確認先記録のドメイン側孤立縦線異形) | 閲覧確認先ずれ |
| D2572 | Resent-Reply-To の縦線宛名値 (再送返信口記録のドメイン側孤立縦線異形) | 再送返信口ずれ |
| D2573 | Apparently-Resent-* 系の縦線宛名値 (再送残渣記録のドメイン側孤立縦線異形) | 再送残渣ずれ |
| D2574 | X-Original-Rcpt-To 系の縦線宛名値 (元受取人記録のドメイン側孤立縦線異形) | 元受取人ずれ |
| D2575 | Envelope-To/X-Envelope-To 系の波線宛名値 (封書宛先記録のドメイン側孤立波線異形) | 封書宛先ずれ |
| D2576 | Delivered-To の波線宛名値 (配達履歴記録のドメイン側孤立波線異形) | 配達履歴ずれ |
| D2577 | X-Envelope-From/X-MailFrom 等の波線宛名値 (封書差出人記録のドメイン側孤立波線異形) | 封書差出人ずれ |
| D2578 | Errors-To の波線宛名値 (返送先記録のドメイン側孤立波線異形) | 返送先ずれ |
| D2567 | X-Original-Cc の縦線宛名値 (元副宛記録のドメイン側孤立縦線異形) | 元副宛ずれ |
| D2568 | X-Original-Reply-To の縦線宛名値 (元返信口記録のドメイン側孤立縦線異形) | 元返信口ずれ |
| D2569 | Disposition-Notification-To の縦線宛名値 (開封通知先記録のドメイン側孤立縦線異形) | 開封通知先ずれ |
| D2570 | Return-Receipt-To の縦線宛名値 (受領通知先記録のドメイン側孤立縦線異形) | 受領先ずれ |
| D2579 | Apparently-To/X-Apparently-To 系の波線宛名値 (見せ宛記録のドメイン側孤立波線異形) | 見せ宛ずれ |
| D2580 | Apparently-From/Apparently-Sender 系の波線宛名値 (表差出人記録のドメイン側孤立波線異形) | 表差出人ずれ |
| D2581 | X-Original-To の波線宛名値 (元宛先記録のドメイン側孤立波線異形) | 元宛先ずれ |
| D2582 | X-Original-From の波線宛名値 (元差出人記録のドメイン側孤立波線異形) | 元差出人ずれ |
| D2603 | X-Confirm-Reading-To のハット宛名値 (閲覧確認先記録のドメイン側孤立ハット異形) | 閲覧確認先ずれ |
| D2604 | Resent-Reply-To のハット宛名値 (再送返信口記録のドメイン側孤立ハット異形) | 再送返信口ずれ |
| D2605 | Apparently-Resent-* 系のハット宛名値 (再送残渣記録のドメイン側孤立ハット異形) | 再送宛ずれ |
| D2606 | X-Original-Rcpt-To 系のハット宛名値 (元受取人記録のドメイン側孤立ハット異形) | 元受取人ずれ |
| D2687 | Envelope-To/X-Envelope-To 系の低線宛名値 (封書宛先記録のドメイン側孤立低線異形) | 封書宛先ずれ |
| D2688 | Delivered-To の低線宛名値 (配達履歴記録のドメイン側孤立低線異形) | 配達履歴ずれ |
| D2689 | X-Envelope-From/X-MailFrom 等の低線宛名値 (封書差出人記録のドメイン側孤立低線異形) | 差出人履歴ずれ |
| D2690 | Errors-To の低線宛名値 (返送先記録のドメイン側孤立低線異形) | 返送先ずれ |
| D2583 | X-Original-Cc の波線宛名値 (元副宛記録のドメイン側孤立波線異形) | 元副宛ずれ |
| D2584 | X-Original-Reply-To の波線宛名値 (元返信口記録のドメイン側孤立波線異形) | 元返信口ずれ |
| D2585 | Disposition-Notification-To の波線宛名値 (開封通知先記録のドメイン側孤立波線異形) | 開封先ずれ |
| D2586 | Return-Receipt-To の波線宛名値 (受領通知先記録のドメイン側孤立波線異形) | 受領先ずれ |
| D2587 | X-Confirm-Reading-To の波線宛名値 (閲覧確認先記録のドメイン側孤立波線異形) | 閲覧確認先ずれ |
| D2588 | Resent-Reply-To の波線宛名値 (再送返信口記録のドメイン側孤立波線異形) | 再送返信口ずれ |
| D2589 | Apparently-Resent-* 系の波線宛名値 (再送残渣記録のドメイン側孤立波線異形) | 再送宛ずれ |
| D2590 | X-Original-Rcpt-To 系の波線宛名値 (元受取人記録のドメイン側孤立波線異形) | 元受取人ずれ |
| D2591 | Envelope-To/X-Envelope-To 系のハット宛名値 (封書宛先記録のドメイン側孤立ハット異形) | 封書宛先ずれ |
| D2592 | Delivered-To のハット宛名値 (配達履歴記録のドメイン側孤立ハット異形) | 配達履歴ずれ |
| D2593 | X-Envelope-From/X-MailFrom 等のハット宛名値 (封書差出人記録のドメイン側孤立ハット異形) | 差出人履歴ずれ |
| D2594 | Errors-To のハット宛名値 (返送先記録のドメイン側孤立ハット異形) | 返送先ずれ |
| D2595 | Apparently-To/X-Apparently-To 系のハット宛名値 (見せ宛記録のドメイン側孤立ハット異形) | 見せ宛ずれ |
| D2596 | Apparently-From/Apparently-Sender 系のハット宛名値 (表差出人記録のドメイン側孤立ハット異形) | 表差出人ずれ |
| D2597 | X-Original-To のハット宛名値 (元宛先記録のドメイン側孤立ハット異形) | 元宛先ずれ |
| D2598 | X-Original-From のハット宛名値 (元差出人記録のドメイン側孤立ハット異形) | 元差出人ずれ |
| D2599 | X-Original-Cc のハット宛名値 (元副宛記録のドメイン側孤立ハット異形) | 元副宛ずれ |
| D2600 | X-Original-Reply-To のハット宛名値 (元返信口記録のドメイン側孤立ハット異形) | 元返信口ずれ |
| D2601 | Disposition-Notification-To のハット宛名値 (開封通知先記録のドメイン側孤立ハット異形) | 開封通知先ずれ |
| D2602 | Return-Receipt-To のハット宛名値 (受領通知先記録のドメイン側孤立ハット異形) | 受領先ずれ |
| D2607 | Envelope-To/X-Envelope-To 系の井桁宛名値 (封書宛先記録のドメイン側孤立井桁異形) | 封書宛先ずれ |
| D2608 | Delivered-To の井桁宛名値 (配達履歴記録のドメイン側孤立井桁異形) | 配達履歴ずれ |
| D2609 | X-Envelope-From/X-MailFrom 等の井桁宛名値 (封書差出人記録のドメイン側孤立井桁異形) | 差出人履歴ずれ |
| D2610 | Errors-To の井桁宛名値 (返送先記録のドメイン側孤立井桁異形) | 返送先ずれ |
| D2611 | Apparently-To/X-Apparently-To 系の井桁宛名値 (見せ宛記録のドメイン側孤立井桁異形) | 見せ宛ずれ |
| D2612 | Apparently-From/Apparently-Sender 系の井桁宛名値 (表差出人記録のドメイン側孤立井桁異形) | 表差出人ずれ |
| D2613 | X-Original-To の井桁宛名値 (元宛先記録のドメイン側孤立井桁異形) | 元宛先ずれ |
| D2614 | X-Original-From の井桁宛名値 (元差出人記録のドメイン側孤立井桁異形) | 元差出人ずれ |
| D2615 | X-Original-Cc の井桁宛名値 (元副宛記録のドメイン側孤立井桁異形) | 元副宛ずれ |
| D2616 | X-Original-Reply-To の井桁宛名値 (元返信口記録のドメイン側孤立井桁異形) | 元返信口ずれ |
| D2617 | Disposition-Notification-To の井桁宛名値 (開封通知先記録のドメイン側孤立井桁異形) | 開封通知先ずれ |
| D2618 | Return-Receipt-To の井桁宛名値 (受領通知先記録のドメイン側孤立井桁異形) | 受領通知先ずれ |
| D2619 | X-Confirm-Reading-To の井桁宛名値 (閲覧確認先記録のドメイン側孤立井桁異形) | 閲覧確認先ずれ |
| D2620 | Resent-Reply-To の井桁宛名値 (再送返信口記録のドメイン側孤立井桁異形) | 再送返信口ずれ |
| D2621 | Apparently-Resent-* 系の井桁宛名値 (再送残渣記録のドメイン側孤立井桁異形) | 再送宛ずれ |
| D2622 | X-Original-Rcpt-To 系の井桁宛名値 (元受取人記録のドメイン側孤立井桁異形) | 元受取人ずれ |
| D2623 | Envelope-To/X-Envelope-To 系のドル符宛名値 (封書宛先記録のドメイン側孤立ドル符異形) | 封書宛先ずれ |
| D2624 | Delivered-To のドル符宛名値 (配達履歴記録のドメイン側孤立ドル符異形) | 配達履歴ずれ |
| D2625 | X-Envelope-From/X-MailFrom 等のドル符宛名値 (封書差出人記録のドメイン側孤立ドル符異形) | 差出人履歴ずれ |
| D2626 | Errors-To のドル符宛名値 (返送先記録のドメイン側孤立ドル符異形) | 返送先ずれ |
| D2627 | Apparently-To/X-Apparently-To 系のドル符宛名値 (見せ宛記録のドメイン側孤立ドル符異形) | 見せ宛ずれ |
| D2628 | Apparently-From/Apparently-Sender 系のドル符宛名値 (表差出人記録のドメイン側孤立ドル符異形) | 表差出人ずれ |
| D2629 | X-Original-To のドル符宛名値 (元宛先記録のドメイン側孤立ドル符異形) | 元宛先ずれ |
| D2630 | X-Original-From のドル符宛名値 (元差出人記録のドメイン側孤立ドル符異形) | 元差出人ずれ |
| D2631 | X-Original-Cc のドル符宛名値 (元副宛記録のドメイン側孤立ドル符異形) | 元副宛ずれ |
| D2632 | X-Original-Reply-To のドル符宛名値 (元返信口記録のドメイン側孤立ドル符異形) | 元返信口ずれ |
| D2633 | Disposition-Notification-To のドル符宛名値 (開封通知先記録のドメイン側孤立ドル符異形) | 開封通知先ずれ |
| D2634 | Return-Receipt-To のドル符宛名値 (受領通知先記録のドメイン側孤立ドル符異形) | 受領通知先ずれ |
| D2635 | X-Confirm-Reading-To のドル符宛名値 (閲覧確認先記録のドメイン側孤立ドル符異形) | 閲覧確認先ずれ |
| D2636 | Resent-Reply-To のドル符宛名値 (再送返信口記録のドメイン側孤立ドル符異形) | 再送返信口ずれ |
| D2637 | Apparently-Resent-* のドル符宛名値 (再送残渣記録のドメイン側孤立ドル符異形) | 再送残渣ずれ |
| D2638 | X-Original-Rcpt-To のドル符宛名値 (元受取人記録のドメイン側孤立ドル符異形) | 元受取人ずれ |
| D2639 | Envelope-To/X-Envelope-To 系の星宛名値 (封書宛先記録のドメイン側孤立星異形) | 封書宛先ずれ |
| D2640 | Delivered-To の星宛名値 (配達履歴記録のドメイン側孤立星異形) | 配達履歴ずれ |
| D2641 | X-Envelope-From/X-MailFrom 等の星宛名値 (封書差出人記録のドメイン側孤立星異形) | 封書差出人ずれ |
| D2642 | Errors-To の星宛名値 (返送先記録のドメイン側孤立星異形) | 返送先ずれ |
| D2643 | Apparently-To/X-Apparently-To 系の星宛名値 (見せ宛記録のドメイン側孤立星異形) | 見せ宛ずれ |
| D2644 | Apparently-From/Apparently-Sender 系の星宛名値 (表差出人記録のドメイン側孤立星異形) | 表差出人ずれ |
| D2645 | X-Original-To の星宛名値 (元宛先記録のドメイン側孤立星異形) | 元宛先ずれ |
| D2646 | X-Original-From の星宛名値 (元差出人記録のドメイン側孤立星異形) | 元差出人ずれ |
| D2647 | X-Original-Cc の星宛名値 (元副宛記録のドメイン側孤立星異形) | 元副宛ずれ |
| D2648 | X-Original-Reply-To の星宛名値 (元返信口記録のドメイン側孤立星異形) | 元返信口ずれ |
| D2649 | Disposition-Notification-To の星宛名値 (開封通知先記録のドメイン側孤立星異形) | 開封通知先ずれ |
| D2650 | Return-Receipt-To の星宛名値 (受領通知先記録のドメイン側孤立星異形) | 受領通知先ずれ |
| D2651 | X-Confirm-Reading-To の星宛名値 (閲覧確認先記録のドメイン側孤立星異形) | 閲覧確認先ずれ |
| D2652 | Resent-Reply-To の星宛名値 (再送返信口記録のドメイン側孤立星異形) | 再送返信口ずれ |
| D2653 | Apparently-Resent-* の星宛名値 (再送残渣記録のドメイン側孤立星異形) | 再送残渣ずれ |
| D2654 | X-Original-Rcpt-To の星宛名値 (元受取人記録のドメイン側孤立星異形) | 元受取人ずれ |
| D2655 | Envelope-To/X-Envelope-To の斜線宛名値 (封書宛先記録のドメイン側孤立斜線異形) | 封書宛先ずれ |
| D2656 | Delivered-To の斜線宛名値 (配達履歴記録のドメイン側孤立斜線異形) | 配達履歴ずれ |
| D2657 | X-Envelope-From/X-MailFrom 等の斜線宛名値 (封書差出人記録のドメイン側孤立斜線異形) | 封書差出人ずれ |
| D2658 | Errors-To の斜線宛名値 (返送先記録のドメイン側孤立斜線異形) | 返送先ずれ |
| D2659 | Apparently-To/X-Apparently-To の斜線宛名値 (見せ宛記録のドメイン側孤立斜線異形) | 見せ宛ずれ |
| D2660 | Apparently-From/Apparently-Sender の斜線宛名値 (表差出人記録のドメイン側孤立斜線異形) | 表差出人ずれ |
| D2661 | X-Original-To の斜線宛名値 (元宛先記録のドメイン側孤立斜線異形) | 元宛先ずれ |
| D2662 | X-Original-From の斜線宛名値 (元差出人記録のドメイン側孤立斜線異形) | 元差出人ずれ |
| D2663 | X-Original-Cc の斜線宛名値 (元副宛記録のドメイン側孤立斜線異形) | 元副宛ずれ |
| D2664 | X-Original-Reply-To の斜線宛名値 (元返信口記録のドメイン側孤立斜線異形) | 元返信口ずれ |
| D2665 | Disposition-Notification-To の斜線宛名値 (開封通知先記録のドメイン側孤立斜線異形) | 開封通知先ずれ |
| D2666 | Return-Receipt-To の斜線宛名値 (受領通知先記録のドメイン側孤立斜線異形) | 受領通知先ずれ |
| D2667 | X-Confirm-Reading-To の斜線宛名値 (閲覧確認先記録のドメイン側孤立斜線異形) | 閲覧確認先ずれ |
| D2668 | Resent-Reply-To の斜線宛名値 (再送返信口記録のドメイン側孤立斜線異形) | 再送返信口ずれ |
| D2669 | Apparently-Resent-* の斜線宛名値 (再送残渣記録のドメイン側孤立斜線異形) | 再送残渣ずれ |
| D2670 | X-Original-Rcpt-To の斜線宛名値 (元受取人記録のドメイン側孤立斜線異形) | 元受取人ずれ |
| D2671 | Envelope-To/X-Envelope-To の反転符宛名値 (封書宛先記録のドメイン側孤立反転符異形) | 封書宛先ずれ |
| D2672 | Delivered-To の反転符宛名値 (配達履歴記録のドメイン側孤立反転符異形) | 配達履歴ずれ |
| D2673 | X-Envelope-From/X-MailFrom 等の反転符宛名値 (封書差出人記録のドメイン側孤立反転符異形) | 差出人履歴ずれ |
| D2674 | Errors-To の反転符宛名値 (返送先記録のドメイン側孤立反転符異形) | 返送先ずれ |
| D2675 | Apparently-To/X-Apparently-To の反転符宛名値 (見せ宛記録のドメイン側孤立反転符異形) | 見せ宛ずれ |
| D2676 | Apparently-From/Apparently-Sender の反転符宛名値 (表差出人記録のドメイン側孤立反転符異形) | 表差出人ずれ |
| D2677 | X-Original-To の反転符宛名値 (元宛先記録のドメイン側孤立反転符異形) | 元宛先ずれ |
| D2678 | X-Original-From の反転符宛名値 (元差出人記録のドメイン側孤立反転符異形) | 元差出人ずれ |
| D2679 | X-Original-Cc の反転符宛名値 (元副宛記録のドメイン側孤立反転符異形) | 元副宛ずれ |
| D2680 | X-Original-Reply-To の反転符宛名値 (元返信口記録のドメイン側孤立反転符異形) | 元返信口ずれ |
| D2681 | Disposition-Notification-To の反転符宛名値 (開封通知先記録のドメイン側孤立反転符異形) | 開封通知先ずれ |
| D2682 | Return-Receipt-To の反転符宛名値 (受領通知先記録のドメイン側孤立反転符異形) | 受領通知先ずれ |
| D2683 | X-Confirm-Reading-To の反転符宛名値 (閲覧確認先記録のドメイン側孤立反転符異形) | 閲覧先ずれ |
| D2684 | Resent-Reply-To の反転符宛名値 (再送返信口記録のドメイン側孤立反転符異形) | 再送返信口ずれ |
| D2685 | Apparently-Resent-* 系の反転符宛名値 (再送残渣記録のドメイン側孤立反転符異形) | 再送宛ずれ |
| D2686 | X-Original-Rcpt-To 系の反転符宛名値 (元受取人記録のドメイン側孤立反転符異形) | 元受取人ずれ |
| D2691 | Apparently-To/X-Apparently-To 系の低線宛名値 (見せ宛記録のドメイン側孤立低線異形) | 見せ宛ずれ |
| D2692 | Apparently-From/Apparently-Sender 系の低線宛名値 (表差出人記録のドメイン側孤立低線異形) | 表差出人ずれ |
| D2693 | X-Original-To の低線宛名値 (元宛先記録のドメイン側孤立低線異形) | 元宛先ずれ |
| D2694 | X-Original-From の低線宛名値 (元差出人記録のドメイン側孤立低線異形) | 元差出人ずれ |
| D2695 | X-Original-Cc の低線宛名値 (元副宛記録のドメイン側孤立低線異形) | 元副宛ずれ |
| D2696 | X-Original-Reply-To の低線宛名値 (元返信口記録のドメイン側孤立低線異形) | 元返信口ずれ |
| D2697 | Disposition-Notification-To の低線宛名値 (開封通知先記録のドメイン側孤立低線異形) | 開封通知先ずれ |
| D2698 | Return-Receipt-To の低線宛名値 (受領通知先記録のドメイン側孤立低線異形) | 受領通知先ずれ |
| D2699 | X-Confirm-Reading-To の低線宛名値 (閲覧確認先記録のドメイン側孤立低線異形) | 閲覧確認先ずれ |
| D2700 | Resent-Reply-To の低線宛名値 (再送返信口記録のドメイン側孤立低線異形) | 再送返信口ずれ |
| D2701 | Apparently-Resent-* 系の低線宛名値 (再送残渣記録のドメイン側孤立低線異形) | 再送宛ずれ |
| D2702 | X-Original-Rcpt-To 系の低線宛名値 (元受取人記録のドメイン側孤立低線異形) | 元受取人ずれ |
| D2735 | Envelope-To/X-Envelope-To 系のローカル部斜線宛名値 (封書宛先記録のローカル部斜線異形) | 封書宛先ずれ |
| D2736 | Delivered-To のローカル部斜線宛名値 (配達履歴記録のローカル部斜線異形) | 配達履歴ずれ |
| D2737 | X-Envelope-From/X-MailFrom 等のローカル部斜線宛名値 (封書差出人記録のローカル部斜線異形) | 封書差出人ずれ |
| D2738 | Errors-To のローカル部斜線宛名値 (返送先記録のローカル部斜線異形) | 返送先ずれ |
| D2739 | Apparently-To/X-Apparently-To 系のローカル部斜線宛名値 (見せ宛記録のローカル部斜線異形) | 見せ宛ずれ |
| D2740 | Apparently-From/Apparently-Sender 系のローカル部斜線宛名値 (表差出人記録のローカル部斜線異形) | 表差出人ずれ |
| D2741 | X-Original-To のローカル部斜線宛名値 (元宛先記録のローカル部斜線異形) | 元宛先ずれ |
| D2742 | X-Original-From のローカル部斜線宛名値 (元差出人記録のローカル部斜線異形) | 元差出人ずれ |
| D2743 | X-Original-Cc のローカル部斜線宛名値 (元副宛記録のローカル部斜線異形) | 元副宛ずれ |
| D2744 | X-Original-Reply-To のローカル部斜線宛名値 (元返信口記録のローカル部斜線異形) | 元返信口ずれ |
| D2745 | Disposition-Notification-To のローカル部斜線宛名値 (開封通知先記録のローカル部斜線異形) | 開封通知先ずれ |
| D2746 | Return-Receipt-To のローカル部斜線宛名値 (受領通知先記録のローカル部斜線異形) | 受領通知先ずれ |
| D2747 | X-Confirm-Reading-To のローカル部斜線宛名値 (閲覧確認先記録のローカル部斜線異形) | 閲覧確認先ずれ |
| D2748 | Resent-Reply-To のローカル部斜線宛名値 (再送返信口記録のローカル部斜線異形) | 再送返信口ずれ |
| D2749 | Apparently-Resent-* 系のローカル部斜線宛名値 (再送残渣記録のローカル部斜線異形) | 再送残渣ずれ |
| D2750 | X-Original-Rcpt-To 系のローカル部斜線宛名値 (元受取人記録のローカル部斜線異形) | 元受取人ずれ |
| D2767 | X-Envelope-To のローカル部星宛名値 (封書宛先記録のローカル部星異形 — Envelope-To 本命は addr_star_local で網羅済み) | 封書宛先ずれ |
| D2768 | X-Envelope-From/X-MailFrom/X-Mail-From のローカル部星宛名値 (封書差出人記録のローカル部星異形) | 封書差出人ずれ |
| D2769 | Errors-To のローカル部星宛名値 (返送先記録のローカル部星異形) | 返送先ずれ |
| D2770 | Apparently-To/X-Apparently-To 系のローカル部星宛名値 (見せ宛記録のローカル部星異形) | 見せ宛ずれ |
| D2771 | Apparently-From/Apparently-Sender 系のローカル部星宛名値 (表差出人記録のローカル部星異形) | 表差出人ずれ |
| D2772 | X-Original-To のローカル部星宛名値 (元宛先記録のローカル部星異形) | 元宛先ずれ |
| D2773 | X-Original-From のローカル部星宛名値 (元差出人記録のローカル部星異形) | 元差出人ずれ |
| D2774 | X-Original-Cc 系のローカル部星宛名値 (元副宛記録のローカル部星異形) | 元副宛ずれ |
| D2775 | X-Original-Reply-To のローカル部星宛名値 (元返信口記録のローカル部星異形) | 元返信口ずれ |
| D2776 | Disposition-Notification-To のローカル部星宛名値 (開封通知先記録のローカル部星異形) | 開封通知先ずれ |
| D2777 | Return-Receipt-To のローカル部星宛名値 (受領通知先記録のローカル部星異形) | 受領通知先ずれ |
| D2778 | X-Confirm-Reading-To のローカル部星宛名値 (閲覧確認先記録のローカル部星異形) | 閲覧確認先ずれ |
| D2779 | Resent-Reply-To のローカル部星宛名値 (再送返信口記録のローカル部星異形) | 再送返信口ずれ |
| D2780 | Apparently-Resent-* 系のローカル部星宛名値 (再送残渣記録のローカル部星異形) | 再送残渣ずれ |
| D2781 | X-Original-Rcpt-To 系のローカル部星宛名値 (元受取人記録のローカル部星異形) | 元受取人ずれ |
| D2782 | X-Envelope-To のローカル部井桁宛名値 (封書宛先記録のローカル部井桁異形) | 封書宛先ずれ |
| D2783 | X-Envelope-From/X-MailFrom 等のローカル部井桁宛名値 (封書差出人記録のローカル部井桁異形) | 封書差出人ずれ |
| D2784 | Errors-To のローカル部井桁宛名値 (返送先記録のローカル部井桁異形) | 返送先ずれ |
| D2830 | Apparently-To:`/`X-Apparently-To:` 系 のローカル部ドル符宛名値 (見せ宛記録のドル符異形) | 見せ宛ずれ |
| D2831 | Apparently-From:`/`Apparently-Sender:` 系 のローカル部ドル符宛名値 (表差出人記録のドル符異形) | 表差出人ずれ |
| D2832 | X-Original-To: のローカル部ドル符宛名値 (元宛先記録のドル符異形) | 元宛先ずれ |
| D2833 | X-Original-From: のローカル部ドル符宛名値 (元差出人記録のドル符異形) | 元差出人ずれ |
| D2842 | アドレス欄・配達記録欄のローカル部鉤括弧宛名値 (宛名のローカル部鉤括弧異形) | 宛名ずれ |
| D2843 | X-Envelope-To: のローカル部鉤括弧宛名値 (封書宛先記録のローカル部鉤括弧異形) | 封書宛先ずれ |
| D2844 | X-Envelope-From/X-MailFrom 等のローカル部鉤括弧宛名値 (封書差出人記録のローカル部鉤括弧異形) | 封書差出人ずれ |
| D2845 | Errors-To のローカル部鉤括弧宛名値 (返送先記録のローカル部鉤括弧異形) | 返送先ずれ |
| D2794 | Apparently-To/X-Apparently-To 系のローカル部井桁宛名値 (見せ宛記録のローカル部井桁異形) | 見せ宛ずれ |
| D2795 | Apparently-From/Apparently-Sender 系のローカル部井桁宛名値 (表差出人記録のローカル部井桁異形) | 表差出人ずれ |
| D2796 | X-Original-To のローカル部井桁宛名値 (元宛先記録のローカル部井桁異形) | 元宛先ずれ |
| D2797 | X-Original-From のローカル部井桁宛名値 (元差出人記録のローカル部井桁異形) | 元差出人ずれ |
| D2834 | X-Original-Cc 系のローカル部ドル符宛名値 (元副宛記録のローカル部ドル符異形) | 元副宛ずれ |
| D2835 | X-Original-Reply-To のローカル部ドル符宛名値 (元返信口記録のローカル部ドル符異形) | 元返信口ずれ |
| D2836 | Disposition-Notification-To のローカル部ドル符宛名値 (開封通知先記録のローカル部ドル符異形) | 開封通知先ずれ |
| D2837 | Return-Receipt-To のローカル部ドル符宛名値 (受領通知先記録のローカル部ドル符異形) | 受領通知先ずれ |
| D2802 | X-Confirm-Reading-To: のローカル部井桁宛名値 (閲覧確認先記録の井桁異形) | 閲覧確認先ずれ |
| D2803 | Resent-Reply-To: のローカル部井桁宛名値 (再送返信口記録の井桁異形) | 再送返信先ずれ |
| D2804 | Apparently-Resent-*:` 系 のローカル部井桁宛名値 (再送残渣記録の井桁異形) | 再送記録ずれ |
| D2805 | X-Original-Rcpt-To:` 系 のローカル部井桁宛名値 (元受取人記録の井桁異形) | 元受取人ずれ |
| D2818 | Apparently-To:`/`X-Apparently-To:` 系 のローカル部反転符宛名値 (見せ宛記録の反転符異形) | 見せ宛ずれ |
| D2819 | Apparently-From:`/`Apparently-Sender:` 系 のローカル部反転符宛名値 (表差出人記録の反転符異形) | 表差出人ずれ |
| D2820 | X-Original-To: のローカル部反転符宛名値 (元宛先記録の反転符異形) | 元宛先ずれ |
| D2821 | X-Original-From: のローカル部反転符宛名値 (元差出人記録の反転符異形) | 元差出人ずれ |
| D2826 | X-Confirm-Reading-To: のローカル部反転符宛名値 (閲覧確認先記録の反転符異形) | 閲覧確認先ずれ |
| D2827 | Resent-Reply-To: のローカル部反転符宛名値 (再送返信口記録の反転符異形) | 再送返信先ずれ |
| D2828 | Apparently-Resent-*:` 系 のローカル部反転符宛名値 (再送残渣記録の反転符異形) | 再送記録ずれ |
| D2829 | X-Original-Rcpt-To:` 系 のローカル部反転符宛名値 (元受取人記録の反転符異形) | 元受取人ずれ |
| D2838 | X-Confirm-Reading-To: のローカル部ドル符宛名値 (閲覧確認先記録のドル符異形) | 閲覧確認先ずれ |
| D2839 | Resent-Reply-To: のローカル部ドル符宛名値 (再送返信口記録のドル符異形) | 再送返信先ずれ |
| D2840 | Apparently-Resent-*:` 系 のローカル部ドル符宛名値 (再送残渣記録のドル符異形) | 再送記録ずれ |
| D2841 | X-Original-Rcpt-To:` 系 のローカル部ドル符宛名値 (元受取人記録のドル符異形) | 元受取人ずれ |
| D2810 | X-Original-Cc 系のローカル部ハット宛名値 (元副宛記録のローカル部ハット異形) | 元副宛ずれ |
| D2811 | X-Original-Reply-To のローカル部ハット宛名値 (元返信口記録のローカル部ハット異形) | 元返信口ずれ |
| D2812 | Disposition-Notification-To のローカル部ハット宛名値 (開封通知先記録のローカル部ハット異形) | 開封通知先ずれ |
| D2813 | Return-Receipt-To のローカル部ハット宛名値 (受領通知先記録のローカル部ハット異形) | 受領通知先ずれ |
| D2788 | X-Envelope-To のローカル部反転符宛名値 (封書宛先記録のローカル部反転符異形) | 封書宛先ずれ |
| D2789 | X-Envelope-From/X-MailFrom 等のローカル部反転符宛名値 (封書差出人記録のローカル部反転符異形) | 封書差出人ずれ |
| D2790 | Errors-To のローカル部反転符宛名値 (返送先記録のローカル部反転符異形) | 返送先ずれ |
| D2798 | X-Original-Cc 系のローカル部井桁宛名値 (元副宛記録のローカル部井桁異形) | 元副宛ずれ |
| D2799 | X-Original-Reply-To のローカル部井桁宛名値 (元返信口記録のローカル部井桁異形) | 元返信口ずれ |
| D2800 | Disposition-Notification-To のローカル部井桁宛名値 (開封通知先記録のローカル部井桁異形) | 開封通知先ずれ |
| D2801 | Return-Receipt-To のローカル部井桁宛名値 (受領通知先記録のローカル部井桁異形) | 受領通知先ずれ |
| D2785 | X-Envelope-To のローカル部ハット宛名値 (封書宛先記録のローカル部ハット異形) | 封書宛先ずれ |
| D2786 | X-Envelope-From/X-MailFrom 等のローカル部ハット宛名値 (封書差出人記録のローカル部ハット異形) | 封書差出人ずれ |
| D2787 | Errors-To のローカル部ハット宛名値 (返送先記録のローカル部ハット異形) | 返送先ずれ |
| D2822 | X-Original-Cc 系のローカル部反転符宛名値 (元副宛記録のローカル部反転符異形) | 元副宛ずれ |
| D2823 | X-Original-Reply-To のローカル部反転符宛名値 (元返信口記録のローカル部反転符異形) | 元返信口ずれ |
| D2824 | Disposition-Notification-To のローカル部反転符宛名値 (開封通知先記録のローカル部反転符異形) | 開封通知先ずれ |
| D2825 | Return-Receipt-To のローカル部反転符宛名値 (受領通知先記録のローカル部反転符異形) | 受領通知先ずれ |
| D2869 | X-Confirm-Reading-To: の未閉塞クオート宛名値 (閲覧確認先記録のクオート未閉塞異形) | 閲覧確認先ずれ |
| D2870 | Resent-Reply-To: の未閉塞クオート宛名値 (再送返信口記録のクオート未閉塞異形) | 再送返信口ずれ |
| D2871 | Apparently-Resent-*: 系の未閉塞クオート宛名値 (再送宛記録のクオート未閉塞異形) | 再送宛ずれ |
| D2872 | X-Original-Rcpt-To: 系の未閉塞クオート宛名値 (元受取人記録のクオート未閉塞異形) | 元受取人ずれ |
| D2806 | Apparently-To:`/`X-Apparently-To:` 系 のローカル部ハット宛名値 (見せ宛記録のハット異形) | 見せ宛ずれ |
| D2807 | Apparently-From:`/`Apparently-Sender:` 系 のローカル部ハット宛名値 (表差出人記録のハット異形) | 表差出人ずれ |
| D2808 | X-Original-To: のローカル部ハット宛名値 (元宛先記録のハット異形) | 元宛先ずれ |
| D2809 | X-Original-From: のローカル部ハット宛名値 (元差出人記録のハット異形) | 元差出人ずれ |
| D2791 | X-Envelope-To のローカル部ドル符宛名値 (封書宛先記録のローカル部ドル符異形) | 封書宛先ずれ |
| D2792 | X-Envelope-From/X-MailFrom 等のローカル部ドル符宛名値 (封書差出人記録のローカル部ドル符異形) | 封書差出人ずれ |
| D2793 | Errors-To のローカル部ドル符宛名値 (返送先記録のローカル部ドル符異形) | 返送先ずれ |
| D2814 | X-Confirm-Reading-To: のローカル部ハット宛名値 (閲覧確認先記録のハット異形) | 閲覧確認先ずれ |
| D2815 | Resent-Reply-To: のローカル部ハット宛名値 (再送返信口記録のハット異形) | 再送返信先ずれ |
| D2816 | Apparently-Resent-*:` 系 のローカル部ハット宛名値 (再送残渣記録のハット異形) | 再送記録ずれ |
| D2817 | X-Original-Rcpt-To:` 系 のローカル部ハット宛名値 (元受取人記録のハット異形) | 元受取人ずれ |
| D2858 | Envelope-To:/Delivered-To:/X-Envelope-To: 系の未閉塞クオート宛名値 (封書宛記録のクオート未閉塞異形) | 封書宛ずれ |
| D2859 | X-Envelope-From:/X-MailFrom:/X-Mail-From: 系の未閉塞クオート宛名値 (封書差出人記録のクオート未閉塞異形) | 封書差出人ずれ |
| D2860 | Errors-To: の未閉塞クオート宛名値 (返送先記録のクオート未閉塞異形) | 返送先ずれ |
| D2927 | X-MS-Has-Attach 系の yes/no 語彙外れ (添付標旗欄の値異形) | 経路ずれ |
| D2928 | X-MS-TNEF-Correlator 系の非base64値 (相関子欄の値異形) | 経路ずれ |
| D2929 | X-MS-Exchange 遅延欄の非時刻値 (遅延欄の値異形) | 経路ずれ |
| D2930 | X-Mailer/User-Agent 系の制御文字・非ascii (送信器欄の値異形) | 経路ずれ |
| D2987 | X-Spam-Report 系の非報告構造値 (迷惑報告欄の値異形) | 判定経緯ずれ |
| D2988 | X-Spam-Checker-Version: の版番号欠落値 (検査版欄の値異形) | 検査把握ずれ |
| D2989 | X-BeenThere: の非宛名値 (巡回跡欄の値異形) | 巡回特定ずれ |
| D2990 | X-No-Archive 系の語彙外値 (保存抑止欄の値異形) | 保存方針ずれ |
| D2983 | X-Originating-IP: の非 [IP] 値 (起源識別欄の値異形) | 発信特定ずれ |
| D2984 | X-Complaints/Report-Abuse 系の非宛名/URI値 (虐待窓口欄の値異形) | 通報先ずれ |
| D2985 | Auto-Submitted: の語彙外値 (自動応答欄の値異形) | 応答分類ずれ |
| D2986 | X-Authenticated-Sender 系の非宛名値 (認証送信人欄の値異形) | 送信認証ずれ |
| D2979 | Precedence 系の非単一トークン値 (優先順位欄の値異形) | 優先判定ずれ |
| D2980 | X-Loop: の非宛名値 (巡回欄の値異形) | 巡回防止ずれ |
| D2981 | UIDL 系の空白入り/非印字値 (一意識別欄の値異形) | 受信管理ずれ |
| D2982 | X-Received: の by/with/id 構造欠落 (副受信欄の値異形) | 経路把握ずれ |
| D2963 | List-Post 等の非 <URI> 値 (一覧操作欄の値異形) | 一覧処理ずれ |
| D2964 | List-Unsubscribe-Post: の非 One-Click 値 (解除投稿欄の値異形) | 解除処理ずれ |
| D2965 | Archived-At: の非 URI 値 (保管先欄の値異形) | 保管参照ずれ |
| D2966 | Injection-Info: の非 名=値 値 (注入情報欄の値異形) | 投稿記録ずれ |
| D2975 | Disposition-Notification-Options: の非 名=required|optional 値 (通知選択欄の値異形) | 通知要求ずれ |
| D2976 | VBR-Info: の非 名=値 値 (信託情報欄の値異形) | 信託照合ずれ |
| D2977 | Feedback-Type 系の語彙外値 (反応種別欄の値異形) | 報告種別ずれ |
| D2978 | Feedback-ID 系の非4要素値 (反応識別欄の値異形) | 報告照合ずれ |
| D2967 | X-Spam-Flag 系の非 YES/NO 値 (迷惑旗欄の値異形) | 迷惑判定ずれ |
| D2968 | X-Spam-Status: の非 Yes|No+score 値 (迷惑状態欄の値異形) | 迷惑判定ずれ |
| D2969 | X-Spam-Level: の非星値 (迷惑度欄の値異形) | 迷惑判定ずれ |
| D2970 | X-Spam-Score 系の非数値 (迷惑点欄の値異形) | 迷惑判定ずれ |
| D2943 | Newsgroups 欄の非群連接値 (値形異形) | 経路ずれ |
| D2944 | Path 欄の非 bang-path 値 (値形異形) | 経路ずれ |
| D2945 | Xref 欄の非参照番号値 (値形異形) | 既読ずれ |
| D2946 | Followup-To 欄の非群連接値 (値形異形) | 返信先ずれ |
| D2947 | Original-Recipient 欄の非 型;宛名 値 (値形異形) | 経路ずれ |
| D2948 | Final-Recipient 欄の非 型;宛名 値 (値形異形) | 経路ずれ |
| D2949 | Reporting-MTA 欄の非 型;名 値 (値形異形) | 報告経路ずれ |
| D2950 | MDN-Gateway 欄の非 型;名 値 (値形異形) | 通知経路ずれ |
| D2951 | Remote-MTA 欄の非 型;名 値 (値形異形) | 配達経路ずれ |
| D2952 | Status 欄の非三段数字値 (値形異形) | 不達区分ずれ |
| D2953 | Original-Envelope-Id 欄の非識別子値 (値形異形) | 封書同定ずれ |
| D2954 | Diagnostic-Code 欄の非 型;診断文 値 (値形異形) | 不達診断ずれ |
| D2955 | Original-Message-ID 欄の非 msgid 値 (値形異形) | 元メール同定ずれ |
| D2956 | Disposition 欄の非 方式/種別 値 (値形異形) | 開封扱いずれ |
| D2957 | Reporting-UA 欄の非 UA名 値 (値形異形) | 報告元ずれ |
| D2958 | Message-Context 欄の語彙外値 (値形異形) | 種別判定ずれ |
| D2939 | Content-MD5 欄の非24文字base64値 (値形異形) | 検証ずれ |
| D2940 | Content-Language 欄の非言語タグ値 (値形異形) | 言語ずれ |
| D2941 | Content-Digest 欄の非アルゴ=値 (値形異形) | 検証ずれ |
| D2942 | Content-Features 欄の非連接値 (値形異形) | 特徴ずれ |
| D2931 | アドレス欄表示名の制御文字・不可視文字 (表示名異形) | 送信者ずれ |
| D2932 | アドレス欄表示名の裸ドメイン形 (表示名異形) | 送信者ずれ |
| D2933 | アドレス欄表示名の非文字値 (表示名異形) | 送信者ずれ |
| D2934 | アドレス欄表示名の100文字超 (表示名異形) | 送信者ずれ |
| D2971 | Received-SPF 系の非判定語彙値 (素朴判定欄の値異形) | 送信域判定ずれ |
| D2972 | TLS-Required: の非 No 値 (暗号必須欄の値異形) | 暗号経路ずれ |
| D2973 | Require-Recipient-Valid-Since: の非 宛名;日時 値 (受取人時限欄の値異形) | 宛先検証ずれ |
| D2974 | BIMI-Location/Indicator: の非既定値 (印章欄の値異形) | 印章表示ずれ |
| D2959 | Control: の非 動詞 引数 値 (制御欄の値異形) | 制御処理ずれ |
| D2960 | Supersedes:/Also-Control: の非 msgid 値 (置換欄の値異形) | 記事同定ずれ |
| D2961 | Cancel-Lock:/Cancel-Key: の非 方式:データ 値 (解除錠欄の値異形) | 取消照合ずれ |
| D2962 | NNTP-Posting-Host: の非単一トークン値 (投稿機欄の値異形) | 投稿元ずれ |
| D2935 | アドレス欄表示名の生非ascii文字 (表示名異形) | 送信者ずれ |
| D2936 | アドレス欄表示名の構造文字に復号されるEW (表示名異形) | 送信者ずれ |
| D2937 | アドレス欄表示名の内側鉤括弧 (表示名異形) | 送信者ずれ |
| D2938 | アドレス欄表示名の空白のみ値 (表示名異形) | 送信者ずれ |
| D2899 | Subject: 欄の件名空欄異形 (値が空の件名ずれ) | 件名ずれ |
| D2900 | Subject: 欄の件名二重化異形 (複数件名の件名ずれ) | 件名ずれ |
| D2901 | Subject: 欄の深い返信連鎖異形 (三段以上の返信・転送接頭語) | 件名ずれ |
| D2902 | Subject: 欄のHTML混入異形 (タグ片・エンティティ含み) | 件名ずれ |
| D2903 | Subject: 欄の生非ASCII混入異形 (符号化されない非ASCII文字含み) | 件名ずれ |
| D2904 | Subject: 欄の誘導URL混入異形 (http://・https://・www. 含み) | 件名ずれ |
| D2905 | Subject: 欄の未閉塞括弧異形 (閉じない括弧含み) | 件名ずれ |
| D2906 | Subject: 欄の過長符号化語異形 (75バイト超のエンコードドワード) | 件名ずれ |
| D2907 | Authentication-Results:/Received-SPF: 系欄の認証失敗判定異形 | 認証ずれ |
| D2908 | Authentication-Results:/Received-SPF: 系欄の未規定判定値異形 | 認証ずれ |
| D2909 | ARC-Seal: 欄の合否値異形 (cv= が none/pass/fail 外) | 認証ずれ |
| D2910 | DKIM-Signature: 系欄の署名者欠落異形 (d= タグ欠落) | 認証ずれ |
| D2911 | DKIM-Signature: 系の `s=` 選択子タグ欠落 (署名欄の選択子欠落異形) | 認証ずれ |
| D2912 | DKIM-Signature: 系の `b=` 署名値タグ欠落 (署名欄の署名値欠落異形) | 認証ずれ |
| D2913 | ARC-Seal: 系の `i=` 連鎖番号異形 (ARC記録の番号異形) | 認証ずれ |
| D2914 | ARC-Seal: 単独で ARC-Authentication-Results/ARC-Message-Signature 欠落 (ARC記録組欠落異形) | 認証ずれ |
| D2915 | Auto-Submitted: の未規定値 (自動応答欄の語彙外値異形) | 経路ずれ |
| D2916 | Precedence: の未規定値 (配送優先欄の語彙外値異形) | 経路ずれ |
| D2917 | X-Originating-IP: の非IP表記値 (送信元欄の値異形) | 経路ずれ |
| D2918 | X-Auto-Response-Suppress: の語彙外トークン (応答抑制欄の値異形) | 経路ずれ |
| D2919 | X-OriginalArrivalTime: 系の日時形外れ (到着日時欄の値異形) | 経路ずれ |
| D2920 | Thread-Index: の非base64値 (スレッド索引欄の値異形) | 経路ずれ |
| D2921 | Content-Class: の非urn値 (種別欄の値異形) | 経路ずれ |
| D2922 | X-OriginatorOrg: 系の非ドメイン値 (発信組織欄の値異形) | 経路ずれ |
| D2923 | X-MS-Exchange SCL 系の整数範囲外れ (信頼度欄の値異形) | 経路ずれ |
| D2924 | X-MS-Exchange 追跡欄の非GUID値 (追跡欄の値異形) | 経路ずれ |
| D2925 | X-Forefront/X-Microsoft Antispam 系の非対連接値 (判定記録欄の値異形) | 経路ずれ |
| D2926 | Feedback-ID 系の非4区分値 (報酬識別欄の値異形) | 経路ずれ |
| D2846 | Apparently-To:/X-Apparently-To: 系のローカル部鉤括弧宛名値 (見せ宛記録のローカル部鉤括弧異形) | 見せ宛ずれ |
| D2847 | Apparently-From:/Apparently-Sender: 系のローカル部鉤括弧宛名値 (表差出人記録のローカル部鉤括弧異形) | 表差出人ずれ |
| D2848 | X-Original-To: のローカル部鉤括弧宛名値 (元宛記録のローカル部鉤括弧異形) | 元宛ずれ |
| D2849 | X-Original-From: のローカル部鉤括弧宛名値 (元差出人記録のローカル部鉤括弧異形) | 元差出人ずれ |
| D2895 | Subject: のゼロ幅文字 (件名の不可視分割異形) | 件名ずれ |
| D2896 | Subject: の双方向制御文字 (件名の表示順異形) | 件名ずれ |
| D2897 | Subject: のタグ文字 (件名の不可視タグ異形) | 件名ずれ |
| D2898 | Subject: の制御文字 (件名の生制御文字異形) | 件名ずれ |
| D2991 | Autocrypt: の非 名=値/addr= 値 (暗号交渉欄の値異形) | 交渉ずれ |
| D2992 | OpenPGP: の非 名=値/鍵要素値 (鍵識別欄の値異形) | 鍵識別ずれ |
| D2993 | Content-Return: の語彙外値 (本文返却欄の値異形) | 返却ずれ |
| D2994 | Mail-Followup-To:/Mail-Reply-To: の非宛名値 (追従先欄の値異形) | 追従ずれ |
| D3023 | X-Quarantine-ID: の非括弧識別値 (検疫識別欄の値異形) | 検疫ずれ |
| D3024 | X-Spam-DCC: の非三段値 (照合集計欄の値異形) | 照合集計ずれ |
| D3025 | X-MS-Exchange-Organization-SenderIdResult: の語彙外値 (送信者判定欄の値異形) | 送信者判定ずれ |
| D3026 | X-Mailgun-* の値異形 (配信機印欄の値異形) | 配信機印ずれ |
| D3031 | X-Sieve-Redirected-From: の非宛名値 (転送記録欄の値異形) | 転送記録ずれ |
| D3032 | X-Resolved-To: の非宛名値 (配達記録欄の値異形) | 配達記録ずれ |
| D3033 | X-SES-Receipt: の非受領トークン値 (受領記録欄の値異形) | 受領記録ずれ |
| D3034 | X-Env-Sender: の非宛名値 (封書差出人欄の値異形) | 封書差出人ずれ |
| D3015 | Content-Translation-Type: の語彙外値 (翻訳種別欄の値異形) | 翻訳ずれ |
| D3016 | Content-Duration: の非数値 (長尺欄の値異形) | 長尺ずれ |
| D3017 | Content-Script-Type:/Content-Style-Type: の非媒体型値 (既定媒型欄の値異形) | 媒型ずれ |
| D3018 | X-SES-Outgoing: の非版号印値 (送出記録欄の値異形) | 送出ずれ |
| D3019 | Conversion: の語彙外値 (変換指定欄の値異形) | 変換ずれ |
| D3020 | Conversion-With-Loss: の語彙外値 (損失変換欄の値異形) | 損失変換ずれ |
| D3021 | Message-Type: の語彙外値 (報告種別欄の値異形) | 報告種別ずれ |
| D3022 | Read-Date:/Disclose-Recipients: の異形値 (閲読記録欄の値異形) | 閲読記録ずれ |
| D3027 | X-MS-Exchange-Organization-PCL: の非数値 (疑い度欄の値異形) | 疑い度ずれ |
| D3028 | X-MS-Exchange-CrossTenant-Message-Id: の非GUID値 (越境識別欄の値異形) | 越境識別ずれ |
| D3029 | X-MS-Office365-Filtering-Correlation-Id-Prvs: の非16進値 (照合鍵欄の値異形) | 照合鍵ずれ |
| D3030 | X-MS-Exchange-CrossTenant-FromEntityHeader: の語彙外値 (越境由来欄の値異形) | 越境由来ずれ |
| D3007 | X-IronPort-Anti-Spam-Filtered: の非真偽値 (機器判定欄の値異形) | 判定ずれ |
| D3008 | X-IronPort-AV: の非 名=値 連接値 (機器検査欄の値異形) | 検査ずれ |
| D3009 | X-IronPort-Anti-Spam-Result: の非base64形値 (機器結果欄の値異形) | 結果ずれ |
| D3010 | X-Proofpoint-Spam-Details: の非 名=値 空白連接値 (機器詳細欄の値異形) | 詳細ずれ |
| D3011 | X-MS-Exchange-MessageSentRepresentingEmailAddress: の非宛名値 (代理送信欄の値異形) | 代理ずれ |
| D3012 | X-MS-Exchange-Parent-Message-Id: の非GUID値 (親識別欄の値異形) | 識別ずれ |
| D3013 | X-MS-Exchange-ForwardedLoop: の非宛名値 (転送巡回欄の値異形) | 巡回ずれ |
| D3014 | X-Exchange-Processed-By-BccFoldering: の非GUID値 (Bcc処理欄の値異形) | 処理ずれ |
| D2995 | X-MS-PublicTrafficType: の非 Email 値 (輸送種別欄の値異形) | 輸送ずれ |
| D2996 | X-MS-Exchange-Organization-AuthAs: の語彙外値 (認証主体欄の値異形) | 主体ずれ |
| D2997 | X-MS-Exchange-CrossTenant-OriginalArrivalTime: の非日時形値 (越境到着欄の値異形) | 越境ずれ |
| D2998 | X-Forefront-PRVS: の非16進値 (報酬識別欄の値異形) | 識別ずれ |
| D3003 | X-MS-Exchange-CrossTenant-Id: の非GUID値 (越境識別欄の値異形) | 識別ずれ |
| D3004 | X-MS-Exchange-CrossTenant-OriginalAttributedConnectingIP: の非[IP]値 (越境接続欄の値異形) | 接続ずれ |
| D3005 | X-MS-Exchange-CrossTenant-AuthAs: の語彙外値 (越境認証主体欄の値異形) | 主体ずれ |
| D3006 | X-MS-Exchange-CrossTenant-AuthSource: の非ホスト名値 (越境認証元欄の値異形) | 認証元ずれ |
| D3035 | X-Amazon-Original-Recipient: の非宛名値 (元宛記録欄の値異形) | 元宛ずれ |
| D3036 | X-FBL-Name: の非印字トークン値 (報告機名欄の値異形) | 報告機ずれ |
| D3037 | X-Mimecast-Spam-Score: の非整数値 (疑い度欄の値異形) | 疑い度ずれ |
| D3038 | X-Ham-Report: の報告構造欠落値 (判定経緯欄の値異形) | 経緯ずれ |
| D2999 | X-MS-Exchange-Organization-MessageDirectionality: の語彙外値 (輸送方向欄の値異形) | 方向ずれ |
| D3000 | X-MS-Exchange-Organization-AuthMechanism: の非方式番号値 (認証方式欄の値異形) | 方式ずれ |
| D3001 | X-MS-Office365-Filtering-Correlation-Id: の非GUID値 (関連識別欄の値異形) | 識別ずれ |
| D3002 | X-MS-Exchange-Organization-ExpirationStartTime: の非日時形値 (失効開始欄の値異形) | 失効ずれ |
| D3063 | X-SocketLabs-MessageId:/InjectionId:/Stream-Id: の非トークン値 (配送印欄の値異形) | 配送印ずれ |
| D3064 | X-Canit-Stats-ID:/X-CanItPRO-Stream: 系の非トークン値 (処理印欄の値異形) | 処理印ずれ |
| D3065 | X-Originating-Client: の非トークン値 (発信端末印欄の値異形) | 端末印ずれ |
| D3066 | X-Mailing-Id:/X-MailingID: 系の非トークン値 (郵送識別印欄の値異形) | 郵送印ずれ |
| D3051 | Delivery-Report: の語彙外値 (配送報告欄の値異形) | 報告ずれ |
| D3052 | Originator-Return-Address: の非宛名形値 (返送対象欄の値異形) | 返送ずれ |
| D3053 | Original-Encoded-Information-Types: の非種別連接値 (符号種別欄の値異形) | 種別ずれ |
| D3054 | Content-Identifier: の非印字トークン値 (本文識別欄の値異形) | 識別ずれ |
| D3039 | Lines: の非整数値 (記事行数欄の値異形) | 行数ずれ |
| D3040 | X-SG-ID:/X-SG-EID: の非長トークン値 (配送識別欄の値異形) | 識別ずれ |
| D3041 | PICS-Label: の非評価構文値 (評価記録欄の値異形) | 評価ずれ |
| D3042 | Old-Return-Path:/X-Old-Return-Path: の非宛名値 (返送記録欄の値異形) | 返送ずれ |
| D3043 | Deferred-Delivery: の非日時形値 (留置時刻欄の値異形) | 留置ずれ |
| D3044 | Latest-Delivery-Time: の非日時形値 (最終期限欄の値異形) | 期限ずれ |
| D3045 | Alternate-Recipient: の非宛名値 (代宛先欄の値異形) | 代宛先ずれ |
| D3046 | Prevent-NonDelivery-Report: の語彙外値 (報告抑止欄の値異形) | 抑止ずれ |
| D3055 | Content-Returned: の語彙外値 (内容返却欄の値異形) | 返却ずれ |
| D3056 | Content-Correlator: の非印字トークン値 (対応鍵欄の値異形) | 対応ずれ |
| D3057 | X400-Originator: の非宛名値 (交換元欄の値異形) | 交換元ずれ |
| D3058 | X400-Trace: の非大括弧くくり値 (追跡記録欄の値異形) | 追跡ずれ |
| D3047 | Return-Of-Content: の語彙外値 (本文返却指定欄の値異形) | 返却ずれ |
| D3048 | Incomplete-Copy: の語彙外値 (抜粋指定欄の値異形) | 抜粋ずれ |
| D3049 | Auto-Forwarded: の語彙外値 (自動転送指定欄の値異形) | 転送ずれ |
| D3050 | Obsoletes: の非識別子連接値 (廃棄指示欄の値異形) | 廃棄ずれ |
| D3059 | X-PM-Message-Id:/X-Postmark-Message-Id: の非トークン値 (配送業者識別欄の値異形) | 識別ずれ |
| D3060 | X-PM-RCPT: の非宛名形値 (配送業者宛先欄の値異形) | 宛先ずれ |
| D3061 | X-ExclaimerHostedSignatures-MessageProcessed: 系の非真偽値 (署印処理欄の値異形) | 署印ずれ |
| D3062 | X-Message-ID: の非msgid形値 (配送識別欄の値異形) | 識別ずれ |
| D3067 | Relay-Version: の非 version site 値 (中継版号欄の値異形) | 中継記録ずれ |
| D3068 | Posting-Version: の非 version site 値 (投稿版号欄の値異形) | 投稿記録ずれ |
| D3069 | Date-Received: の非日時形値 (到着日時欄の値異形) | 到着記録ずれ |
| D3070 | X-Delivered-To: の非宛名形値 (配達宛先欄の値異形) | 配達記録ずれ |
| D3079 | X-Originating-Email: の非宛名形値 (発信宛名欄の値異形) | 発信宛名ずれ |
| D3080 | X-Sent-To: の非宛名形値 (配送宛名欄の値異形) | 配送宛名ずれ |
| D3081 | X-Originating-Domain: の非FQDNトークン値 (発信局名欄の値異形) | 発信局名ずれ |
| D3082 | X-Message-UUID: の非GUID形値 (配送識別欄の値異形) | 配送識別ずれ |
| D3111 | X-Spamd-Check-By: の非単一印字トークン値 (検疫機署名欄の値異形) | 検疫機署名ずれ |
| D3112 | X-Spamd-Processing-Time: の非数値 (検疫機工数欄の値異形) | 検疫機工数ずれ |
| D3113 | X-Spamd-Bar: の非 +/- 列値 (検疫機目盛欄の値異形) | 検疫機目盛ずれ |
| D3114 | X-Amavis-SpamScore:/Score: の非数値 (検疫機得点欄の値異形) | 検疫機得点ずれ |
| D3091 | X-MS-Exchange-Organization-OriginalClientIpAddress:/OriginalServerIpAddress: の非IP値 (発信接続元欄の値異形) | 発信接続元ずれ |
| D3092 | X-MS-Exchange-GeneratedBySourceMailbox: の非GUID値 (元受信箱欄の値異形) | 元受信箱ずれ |
| D3093 | X-Remote-Addr:/X-Real-IP:/X-Client-Addr: の非IP値 (接続元欄の値異形) | 接続元ずれ |
| D3094 | X-Return-Path: の非 <>/宛名形値 (返送先裏控欄の値異形) | 返送先裏控ずれ |
| D3095 | X-SA-Exim-Mail-From: の非 <>/宛名形値 (検疫機元宛欄の値異形) | 検疫機元宛ずれ |
| D3096 | X-SA-Exim-Rcpt: の非宛名連接値 (検疫機宛先欄の値異形) | 検疫機宛先ずれ |
| D3097 | X-SA-Exim-Version: の非版号値 (検疫機版号欄の値異形) | 検疫機版号ずれ |
| D3098 | X-SA-Exim-Scanned: の非 Yes/No 始まり値 (検疫機走査印欄の値異形) | 検疫機走査印ずれ |
| D3103 | X-MailScanner-From: の非 <>/宛名形値 (走査機封書元宛欄の値異形) | 走査機封書元宛ずれ |
| D3104 | X-MailScanner-To: の非宛名連接値 (走査機封書宛先欄の値異形) | 走査機封書宛先ずれ |
| D3105 | X-MailScanner-ID:/QueueID: の非単一印字トークン値 (走査機識別欄の値異形) | 走査機識別ずれ |
| D3106 | X-MailScanner-SpamCheck: の非 spam/not spam 始まり値 (走査機判定詳細欄の値異形) | 走査機判定詳細ずれ |
| D3107 | X-Rspamd-Queue-Id:/Id: の非単一印字トークン値 (走査機番号欄の値異形) | 走査機番号ずれ |
| D3108 | X-Rspamd-Score:/Ip-Score: の非数値 (走査機得点欄の値異形) | 走査機得点ずれ |
| D3109 | X-Rspamd-Version: の非版号値 (走査機版号欄の値異形) | 走査機版号ずれ |
| D3110 | X-Rspamd-From:/Rcpt: の非 <>/宛名連接値 (走査機封書欄の値異形) | 走査機封書ずれ |
| D3115 | X-Spamd-Checker-Version: の非 SpamAssassin 始まり値 (検疫機名乗り欄の値異形) | 検疫機名乗りずれ |
| D3116 | X-Amavis-Original-Mail-From:/Original-To: の非 <>/宛名連接値 (検疫機元封書欄の値異形) | 検疫機元封書ずれ |
| D3117 | X-Amavis-Checker-Version: の非 Amavisd 始まり値 (検疫機版号名乗り欄の値異形) | 検疫機版号名乗りずれ |
| D3118 | X-Rspamd-User: の非単一印字トークン値 (検疫機使用者欄の値異形) | 検疫機使用者ずれ |
| D3099 | X-Barracuda-Envelope-From:/Envelope-To: の非 <>/宛名形値 (検疫網封書欄の値異形) | 検疫網封書ずれ |
| D3100 | X-Barracuda-Connect-IP: の非IP値 (検疫網接続元欄の値異形) | 検疫網接続元ずれ |
| D3101 | X-Barracuda-Start-Time: の非数値 (検疫網開始刻印欄の値異形) | 検疫網開始刻印ずれ |
| D3102 | X-Barracuda-Spam: の非 Yes/No 値 (検疫網迷惑印欄の値異形) | 検疫網迷惑印ずれ |
| D3119 | X-MS-Exchange-Organization-OriginalSize: の非整数値 (組織元寸法欄の値異形) | 組織元寸法ずれ |
| D3120 | X-MS-Exchange-Organization-SCLThreshold: の非整数値 (組織閾値欄の値異形) | 組織閾値ずれ |
| D3121 | X-MS-Exchange-Transport-CrossTenantHeadersStripped: の非 true/false 値 (組織越境除去欄の値異形) | 組織越境除去ずれ |
| D3122 | X-MS-Exchange-Organization-Original-SMTP-Client-IP:/Server-IP: の非IP値 (組織元接続IP欄の値異形) | 組織元接続IPずれ |
| D3123 | X-MIMEDefang-Spam-Score:/X-Fortimail-Spam-Score: の非数値値 (検疫機得点欄の値異形) | 検疫機得点ずれ |
| D3124 | X-MIME-Autoconverted: の非 from 型 to 型 値 (変換記録欄の値異形) | 変換記録ずれ |
| D3125 | X-Spam-Relay-Country: の非国コード連接値 (中継国欄の値異形) | 中継国ずれ |
| D3126 | X-EVP-Envelope-ID: の非単一印字トークン値 (封書識別欄の値異形) | 封書識別ずれ |
| D3127 | X-MS-Exchange-Transport-OriginalRecipient: の非宛名値 (組織元宛先欄の値異形) | 組織元宛先ずれ |
| D3128 | X-MS-Exchange-Organization-OriginalArrivalTime: の非日時形値 (組織元到着欄の値異形) | 組織元到着ずれ |
| D3129 | X-MS-Exchange-Organization-AuthSource-Lob: の非ホスト名値 (組織認証元欄の値異形) | 組織認証元ずれ |
| D3130 | X-MS-Exchange-Organization-AVStamp-Service: の非単一印字トークン値 (組織検査印欄の値異形) | 組織検査印ずれ |
| D3071 | X-Primary-IP: の非IPv4値 (発信原局欄の値異形) | 発信原局ずれ |
| D3072 | X-Old-Message-ID: の非msgid形値 (書換識別欄の値異形) | 書換識別ずれ |
| D3073 | X-Bounce-Address: の非宛名形値 (返送記録欄の値異形) | 返送記録ずれ |
| D3074 | X-VHost: の非局名トークン値 (仮想局欄の値異形) | 仮想局ずれ |
| D3087 | X-Real-From: の非宛名形値 (実差出人欄の値異形) | 実差出人ずれ |
| D3088 | X-Real-To:/X-Real-RCPT: の非宛名形値 (実宛先欄の値異形) | 実宛先ずれ |
| D3089 | X-Forwarded-By: の非局名/IPリテラル値 (転送局欄の値異形) | 転送局ずれ |
| D3090 | X-Forwarded-Host:/X-Forwarded-Server: の非局名/IPリテラル値 (転送経路局欄の値異形) | 転送経路局ずれ |
