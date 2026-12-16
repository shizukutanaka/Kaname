# 要 Kaname

> AIが助けてくれるのに、裏切らない唯一のメールクライアント

> **スコープ**: Kaname は法人向けのセキュアメールクライアントです。
> サーバ接続は **JMAP のみ**に対応しており、IMAP / SMTP には対応していません。
> また、端末間暗号化（E2EE）メッセンジャーではありません（MLS は openmls による実実装ですが対象は Kaname 同士のメール経路のみです。ローカル LLM 推論は実装済みですが、モデル配置と OS ごとの隔離条件があります。下記「実装ステータス」参照）。

[![CI](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml/badge.svg)](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml)
[![Security Audit](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml/badge.svg?job=audit)](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey)](https://github.com/shizukutanaka/kaname/releases)
[![Status](https://img.shields.io/badge/status-v0.7.2-orange.svg)](docs/maturity.md)

---

## ⚠️ 実装ステータス (公開前に必読)

**本リポジトリは v0.7.2 です。メールの解析・受信・送信・永続化・検索・添付ダウンロード・
削除・本人確認・帯域外検証 (OOBV)・Deepfake 警告・MLS 暗号化は実装され配線済みです。
ローカル LLM 意味解析も実装済みですが、モデルは同梱されず、利用できる OS と隔離条件に制約があります。**
製品の長所・短所・改善点と「完成の定義」は [`docs/socratic-review.md`](docs/socratic-review.md) に
自問形式でまとめています。
機能ごとの成熟度は [`docs/maturity.md`](docs/maturity.md) と [`docs/gap-analysis.md`](docs/gap-analysis.md) に
実コード根拠付きで記載しています。ただし `maturity.md` には解消済みの課題を前提にした古い行も残るため、
食い違う場合は `gap-analysis.md` の新しい番号と現行コードを正としてください。要点:

- **実装済み・テストあり**: BEC 多信号検出 (`kaname-bec`)、DLP 分類器 (`kaname-dlp`)、
  Quishing / カレンダー招待 / HTML スマグリング検出 (`kaname-render`)、Out-of-Band Verification (`kaname-oobv`)、入力スクリーニング (`kaname-screen`)、SSRF 対策 (`kaname-jmap`)、
  Dual-LLM の**型境界** (`kaname-ai::dual_llm`)、MLS グループ暗号化 (`kaname-mls` — openmls 0.9 による実 MLS。X-Wing ハイブリッド ciphersuite、SQLCipher 永続化、KeyPackage 添付往復、受信エンベロープ自動処理、安全番号照合まで配線済み。詳細は `docs/gap-analysis.md` D1)。
- **条件付きで動作**: ローカル LLM 意味解析 (`kaname-ai::llm_bridge`) は llama.cpp 経由で
  Phi-4-mini-instruct GGUF を使う実装です。モデルは別途ダウンロードし SHA-256 を照合する必要があります。
  不信本文は `kaname-llm-runner` ワーカーへ送る設計で、macOS では sandbox-exec 経由の起動が実装されています
  (配布物への runner 同梱設定は未完です)。
  Linux / Windows ではサンドボックス適用が未実装のためワーカーは起動せず、LLM なしの決定論的シグナルだけで判定します
  (fail-closed)。P-LLM による要約・返信作成などのユーザー向け AI 機能は UI に接続されていません。
- **モック / 未実装段階 (本番運用不可)**: Firecracker サンドボックス (`kaname-sandbox` — no-op)、
  自動アップデート。これらは外部クレート・外部バイナリとの統合が必要です。
- **組み立て状況 (2026-12-16 に `cargo metadata --no-deps` で実測)**: 出荷バイナリの依存閉包に入るのは
  **21 個のライブラリクレート中 18 個**です (`src-tauri` を含むワークスペースメンバーでは 22 個中 19 個)。
  出荷閉包に入らないのは `kaname-sandbox` (no-op)、開発用の `kaname-mockserver`、テスト用の `kaname-tests` です。
- **実メールを解析できます**: 「**ファイル解析**」タブからローカルの `.eml` を指定すると、
  MIME 解析 → 送信ドメイン認証の評価 → BEC 判定 → サニタイズ → 本文リスク検出
  (HTMLスマグリング/テキストQR/CSS外部参照/リンク評判) → DLP → 添付検査
  (MIME偽装/polyglot/危険拡張子/SVG/メタデータ/カレンダー招待) が動きます。
  フォルダ一括解析では**複数メール横断のキャンペーン検出**も。
  動作確認用サンプルを [`examples/emails/`](examples/) に7通同梱しています
  (使い方: [`examples/README.md`](examples/README.md))。
- **サーバとの送受信も配線済み**: 「**サーバ接続**」タブから JMAP サーバに接続すると、
  受信したメールが**ファイル解析と同じ検出器**を通ります。送信時は
  **DLP (Outbound) が機微情報を検出したらブロック**します。
  認証トークンは**メモリ内にのみ保持しディスクに書きません**
  (安全に保管できるまで保管しない方針。OS キーチェーン統合は今後)。
  `Authentication-Results` の発行元 (authserv-id) が自組織ドメインに一致しない場合、
  その申告は中立化します。詳細解析経路では、生メッセージとシステム DNS リゾルバが使える場合に
  **DKIM / SPF / DMARC / ARC を本アプリ側で独立検証**します
  (DNS 取得不能や未対応 mechanism は中立として扱います)。
  ただし一覧表示やフォルダ一括解析では生メッセージを独立検証経路に渡していないため、
  これらの経路ではヘッダ由来の評価に限定されます。
  接続先サーバや経路上の中継が攻撃者に制御・偽装された場合、
  ヘッダ由来の認証シグナルは偽装されえます。
  詳細は [`docs/threat-model.md`](docs/threat-model.md) §3.15b / [`docs/gap-analysis.md`](docs/gap-analysis.md) D18。
- **永続化・検索・添付ダウンロードも配線済み**: 受信したメールは SQLCipher に保存され
  (暗号化列には書かず `body_preview` のみ)、検索欄から LIKE 検索できます。
  添付は **ディスクに書く前に必ず検査**し、危険と判定したものは**保存せず**理由だけ返します
  (`kaname-sandbox` が no-op のため実行は許さず「検査して警告」に徹する方針)。
- **まだ無いもの / 制約**: P-LLM による要約・スマートリプライ等のユーザー向け AI 機能、
  Linux / Windows での LLM ワーカー隔離、Firecracker サンドボックス (no-op)、
  OS キーチェーン統合、自動アップデートは未実装です。
  詳細は [`docs/maturity.md`](docs/maturity.md) / [`docs/gap-analysis.md`](docs/gap-analysis.md)。
- **検証状況 (2026-12-16 実測)**: Ubuntu 24.04 x86_64 / Rust 1.94.1 で
  `cargo test --offline --workspace --exclude kaname-tauri --no-fail-fast` を実行し、
  21 ライブラリクレート・50 テストハーネスで **3,646 passed / 0 failed / 1 ignored** を確認しました
  (unit/integration/doc test の `test result` 行を集計。`src-tauri` shell には `#[test]` が無いため除外)。
  `cargo fmt --all --check` も合格しています。`cargo clippy` / `cargo audit` / `cargo deny` は
  この測定では再実行していないため、最新の保証としては記載しません。

比較表の記号: **✅ = 実装済み / 対応あり**、**⚠ = 一部対応 (制約付き)**、
**△ = 部分的・研究段階**、**✗ = 未対応**、**N/A = 対象外**。

---

## Breeze との役割分担

姉妹プロジェクト [Breeze](https://github.com/shizukutanaka/Breeze) は
ブラウザ型の E2EE メッセンジャーで、リアルタイムの会話・通話を担います。
Kaname は非同期のメール — 正式な文書性のある通信と、メール脅威
(BEC / DLP 等) の防御 — を担います。

- リアルタイムの会話・通話 → **Breeze**
- 正式な文書性のある通信・メール脅威の防御 → **Kaname**

Kaname に IM 機能は足さず、Breeze にメール機能は足しません。
Kaname の MLS はチャット技術ではなく、メールというカテゴリの暗号化方式です
(方式の仕様: [`docs/specifications/mls-mail-spec.md`](docs/specifications/mls-mail-spec.md))。

---

## なぜ Kaname か

2026年の脅威モデルは2010年代とは全く異なる。しかし既存のメールクライアントはすべて旧時代の設計のままだ。

| 脅威 | Superhuman | Proton Mail | Microsoft 365 | **Kaname** |
|---|---|---|---|---|
| プロンプト注入 (CVE確認済) | ✗ 脆弱 | N/A | ✗ 脆弱 | ⚠ 型境界 + 入力スクリーニング (完全な形式保証ではない) |
| DLP バイパス (CW1226324) | N/A | N/A | ✗ 発生 | ⚠ 送信時ブロック + 受信検出 (全形式を網羅する保証ではない) |
| AI生成フィッシング | ✗ 未対応 | ✗ 未対応 | ✗ 未対応 | ⚠ 決定論的検出 + 条件付きローカル LLM 意味解析 |
| BEC 多信号検出 | ✗ | ✗ | △ | ✅ 認証・ドメイン・履歴・内容・LLMの複数シグナル |
| 量子コンピューター対策 | ✗ | △ (PQC研究中) | ✗ | ⚠ MLS X-Wing ハイブリッド KEM (HNDL 対策。署名は Ed25519) |
| ローカル AI 推論 | ✗ (クラウド) | ✗ | ✗ (Copilot) | ⚠ Phi-4-mini (llama.cpp 実装・モデル別途配置、macOS のみ隔離起動) |
| 件名暗号化 | ✗ 平文 | ✗ 平文 | ✗ 平文 | ✅ MLS RFC 9420 (Kaname 同士の往復時、件名は暗号文ペイロード内) |

---

## 3 つの柱

### 🛡 Security — Dual-LLM の型境界 (Q-LLM 意味解析は条件付きで配線済み)

```
Untrusted メール本文
    ↓
Content<Untrusted> 型  ← 型システムで境界を強制
    ↓
QuarantinedLlm::analyze()  ← Q-LLM: このメール1通のみ
    ↓
AnalysisReport (構造化済み)
    ↓
Bridge::validate_and_promote()  ← 型変換で境界を越える
    ↓
Content<Trusted>  ← P-LLM が受け取る
```

上図は `kaname-ai::dual_llm` が定義する境界です。`PrivilegedLlm` trait は
`&Content<Trusted>` しか受け取らないため、この trait 経由では `Content<Untrusted>` を
そのまま渡すコードはコンパイルエラーになります。

現在の実装状況は次の通りです。

- `Content<L>` は `Serialize` / `Deserialize` を持たず、JSON 経由で Bridge を迂回して
  `Content<Trusted>` を構築する経路は閉じています。`Content<Untrusted>::as_text()` は
  `pub(crate)` で、フィールドは private、Bridge 専用の昇格路も `pub(crate)` です。
- 出荷コードの BEC 意味解析経路では、件名・本文・コンテキストを `Content<Untrusted>` に包んで
  `kaname-ai::llm_bridge::bec_score_subprocess` に渡します。LLM ワーカーが無ければ
  意味解析の寄与は 0 で、決定論的シグナルのみにフォールバックします。
- 不信本文はホストプロセス内の llama.cpp ではなく `kaname-llm-runner` ワーカーへ送る設計です。
  macOS では sandbox-exec 経由の起動が実装されていますが、Linux / Windows では隔離実装が
  未完了のためワーカーは起動しません (fail-closed)。
- `QuarantinedLlm` / `PrivilegedLlm` trait への全面移行は残件であり、P-LLM の
  要約・返信作成機能は出荷 UI に接続されていません。残作業は
  [`docs/gap-analysis.md`](docs/gap-analysis.md) の D17 / D121 / D128 を参照してください。

### ⚡ Speed — HEY + Superhuman の統合

以下の 4 機能は設計上の目標であり、現行の UI・IPC コマンドには**未実装**です。
実装済み機能として扱わないでください。

- **(未実装) 送信者スクリーナー**: 初回送信者を承認するまでブロック
- **(未実装) スマートトリアージ**: Paper Trail / Feed / Important に自動仕分け
- **(未実装) スヌーズ + Reply Later**: 適切な時間に適切なメールを
- **(未実装) ⌘K コマンドパレット**: キーボードのみで全操作

### 🔒 Privacy — ローカル保存とサーバー露出の区別

- AI 推論: クラウド LLM には送らず、ローカルモデル (Phi-4-mini-instruct Q4_K_M) を使う設計
  (利用条件は上記「実装ステータス」参照)
- ローカルに保存するメールデータ: SQLCipher で暗号化
- サーバー側の秘匿性: 通常のメールは JMAP サーバー上のメールデータとして残ります。
  サーバーに本文を残さない保証があるのは、Kaname 同士で鍵交換済みの MLS メールだけです
- トラッキングピクセル: デフォルトでブロック

---

## クイックスタート

### 必要環境

- macOS 14 (Sonoma) 以上 / Windows 11 / Ubuntu 22.04
- Rust 1.85 以上 (開発用ツールチェインは `rust-toolchain.toml` で 1.94.1 に固定)
- Node.js 22 以上

### 開発環境セットアップ

```bash
# リポジトリをクローン
git clone https://github.com/shizukutanaka/kaname.git
cd kaname

# 依存関係インストール
npm ci

# 開発サーバー起動 (ホットリロード付き)
npm run tauri:dev
```

### ビルド

```bash
# リリースビルド
npm run tauri:build

# テスト実行 (cargo-nextest があれば nextest、無ければ cargo test)
make test-rs

# Lint
cargo clippy --workspace -- -D warnings

# セキュリティ監査
cargo audit
cargo deny check all
```

---

## アーキテクチャ

```
kaname/
├── src/                    # SolidJS フロントエンド
│   ├── main.tsx            # エントリポイント
│   └── ui/                 # コンポーネント (到達可能な出荷 UI のみ)
│       ├── Inbox.tsx             # 受信トレイ (一覧/検索/詳細/添付 DL)
│       ├── Compose.tsx           # 作成 (送信前アドバイザリ付き)
│       ├── MailConnect.tsx       # JMAP サーバ接続
│       ├── EmlImport.tsx         # ローカル .eml 解析
│       ├── SecurityDashboard.tsx # セキュリティダッシュボード
│       ├── OobvCeremony.tsx      # 帯域外検証セレモニー
│       ├── Settings.tsx          # 設定
│       └── Onboarding.tsx        # 初回起動オンボーディング
├── src-tauri/              # Tauri エントリポイント
│   └── src/main.rs
├── crates/                 # Rust クレート (単方向依存)
│   ├── kaname-ai/          # Dual-LLM 型安全 AI 層
│   ├── kaname-bec/         # BEC 多信号検出器
│   ├── kaname-crypto/      # 定数時間比較ユーティリティ
│   ├── kaname-dlp/         # DLP ルールエンジン
│   ├── kaname-jmap/        # JMAP RFC 8620/8621 クライアント
│   ├── kaname-memory-guard/ # メモリ汚染攻撃への防御
│   ├── kaname-mls/         # MLS RFC 9420 グループ暗号化
│   ├── kaname-mockserver/  # JMAP モックサーバー (開発用)
│   ├── kaname-observability/ # 構造化ログと PII 防御
│   ├── kaname-oobv/        # Out-of-Band Verification
│   ├── kaname-pivot/       # Cross-Channel Pivot Detection
│   ├── kaname-privacy/     # プライバシー保護層
│   ├── kaname-radar/       # Polymorphic Campaign Radar
│   ├── kaname-render/      # MIME パーサー + HTML サニタイザー
│   ├── kaname-saas-guard/  # SaaS Link Safety
│   ├── kaname-sandbox/     # Firecracker microVM (no-op)
│   ├── kaname-screen/      # 入力スクリーニングと出力監査
│   ├── kaname-ssa/         # Sender Style Authentication
│   ├── kaname-store/       # SQLCipher 暗号化永続化層
│   ├── kaname-tests/       # 統合テスト + 敵対テスト
│   └── kaname-ui/          # Tauri コマンド層
├── ci-templates/           # CI テンプレート (有効化は ci-templates/README.md 参照)
├── deny.toml               # ライセンス + 脆弱性管理
├── CHANGELOG.md
└── CLAUDE.md               # AI ペアプログラミング向け設定
```

---

## セキュリティ

### 脅威モデル

詳細は [threat-model.md](docs/threat-model.md) を参照。

### 脆弱性の報告

セキュリティ脆弱性を発見した場合は **公開 Issue ではなく**、
GitHub Security Advisory (private vulnerability reporting) から報告してください。

- 対応期限: 報告から 48 時間以内に確認、30 日以内に修正

### AI アクセス監査ログ

現状、AI アクセス単位の監査は製品の解析経路に**接続されておらず**、
閲覧用の取得コマンドも**未実装**です。そのためセキュリティ画面の
「AI アクセス監査ログ」は常に空です。
実装済みの操作監査は append-only + ハッシュチェーン付きの `audit_log` であり、
セキュリティ画面の「監査証跡」から確認できます。

---



## セキュリティアーキテクチャ

Kaname は arxiv の最新研究を継続的に反映している:

| 防御層 | 実装 | 出典 |
|---|---|---|
| Dual-LLM 型境界 | `Content<Untrusted>` / `Content<Trusted>` | CaMeL (2503.18813) |
| 入力スクリーニング | kaname-screen `PromptScreener` | 2505.22852 §2.1 |
| 出力監査 | kaname-screen `OutputAuditor` | 2505.22852 §2.2 |
| ~~Tiered-Risk 制御~~ (呼出元ゼロのため D140 で削除) | — | 2505.22852 §3 |
| メモリ汚染防御 | kaname-memory-guard | 2601.05504 |
| ~~X25519 出力検証~~ | ~~kaname-crypto `validate_x25519_output`~~ (D143 で削除 — 実暗号バックエンド不在の trait 面だった) | eprint 2026/192 |

検証境界の考え方は [docs/verification-boundary.md](docs/verification-boundary.md) に記録していますが、
文書内のクレート数や暗号検証の記述には更新が追いついていない部分があります。
現時点で Firecracker microVM 分離は未実装であり、最新の未解決事項は
[docs/gap-analysis.md](docs/gap-analysis.md) を正としてください。

## プロジェクト統計

規模の数値（クレート数・コード行数・文書数など）は開発の進展で
絶えず変動するため、この節には固定値を載せていません
（過去に載せていた v0.3.20 時点の表は実態から大きく乖離したため廃止しました）。
検証状況のテスト件数だけは、実施日と測定方法を添えて上記「実装ステータス」に記載します。
最新の実測値はいつでも同梱スクリプトで取得できます:

```bash
bash scripts/stats.sh          # 人間向けサマリー
bash scripts/stats.sh --json   # 機械可読形式
```

ワークスペースは `crates/` 配下のクレート群と `src-tauri`（デスクトップシェル）で
構成されます。各クレートの役割は [docs/README.md](docs/README.md) と
各クレートの README を参照してください。


## ライセンス

AGPL-3.0-or-later

Copyright (C) 2026 Kaname Team

---

## 謝辞

- [OpenMLS](https://github.com/openmls/openmls) — MLS RFC 9420 実装
- [Tauri](https://tauri.app) — クロスプラットフォームデスクトップフレームワーク
- [Apple HIG](https://developer.apple.com/design/human-interface-guidelines/) — デザイン原則
- PromptArmor — Superhuman プロンプト注入の研究 (Kaname の設計動機)
