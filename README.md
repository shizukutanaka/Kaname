# 要 Kaname

> AIが助けてくれるのに、裏切らない唯一のメールクライアント

> **スコープ**: Kaname は法人向けのセキュアメールクライアントです。
> サーバ接続は **JMAP のみ**に対応しており、IMAP / SMTP には対応していません。
> また、端末間暗号化（E2EE）メッセンジャーではありません（MLS は openmls による実実装ですが対象はメール経路のみ、ローカル LLM はスタブです。下記「実装ステータス」参照）。

[![CI](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml/badge.svg)](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml)
[![Security Audit](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml/badge.svg?job=audit)](https://github.com/shizukutanaka/kaname/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey)](https://github.com/shizukutanaka/kaname/releases)
[![Status](https://img.shields.io/badge/status-v0.7.2-orange.svg)](docs/maturity.md)

全プロジェクトの実測一覧: [玄関ポータル](https://muse.ai/s/project-portal-bf6avrxu7xyfxl/6PgvpkK4Nn1DPotxc3edgYXaYZgDC5_LeWpXkf1wsrg)

---

## ⚠️ 実装ステータス (公開前に必読)

**本リポジトリは v0.7.2 です。メールの解析・受信・送信・永続化・検索・添付ダウンロード・
削除・本人確認・帯域外検証 (OOBV)・Deepfake 警告・MLS 暗号化は実装され配線済みですが、ローカル LLM 推論はスタブのままです。**
製品の長所・短所・改善点と「完成の定義」は [`docs/socratic-review.md`](docs/socratic-review.md) に
自問形式でまとめています。
機能ごとの成熟度は [`docs/maturity.md`](docs/maturity.md) と [`docs/gap-analysis.md`](docs/gap-analysis.md) に
実コード根拠付きで正直に記載しています。要点:

- **実装済み・実テストで検証済み (本番出荷可)**: BEC 多信号検出 (`kaname-bec`)、DLP 分類器 (`kaname-dlp`)、
  Quishing / カレンダー招待 / HTML スマグリング検出 (`kaname-render`)、Out-of-Band Verification (`kaname-oobv`)、入力スクリーニング (`kaname-screen`)、SSRF 対策 (`kaname-jmap`)、
  Dual-LLM の**型境界** (`kaname-ai::dual_llm`)、MLS グループ暗号化 (`kaname-mls` — openmls 0.9 による実 MLS。X-Wing ハイブリッド ciphersuite、SQLCipher 永続化、KeyPackage 添付往復、受信エンベロープ自動処理、安全番号照合まで配線済み。詳細は `docs/gap-analysis.md` D1)。
- **モック / スタブ段階 (本番運用不可)**: ローカル LLM 推論 (`kaname-ai::llm_bridge` — 固定応答)、Firecracker サンドボックス (`kaname-sandbox` — no-op)、
  自動アップデート。これらは外部クレート統合が必要。
- **組み立て状況 (2026-09 更新)**: 依存グラフを実測したところ、出荷バイナリに到達可能なのは
  **23 クレート中 18 個**です (当初 10 個)。「部品を作る」のをやめ「組み立てる」方針に転換し、
  スコープ外・重複と判定した 4 クレート (billing/continuity/i18n/tray) はワークスペースから削除済みです (2026-09)。
  実装済みで眠っていた検出器を順次接続しました。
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
  **ただし SPF/DMARC の判定結果は接続先サーバのヘッダを暗号的検証なしに信頼します**
  (authserv-id 検証は未実装)。**DKIM は本アプリが独立に暗号検証します**
  (DNS の公開鍵で rsa-sha256 / ed25519-sha256 署名と本文ハッシュを照合し、
  検証失敗はなりすましシグナルとして、DNS 取得不能などは中立として扱います)。
  接続先サーバや経路上の中継が攻撃者に制御・偽装された場合、
  SPF/DMARC 系シグナルは無条件に偽装されえます。
  詳細は [`docs/threat-model.md`](docs/threat-model.md) §3.15b / [`docs/gap-analysis.md`](docs/gap-analysis.md) D18。
- **永続化・検索・添付ダウンロードも配線済み**: 受信したメールは SQLCipher に保存され
  (暗号化列には書かず `body_preview` のみ)、検索欄から LIKE 検索できます。
  添付は **ディスクに書く前に必ず検査**し、危険と判定したものは**保存せず**理由だけ返します
  (`kaname-sandbox` が no-op のため実行は許さず「検査して警告」に徹する方針)。
- **まだ無いもの**: ローカル LLM 推論 (要約・スマートリプライ、固定応答)、
  Firecracker サンドボックス (no-op)、OS キーチェーン統合は未実装です。
  詳細は [`docs/maturity.md`](docs/maturity.md) / [`docs/gap-analysis.md`](docs/gap-analysis.md)。
- **検証状況 (2026-09-20 更新)**: `cargo check` / `cargo nextest run --workspace` (1,182 全パス) /
  `cargo clippy -D warnings` / `cargo fmt --check` / `cargo audit` / `cargo deny` はすべて
  実走・グリーンを確認済み。以前記載していた「crates.io 遮断で cargo 実行不可」は解消済み。

比較表の記号: **✅ = 実データで稼働中**、**⚠ = 一部稼働 (制約付き)**、
**🔶 = 設計のみ・実装はモック/スタブ**。🔶 は到達目標であって現時点の能力ではありません。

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
| プロンプト注入 (CVE確認済) | ✗ 脆弱 | N/A | ✗ 脆弱 | ✅ 型で防止 |
| DLP バイパス (CW1226324) | N/A | N/A | ✗ 発生 | ✅ ラベル強制 |
| AI生成フィッシング | ✗ 未対応 | ✗ 未対応 | ✗ 未対応 | ⚠ 決定論的検出のみ (LLM 未接続) |
| BEC 多信号検出 | ✗ | ✗ | △ | ✅ 7信号 |
| 量子コンピューター対策 | ✗ | △ (PQC研究中) | ✗ | ✅ MLS X-Wing ハイブリッド (openmls の既定 ciphersuite、鍵交換だけでなく暗号化全体に使用) |
| ローカル AI 推論 | ✗ (クラウド) | ✗ | ✗ (Copilot) | 🔶 Phi-4-mini (llama.cpp 実推論・モデル手動配置) |
| 件名暗号化 | ✗ 平文 | ✗ 平文 | ✗ 平文 | ✅ MLS RFC 9420 (openmls 実装・KP 添付往復、件名は暗号文ペイロード内) |

---

## 3 つの柱

### 🛡 Security — Dual-LLM の型境界 (設計は完成・LLM 実装は未接続)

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

上図は `kaname-ai::dual_llm` が定義する**設計上の境界**であり、`PrivilegedLlm` trait は
`&Content<Trusted>` しか受け取らないため、`Content<Untrusted>` をそのまま渡すコードは
確かにコンパイルエラーになる。

**ただし現状の実装はこの型境界を通っていない (2026-07 監査で判明)。** 正直に書くと:

- ワークスペース全体で **`impl QuarantinedLlm for` / `impl PrivilegedLlm for` は 0 件**。
  実際の推論経路 `kaname-ai::llm_bridge` は `Content` 型を使わず生の `&str` を受け取る
  API になっており、上記の型境界を迂回できる。
- `Content<Untrusted>::as_text()` は `pub` であり、doc は「Q-LLM 内部のみ」と書いているが
  **可視性では強制されていない**（規約であって型ではない）。
- `Content<L>` は `Serialize`/`Deserialize` を derive しており、`_level` が `#[serde(skip)]`
  のため **JSON 経由で `Content<Trusted>` を Bridge を経ずに構築できる**。
- 一方で **I3 の中核は本物**: `Content` のフィールドは全て private、`Content<Trusted>` の
  公開コンストラクタは `from_user_input`/`from_system` のみ、Bridge 専用の昇格路は
  `pub(crate)`、`unsafe`/`transmute` はゼロで `compile_fail` テストも存在する。

現時点でローカル LLM 推論自体がスタブ (`llm_bridge` は固定応答) のため
**悪用可能な経路は存在しない**が、実推論を入れる際に上記を塞がないと
型境界は実効性を持たない。残作業は
[`docs/gap-analysis.md`](docs/gap-analysis.md) の D17 を参照。

### ⚡ Speed — HEY + Superhuman の統合

以下の 4 機能は設計上の目標であり、現行の UI・IPC コマンドには**未実装**です。
実装済み機能として扱わないでください。

- **(未実装) 送信者スクリーナー**: 初回送信者を承認するまでブロック
- **(未実装) スマートトリアージ**: Paper Trail / Feed / Important に自動仕分け
- **(未実装) スヌーズ + Reply Later**: 適切な時間に適切なメールを
- **(未実装) ⌘K コマンドパレット**: キーボードのみで全操作

### 🔒 Privacy — データがデバイスを離れない

- 全 AI 推論: ローカル (Phi-4-mini-instruct Q4_K_M)
- 全メールデータ: SQLCipher で暗号化
- サーバー: 暗号化 BLOB のみを保持 (中身を読めない)
- トラッキングピクセル: デフォルトでブロック

---

## クイックスタート

### 必要環境

- macOS 14 (Sonoma) 以上 / Windows 11 / Ubuntu 22.04
- Rust 1.82 以上
- Node.js 22 以上

### 開発環境セットアップ

```bash
# リポジトリをクローン
git clone https://github.com/shizukutanaka/kaname.git
cd kaname

# 依存関係インストール
npm ci

# 開発サーバー起動 (ホットリロード付き)
npm run tauri dev
```

### ビルド

```bash
# リリースビルド
npm run tauri build

# テスト実行
cargo nextest run --workspace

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
│       └── Onboarding.tsx        # 初回起動オンボーディング
├── src-tauri/              # Tauri エントリポイント
│   └── src/main.rs
├── crates/                 # Rust クレート (単方向依存)
│   ├── kaname-core/        # 基礎型・UX機能
│   ├── kaname-crypto/      # 定数時間比較ユーティリティ (oobv 用)
│   ├── kaname-store/       # SQLite + SQLCipher
│   ├── kaname-render/      # MIME パーサー + HTML サンドボックス
│   ├── kaname-ai/          # Dual-LLM 型安全 AI パイプライン
│   ├── kaname-bec/         # BEC 多信号検出器
│   ├── kaname-dlp/         # DLP ルールエンジン
│   ├── kaname-mls/         # MLS RFC 9420 E2E 暗号化
│   ├── kaname-sandbox/     # Firecracker microVM
│   ├── kaname-ui/          # Tauri コマンド層
│   └── kaname-tests/       # 統合テスト + 敵対テスト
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

セキュリティ脆弱性を発見した場合は **公開 Issue ではなく** security@kaname.app へメールで報告してください。

- 暗号化推奨: [PGP キー](https://kaname.app/security.asc)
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

検証境界は [docs/verification-boundary.md](docs/verification-boundary.md) に明示。
「形式検証済み」を盲信せず、独自 sanity check + KAT + microVM 分離で多層防御する。

## プロジェクト統計

規模の数値（クレート数・コード行数・テスト数・文書数など）は開発の進展で
絶えず変動するため、この README には固定値を載せていません
（過去に載せていた v0.3.20 時点の表は実態から大きく乖離したため廃止しました）。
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
