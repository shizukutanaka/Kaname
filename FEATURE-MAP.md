# FEATURE-MAP.md — Kaname 機能地図

対象: `main` ブランチ `d02d824` 時点のコード。作成日: 2026-12-14。
この地図に書く識別子は現行ソース内で確認したものだけを使う。UI 要素には統一された `id` / `data-testid` がほぼ無いため、到達方法は表示文言、識別子は SolidJS コンポーネント名・Tauri コマンド名・Rust 関数名で示す。

> 注意: 「操作数」はソースおよび Playwright テストの操作列から数えた設計上の値である。実機の Tauri デスクトップアプリでの計測は本ファイル作成時点では未検証。

---

## 1. 機能一覧

### 1.1 受信・閲覧・検索

| 機能 | 到達方法 / 入口 | 操作対象の識別子 | 備考 |
|---|---|---|---|
| アプリ起動時初期化 | アプリ起動 | `App`, `history_open_default`, `settings_is_onboarded`, `health_check`, `mail_get_summary` | 履歴 DB を開き、オンボーディング要否・IPC 健全性・集計を確認する。 |
| 初回オンボーディング | 初回起動時に自動表示 | `Onboarding`, `settings_save_onboarding` | `welcome` → `principles` → `first_email` → `ready` の 4 画面。スキップボタンは「後で設定する」。 |
| オンボーディングの実解析デモ | オンボーディング 3 画面目で自動実行 | `DEMO_EML`, `mail_analyze_bytes`, `analyze_raw_email` | 固定結果の演出ではなく、デモ用 RFC 5322 バイト列を実解析パイプラインに通す。 |
| 画面ナビゲーション | 画面下部ナビゲーション | `NavBar`, `View` (`inbox` / `compose` / `connect` / `security` / `eml_import` / `settings`) | 日本語表示は「受信トレイ」「作成」「サーバ接続」「セキュリティ」「ファイル解析」「設定」。 |
| JMAP サーバ接続 | ナビ「サーバ接続」→ URL と Bearer トークン入力 →「接続する」 | `MailConnect`, `mail_connect`, `JmapClient::connect` | HTTPS のみ。トークンはプロセスメモリだけに保持し、ディスクへ保存しない。SSRF ガードとリダイレクト検査あり。 |
| JMAP 切断 | サーバ接続画面「切断」 | `mail_disconnect`, `JMAP_SESSION` | メモリ内セッションを破棄する。 |
| メールボックス一覧 | サーバ接続成功後のメールボックスボタン、または受信トレイ側サイドバー | `mail_get_mailboxes`, `MailboxRow` | `role == "inbox"` を優先選択し、なければ先頭を選択する。 |
| メール一覧取得 | 受信トレイでメールボックスを選択、またはサーバ接続画面でメールボックスボタン | `Inbox`, `mail_fetch`, `EmailRow` | 既定 50 件。各行に一覧用 BEC 判定を付ける。 |
| オフライン閲覧 | サーバ取得失敗時に自動フォールバック | `mail_list_stored`, `StoredMessage`, `offline` | 保存済みメールを表示していることをバナーで明示する。 |
| 保存済みメール検索 | 受信トレイ検索欄に入力して Enter | `runSearch`, `mail_search` | 検索対象はサーバではなく保存済みメールの件名・送信者・本文プレビュー。空 Enter で通常一覧へ戻る。 |
| ページ追加読み込み | 一覧末尾「さらに読み込む」 | `loadMore`, `PAGE` | `PAGE = 50`。検索・オフライン・オンラインのいずれでも offset 追加。 |
| メール詳細を開く | 受信トレイ一覧でメール行をクリック | `EmailDetailPanel`, `mail_open`, `analyze_raw_email` | サーバから生 RFC 5322 を取得し、ローカル `.eml` と同じ解析経路に通す。 |
| 既読化 | メール詳細を開くと自動 | `mail_mark_read` | JMAP の `$seen` を更新し、ローカル保存側にも best-effort で同期する。 |
| ゴミ箱へ移動 | メール詳細ツールバー「🗑 ゴミ箱へ」→ 確認ダイアログ | `handleTrash`, `mail_trash` | JMAP の trash メールボックスへ移動し、ローカル保存分も論理削除へ同期する。 |
| 送信者を本人確認済みにする | BEC 警告バナー「本人確認済みにする」→ 確認ダイアログ | `handleVerify`, `history_mark_verified` | 以後の BEC 判定で `user_verified` シグナルに使われる。 |
| サンドボックス本文表示 | メール詳細またはファイル解析結果 | `BodyDto`, `to_srcdoc`, `IframeSrcdoc::SANDBOX`, `IframeSrcdoc::CSP` | iframe `srcdoc`。スクリプト・フォーム・ダウンロード・リモート画像なし。 |
| セキュリティポスチャー表示 | 受信トレイ左下 | `mail_get_summary`, `mail:summary_updated` | BEC 警戒件数・オフライン状態を表示。緑で誤って安心させない分岐がある。 |

### 1.2 解析・検出

| 機能 | 到達方法 / 入口 | 操作対象の識別子 | 備考 |
|---|---|---|---|
| 統合メール解析パイプライン | `.eml` 解析、サーバメール開封、オンボーディングデモ | `analyze_raw_email`, `kaname_render::parse` | MIME 解析、認証評価、BEC、添付検査、DLP、OOBV、Deepfake、MLS、サニタイズを束ねる唯一の解析経路。 |
| BEC 多信号判定 | メール一覧・詳細・ファイル解析で自動 | `BecDetector::assess`, `AssessmentRequest`, `assess_listing` | 認証、ドメイン、送信者履歴、内容、AiTM、Reply-To、スレッド乗っ取り、口座差替、DKIM、LLM 意味解析を組み合わせる。 |
| BEC 判定バッジ | 一覧と詳細で自動表示 | `BecBadge`, `Verdict`, `bec_verdict` | `SAFE` / `ADVISORY` / `SUSPICIOUS` / `DANGEROUS`。判定失敗は `UNKNOWN` で、安全と偽らない。 |
| Authentication-Results 中立化 | 解析時に自動 | `AuthResultsHeader::neutralize_untrusted` | authserv-id が自組織ドメインと一致しない SPF/DKIM/DMARC 申告を採用しない。 |
| DKIM 独立検証 | DNS リゾルバが使える環境で自動 | `dkim_verify::UdpDkimKeyResolver::system`, `with_dkim_resolver` | システム DNS を使える場合のみ有効。使えない場合はヘッダベース判定。 |
| 送信者文体認証 (SSA) | 解析時に自動 | `evaluate_sender_style`, `SenderStyleProfile` | 本文は保存せず数値ベクトルのみ。実効の信頼開始は 10 通。プロファイルは暗号化 DB の settings テーブルに永続化し、メモリキャッシュは最大 1,000 件。 |
| ポリモーフィックキャンペーン検出 (PCR) | ファイル解析画面でフォルダを一括解析 | `mail_scan_folder`, `CampaignRadar`, `alertable_groups` | 複数メールのメタデータを横断し、3 通以上で警告対象。単発解析では発動しない。 |
| HTML 本文リスク表示 | メール詳細または `.eml` 解析結果 | `render_risks`, `analyze_body_risks`, `html_to_text` | 非表示テキスト、リンク表示先不一致、tel:、フォーム、meta refresh、base、危険スキーム、iframe、svg/math、object/embed、イベント属性、IP/IDN/.onion、ping、script/frame 等を警告する。 |
| URL 難読化検出 | 解析時に自動 | `find_obfuscated_url_tokens` | `hxxp`、バックスラッシュ、見せかけスキーム等を抽出・警告する。 |
| HTML スマグリング検出 | 添付・本文検査で自動 | `kaname_render::html_smuggling` | 添付 HTML に仕込まれるペイロード・難読化を検査する。 |
| QR フィッシング (quishing) 検出 | 本文・添付検査で自動 | `kaname_render::quishing` | テキスト QR や QR 誘導、危険スキームを検査する。 |
| Calendar Guard | カレンダー招待を含むメールで自動 | `kaname_render::calendar_guard` | ICS の構造異常・外部 URI・誘導を検査する。 |
| SaaS Link Safety | SaaS 共有リンクを含むメールで自動 | `kaname-saas-guard` | Google Drive / DocuSign / SharePoint / OneDrive 等を悪用した誘導の評価。製品 UI の独立画面はない。 |
| Cross-Channel Pivot Detection | BEC 内容評価で自動 | `kaname-pivot`, `DetectedPivot` | 電話番号、Teams/Slack/Zoom/Meet、SaaS ドキュメント、暗号通貨ウォレットへの誘導を構造化検出する。 |
| 添付検査 | メール開封・`.eml` 解析・添付ダウンロードで自動 | `scan_attachments`, `scan_attachment_bytes` | 危険拡張子、RTLO、ファイル名異常、MIME 偽装、polyglot、SVG、メタデータ、ネスト `.eml`、暗号化 ZIP 等を検査する。 |
| 添付ダウンロード | メール詳細の添付行「ダウンロード」 | `mail_download_attachment`, `mail_list_attachment_blobs` | 危険判定ならディスクへ書かない。安全側でも隔離ディレクトリへ保存し、通常のダウンロード先へ直接は出さない。 |
| Deepfake 警告 | 音声/動画添付と金融・急迫文脈の組合せで自動 | `DeepfakeAdvisory::evaluate`, `deepfake_advisory` | `ShowAdvisory` / `PlayInSandbox` / `OobvBeforePlay` を返す。現状は警告表示であり、microVM 再生ではない。 |
| 受信 DLP 所見 | メール詳細または `.eml` 解析結果 | `scan_dlp_inbound`, `Direction::Inbound` | 受信メール中の機微情報を遮断せず Warn として可視化する。 |
| 送信 DLP 事前チェック | 作成画面で「送信」クリック時 | `mail_dlp_precheck`, `outbound_dlp_eval` | Warn 所見は確認画面に出し、「それでも送信」または「内容を修正する」を選ぶ。Block は送信しない。 |
| 送信 DLP 強制 | 送信実行時に自動 | `mail_send_real`, `send_mail_core`, `Direction::Outbound` | `mail_dlp_precheck` を迂回しても Block 判定は送信経路側で止める。 |
| ローカル AI 意味解析 | セキュリティ画面でモデルを取得・ロード後、BEC 判定で自動 | `ai_model_status`, `ai_model_download`, `ai_llm_start`, `kaname_ai::llm_bridge::bec_score` | モデル未ロード時は `NullLlm` 相当で決定論的シグナルのみ。偽の「AI 稼働中」は出さない。 |
| Dual-LLM 境界 | 内部アーキテクチャ。UI 直接操作なし | `Content<Untrusted>`, `QuarantinedLlm`, `Bridge`, `kaname_ai::dual_llm` | 不信本文は Quarantined 側だけに渡し、出力はスキーマ化する設計。 |
| プロンプト注入スクリーニング | LLM 意味解析の前段で自動 | `kaname-screen`, `preflight_untrusted`, `screen_bec_input` | メール本文内の命令混入を検査し、Blocked なら LLM へ渡さない。 |
| 出力監査 | LLM 出力処理時に自動 | `audit_bec_output`, `parse_analysis_json` | 自由テキストではなくスキーマ適合出力だけを採用し、違反は 0 寄与へ倒す。 |

### 1.3 帯域外検証・暗号化・連絡先

| 機能 | 到達方法 / 入口 | 操作対象の識別子 | 備考 |
|---|---|---|---|
| OOBV 推奨判定 | 高リスク本文を開く、または作成本文入力時 | `OobvRecommender`, `oobv_recommend` | 受信では `optional` / `strong`、作成時は 20 文字以上で 600ms debounce 後に助言。 |
| 電話確認セレモニー | メール詳細/解析結果の 📞 バナー「電話で確認を開始」 | `OobvCeremony`, `oobv_start`, `oobv_verify` | 6 ワード表示、指定番号 1–6、利用者が別経路で聞いた単語を入力して照合する。 |
| MLS 初期化 | ナビ「セキュリティ」→ MLS セクションで自分のメールアドレス入力 →「有効化」 | `mls_init`, `mls_status`, `MlsMailClient::try_new_persistent` | 状態は `<data_dir>/kaname/mls.db` に SQLCipher で保存。既定スイートは `KanameHybridPqc` (X-Wing = ML-KEM-768 + X25519)。 |
| MLS KeyPackage 表示 | セキュリティ画面「この端末の KeyPackage を表示」 | `mls_key_package` | 16 進文字列を表示し、コピーできる。手渡し用途。 |
| MLS KeyPackage 送信 | セキュリティ画面で相手アドレス入力 →「KeyPackage を送信」 | `mls_send_key_package`, `MLS_KEY_PACKAGE_MIME` | `application/mls-key-package` 添付で送信。配送経路での差替えは防げないため、後で安全番号照合が必要。 |
| MLS 会話開始 | 相手の KeyPackage 受信後、セキュリティ画面「受信した KP で会話を開始」 | `mls_start_conversation`, `start_one_to_one` | KeyPackage は 1 回消費。Welcome は `application/mls-envelope+cbor` 添付で送信する。 |
| MLS 暗号化送信 | 作成画面で単一宛先が会話成立済みのとき「MLS で暗号化して送信」 | `mls_send_encrypted`, `mls_conversations` | 実件名・本文は `subject\x00body` としてエンベロープ内のみに入る。外側はプレースホルダ。DLP は暗号化前の実内容に実行。 |
| MLS 受信処理 | MLS メールを開くと自動 | `extract_mls_envelopes`, `process_mls_envelopes` | 復号本文は `mls_plaintexts`、処理イベントは `mls_events` に表示。MLS 未初期化なら初期化が必要な旨を出す。 |
| MLS 安全番号照合 | セキュリティ画面の会話一覧「相手と照合しました (記録)」 | `mls_mark_verified`, `safety_number`, `safety_changed` | 利用者が電話・対面等で番号確認済みの前提で記録する。番号変更は警告。 |
| Breeze 連絡先カード書き出し | セキュリティ画面「自分のカードを書き出す」 | `contact_card_export`, `downloadJson` | `kaname-contact-card.contact.json` をブラウザ保存する。サーバーへ送らない。 |
| Breeze 連絡先カード読み込み | セキュリティ画面で紐付けメール入力 →「カードを読み込む」 | `contact_card_import`, `parse_contact_card` | カード JSON を検証し連絡先へ保存。Breeze-only カードは紐付けアドレスが必要。 |
| 保存済み連絡先カード再書き出し | セキュリティ画面のカード一覧「保存カードを再書き出し」 | `contact_card_list`, `contact_card_export_stored` | 未知項目を保持した保存 JSON を再出力する。 |

### 1.4 管理・監査・設定・開発者向け

| 機能 | 到達方法 / 入口 | 操作対象の識別子 | 備考 |
|---|---|---|---|
| 監査証跡表示 | ナビ「セキュリティ」上部 | `security_audit_log`, `AuditTrail`, `audit_log` | append-only + SHA-256 ハッシュチェーン。UI は 100 件要求。Store 未接続なら空。 |
| AI アクセス監査ログ枠 | ナビ「セキュリティ」上部 | `AiAccessLog` | 実データ取得元が未配線のため空表示。「未実装」バッジがあり、偽データは出さない。 |
| アクションアイテム枠 | ナビ「セキュリティ」 | `ActionItemsList` | 抽出実装が未接続で空表示。完了ボタンはローカル表示状態だけを変える。 |
| コンタクトインテリジェンス枠 | ナビ「セキュリティ」下部 | `ContactIntelligence`, `ContactCard` | 実データ取得元が未接続で空表示。 |
| ローカル AI モデル管理 | セキュリティ画面「🤖 ローカル AI モデル」 | `AiModelStatus`, `ai_model_download`, `ai_llm_start` | `missing` / `ready` / `loaded` を表示。SHA-256 64 桁入力が必要。 |
| 履歴 DB | アプリ起動時に自動 | `history_open_default`, `Store::open`, `SqlCipherParams` | `<data_dir>/kaname/history.db` と `history.key`。OS Keychain 統合は未実装。 |
| 監査ログのプライバシー | 内部処理 | `PrivacyLayer`, `PrivacySanitizer` | tracing 層で PII 漏洩を抑える。 |
| グローバルエラー記録 | 未処理 Promise rejection / window.onerror | `log_error` | 画面には出さずバックエンドへ送る。 |
| トレイメニュー | OS トレイアイコン右クリック | `setup_tray`, `menu:compose`, `menu:security` | 「受信トレイを開く」「新規作成...」「セキュリティポスチャー...」「Kaname を終了」。左クリックはウィンドウ表示切替。 |
| 表示言語切替 | ナビ「設定」→ 表示言語 | `Settings`, `currentLocale`, `setLocale` | 日本語 / English。保存済み `localStorage.kaname.locale` > OS 言語 > 英語。 |
| JMAP モックサーバ | 開発用 CLI | `kaname-mockserver`, `make mock` | `cargo run -p kaname-mockserver --bin jmap-mock`。製品 UI 機能ではない。 |
| 開発/検証コマンド | CLI | `make test`, `make test-rs`, `make test-ts`, `make test-e2e`, `make static-check` | Rust は nextest 優先、TypeScript は vitest、E2E は Playwright。 |

---

## 2. 核の流れ（最初の成功まで）

操作数の数え方: 1 クリック、1 フィールド入力、1 回の Enter をそれぞれ 1 操作とする。文字を打つ keystroke 数は数えない。アプリ起動・初期化待ち・自動解析は操作数に含めない。

| 流れ | 手順（識別子つき） | 操作数 | 実測/設計の区別 | 成功条件 |
|---|---|---:|---|---|
| 初回起動で BEC 検出の価値を見る | `Onboarding` の「始める」→「続ける」→ `mail_analyze_bytes` 自動実行を確認 →「理解しました」→「受信トレイを開く」 | 4 | 設計上の値（`src/ui/Onboarding.tsx` のボタン列から計数）。実機未検証。 | デモメールの `bec_verdict` と `bec_signals` が表示され、受信トレイへ入る。 |
| ローカル `.eml` 1 通を解析する | ナビ「ファイル解析」→ パス入力欄に `.eml` パス入力 →「1通を解析」 | 3 | 設計上の値。`Enter` でも同じ。Playwright の UI テスト対象外。 | BEC 判定、認証、添付、DLP、render risks、サニタイズ済み本文が表示される。 |
| フォルダの `.eml` を横断解析する | ナビ「ファイル解析」→ フォルダパス入力 →「フォルダを一括解析」 | 3 | 設計上の値。 | 件数、判定内訳、失敗ファイル、必要時キャンペーン警告が表示される。 |
| JMAP サーバでメール一覧を見る | ナビ「サーバ接続」→ URL 入力 → Bearer トークン入力 →「接続する」→ メールボックスボタン | 5 | 設計上の値。実 JMAP サーバでの実行は未検証。モックは `e2e/north-star-demo.spec.ts` で IPC 呼出しを確認。 | `mail_fetch` の行が BEC 判定バッジつきで表示される。 |
| JMAP メール詳細で警告を見る | 上記接続後、ナビ「受信トレイ」→ メール行クリック | 接続込み 7 / 接続済みなら 2 | 設計上の値。接続直後に受信トレイ側で `mail_get_mailboxes` と `mail_fetch` が自動実行される前提。実機未検証。 | `mail_open` の結果として本文・BEC 警告・添付・DLP・OOBV 等が表示される。 |
| メールを送信する | ナビ「作成」→ 差出人力 → 宛先入力 → 件名入力 → 本文入力 →「送信」 | 6 | 設計上の値。`e2e/north-star-demo.spec.ts` に同じ操作列があるが、実 JMAP 送信は未検証。 | `mail_send` が成功し作成画面が閉じる。DLP Warn 時は追加で「それでも送信」または「内容を修正する」。Block 時は送信不可。 |
| 保存済みメールを検索する | 検索欄入力 → Enter | 2 | Playwright テストに同じ操作列がある設計値（実デスクトップでは未検証）。 | `mail_search` が呼ばれ、結果だけが一覧に表示される。 |
| OOBV で送信者を確認する | 対象メールを開く →「電話で確認を開始」→ 別経路確認後に単語入力 →「照合」 | 4（別経路の電話/対面は操作数外） | 設計上の値。対象メールを開くまでの操作は含めない。 | `oobv_verify` が `Verified` を返す。`Mismatch` / `Expired` / `Locked` も結果表示される。 |
| MLS 暗号化メールを初めて送る | セキュリティ画面で自分のアドレス入力 →「有効化」→ 相手アドレス入力 →「KeyPackage を送信」→（相手側で受信/返送）→「受信した KP で会話を開始」→ 作成画面で 4 フィールド入力 →「MLS で暗号化して送信」チェック →「送信」 | 自側 11 + 相手側の協調（未計数）。受信トレイから開始して「セキュリティ」「作成」への画面遷移も数えるなら 13 | 設計上の値。相手も Kaname で KeyPackage を処理する必要があり、単一ユーザ操作だけでは完結しない。実機未検証。 | `mls_send_encrypted` が成功し、外側メールはプレースホルダのみになる。 |

---

## 3. 上限と定数

「看板」はドキュメントや UI の説明、「実効」は現行コードの値。両者が違う場合は併記する。

| 項目 | 値 | 実効の根拠 / 備考 |
|---|---:|---|
| `.eml` / 生メール入力の最大サイズ | 50 MiB (`50 * 1024 * 1024`) | `MAX_EML_BYTES` (`crates/kaname-ui/src/commands.rs`)。`mail_import_eml`・`mail_analyze_bytes`・フォルダ走査で共通。 |
| フォルダ走査の再帰深度 | 8 | `MAX_SCAN_DEPTH`。超過ディレクトリは未走査として `failed` に表出。 |
| フォルダ走査の `.eml` 件数 | 5,000 件 | `MAX_SCAN_FILES`。超過分は未走査として `failed` に表出。 |
| 受信トレイ 1 ページ | 50 件 | `Inbox` の `PAGE = 50`。 |
| `mail_fetch` 既定/上限 | 既定 50 / 上限 500 | `limit.unwrap_or(50).min(500)`。サーバ接続画面は `limit: 50` 固定。 |
| `mail_list_stored` / `mail_search` 既定/上限 | 既定 50 / 実効 1–500 | コマンド層は `limit.unwrap_or(50)`、Store 層の `list_messages` / `search_messages` が `limit.clamp(1, 500)`。 |
| 監査ログ表示件数 | UI 100 件 / API 1–500 | `SecurityDashboard` は `limit: 100`。`security_audit_log` は `unwrap_or(100).clamp(1, 500)`。 |
| JMAP 接続タイムアウト | connect 10 秒 / request 30 秒 / retry 2 回 | `mail_connect` が `ClientConfig` に指定。クレートの `Default` は retry 3 だが製品経路の実効は 2。 |
| OOBV フレーズ | 6 ワード | `VerificationCeremony` の `phrase: [VerificationWord; 6]`。 |
| OOBV ワードリスト | 英語 50 語 / 日本語カタカナ 50 語 | `SAFE_WORDS`, `SAFE_WORDS_JA`。完全 BIP39 2048 語ではない。 |
| OOBV チャレンジ番号 | 1–6 | `challenge_index` + 1。 |
| OOBV 有効期限 | 300 秒（5 分） | `expires_at_unix = now + 300`。 |
| OOBV 試行上限 | 3 回 | `MAX_VERIFY_ATTEMPTS = 3`。超過で `Locked`。 |
| OOBV 同時保持セレモニー | 256 件 | `MAX_CEREMONIES` (`kaname-ui`)。上限時は期限切れ Pending を掃除し、それでも満杯ならエラー。 |
| 添付検査の読み取り範囲 | 先頭 10 MiB | `scan_attachment_bytes` の `MAX_SCAN_BYTES = 10 * 1024 * 1024`。 |
| MLS 系パート抽出 | 同種 32 個 / 入れ子深度 16 | `MAX_MATCHING_PARTS`, `MAX_NESTED_DEPTH`。CPU DoS 対策。 |
| 添付ファイル名 | 200 文字まで | `sanitize_filename` が `chars().take(200)`。 |
| 添付の同名保存 | 1,000 候補まで | `write_unique` が `0..1000` で `name (n).ext` を試す。 |
| 添付隔離先権限 | ディレクトリ 0700 / ファイル 0600 | Unix 時。`attachment_quarantine_dir` / `write_unique`。 |
| メール本文 iframe sandbox | `allow-popups allow-popups-to-escape-sandbox allow-same-origin` | `IframeSrcdoc::SANDBOX`。`allow-scripts`・`allow-forms`・`allow-downloads` は無い。 |
| メール本文 iframe CSP | `default-src 'none'; style-src 'unsafe-inline'; img-src cid:; font-src 'none';` | `IframeSrcdoc::CSP`。リモート画像・スクリプト・WebSocket・worker なし。 |
| BEC 判定しきい値 | Advisory 0.30 / Suspicious 0.60 / Dangerous 0.85 | `Thresholds::default`。スコアは `logistic((raw - 0.7) * 5.0)`。 |
| BEC へ渡す URL 数 | 解析経路 20 件 / BEC 内部上限 200 件 | `extract_urls_from_text` が 20 件で切るため製品経路の実効は 20。`BecDetector` 内部の `MAX_URLS` は 200。 |
| LLM 入力切り詰め | 件名 256 / 本文 4,000 / context 1,024 chars | `bec_user_message`。 |
| LLM 応答行サイズ | 4 MiB | `MAX_RESPONSE_LINE_BYTES`。 |
| AI モデル想定サイズ | 約 2.4 GB | `check_model` の `size_bytes: 2_400_000_000`。表示は GB 換算。 |
| AI モデルダウンロード上限 | 4 GiB | `MAX_MODEL_DOWNLOAD_BYTES`。 |
| AI モデル起動待ち | 120 秒 | `ai_llm_start` の `LlmSubprocess::spawn` timeout。 |
| AI モデルハッシュ入力 | SHA-256 64 桁 hex | UI は `aiHash().trim().length !== 64` でボタンを無効化。 |
| DLP 組込み分類器 | 12 種 | `ClassifierId` の個数。 |
| DLP 既定ルール | 20 件 | `default_rules` を実数。Outbound 11 / Inbound 9。看板コメントには「12 種の boolean 式木分類器」とあるが、これは分類器数であってルール数ではない。 |
| DLP 大容量送信警告 | 50 MiB | `default-004` の `Predicate::SizeBytes { min: 50 * 1024 * 1024 }`。現在の送信経路は添付 UI がなく、`size_bytes` は本文長ベースで評価される。 |
| SSA プロファイル信頼開始 | 実効 10 通 / モジュール説明は 30+ 通 | `is_reliable()` は `sample_count >= 10`。ファイル冒頭の説明は「30+ 通」で、実効と異なる。 |
| SSA 警告しきい値 | Low 0.40 / Medium 0.60 / High 0.75 | `warning_level`。Low は警告疲れ回避で UI へ出さない。 |
| SSA プロファイル保持 | メモリキャッシュ 1,000 送信者 / settings テーブルへ永続化 | `MAX_STYLE_PROFILES`。新規送信者はキャッシュ満杯時に追加しない。永続化は `style_profile:{sender}` キーへの JSON 保存で、失敗時は警告処理を続行する best-effort。 |
| PCR アラート | 3 通以上 | `CampaignGroup::is_alertable()`。 |
| PCR 保持期間 | 30 日 | `CampaignRadar::new()` の `retention: Duration::from_secs(30 * 24 * 3600)`。 |
| SQLCipher パラメータ | PAGE_SIZE 4096 / KDF_ITER 256,000 / HMAC_SHA512 / PBKDF2_HMAC_SHA512 | `SqlCipherParams`。暗号アルゴリズムの説明は AES-256。 |
| HTML スマグリング検査 | 先頭 4 MiB | `html_smuggling.rs` の `MAX_HTML_BYTES`。 |
| SVG 検査 | 先頭 512 KiB | `svg_guard.rs` の `MAX_SCAN_BYTES`。 |
| メモリ汚染正規化 | 実装あり | `kaname_memory_guard::normalize_for_matching*`。ユーザー操作可能な上限ではない。 |

---

## 4. 確かめ方

### 4.1 この地図全体の再確認

```bash
# ルートに FEATURE-MAP.md を置いても壊れないことの事前確認に使った検索
rg -n 'FEATURE-MAP|FEATURE_MAP|feature-map' .
rg -n 'read_dir|try_exists|exists\(|README\.md|CLAUDE\.md|CHANGELOG\.md' crates e2e scripts

# Rust 全テスト
cargo nextest run --workspace

# TypeScript 単体テスト
npm run test:unit

# Playwright E2E (Tauri IPC は e2e/tauri-mock.ts でモック)
npm run test:e2e

# まとめて
make test
make test-e2e
```

### 4.2 機能別の再現

| 対象 | 再確認方法 |
|---|---|
| 起動初期化 | `npm run test:e2e` の「起動時に履歴DB・オンボーディング判定・ヘルスチェックが呼ばれる」。コード側は `src/main.tsx` の `onMount`。 |
| 受信トレイ一覧 | `npm run test:e2e` の「メールボックスとメール一覧が表示される」。実サーバでは `make mock` でモックを起動し、接続画面から JMAP セッションを張る手順が必要（モックの接続情報は `kaname-mockserver` を確認）。 |
| BEC 警告 | `npm run test:e2e` の「DANGEROUS メールに『危険』バッジと警告バナーが出る」。Rust ロジックは `cargo nextest run -p kaname-bec`。 |
| 検索 | `npm run test:e2e` の「検索欄で mail_search が呼ばれ結果が表示される」。 |
| 作成送信 | `npm run test:e2e` の「作成画面から mail_send が正しい引数で呼ばれる」。実送信は JMAP サーバ必須。 |
| オフライン fallback | `npm run test:e2e` の「mail_fetch 失敗時は保存済みメールにフォールバックする」。 |
| 言語切替 | `npm run test:e2e` の「設定画面で日本語と英語を切り替えると表示が変わる」。 |
| アクセシビリティ | `npm run test:a11y`。 |
| `.eml` 解析 | UI で「ファイル解析」→ `.eml` パス →「1通を解析」。コマンド面は `cargo nextest run -p kaname-ui mail_import_eml` 系テスト、解析器は `cargo nextest run -p kaname-render`。 |
| フォルダ解析 / PCR | UI で「ファイル解析」→ フォルダパス →「フォルダを一括解析」。PCR 単体は `cargo nextest run -p kaname-radar`。 |
| 添付検査 | `cargo nextest run -p kaname-render scan_attachment` 系テスト。UI ではサーバメール詳細の添付「ダウンロード」。 |
| OOBV | `cargo nextest run -p kaname-oobv`。UI では OOBV 推奨のあるメールを開き「電話で確認を開始」。 |
| DLP | `cargo nextest run -p kaname-dlp`。UI では作成画面に機微情報を入れて送信を押す。 |
| MLS | `cargo nextest run -p kaname-mls`。UI ではセキュリティ画面で初期化し、KeyPackage 交換後に作成画面で暗号化送信。実機の 2 アカウント間確認は未検証。 |
| 監査証跡 | セキュリティ画面上部の「監査証跡」で `chain_valid` とイベントを見る。Store/監査は `cargo nextest run -p kaname-store`。 |
| AI モデル状態 | セキュリティ画面「🤖 ローカル AI モデル」。モデル未取得時は missing と約 2.4GB の表示。ダウンロードは実ネットワークと公式 SHA-256 が必要。 |
| 上限定数 | 上表の識別子を `rg -e MAX_EML_BYTES -e MAX_SCAN_DEPTH -e MAX_SCAN_FILES -e MAX_VERIFY_ATTEMPTS -e MAX_MODEL_DOWNLOAD_BYTES -e Thresholds -e MAX_STYLE_PROFILES crates src` で再検索する。 |

### 4.3 未検証・未確認のまま残す項目

- 実機の Tauri デスクトップアプリでの操作時間・クリック計測は未検証。操作数はコードとテスト操作列から数えた設計上の値。
- 実 JMAP サーバに対する接続・受信・送信・添付ダウンロードの成功は未検証。E2E は IPC モックであり、実サーバではない。
- 2 アカウント間での MLS KeyPackage 交換から復号までの end-to-end は未検証。
- `kaname-sandbox` は設計上 Firecracker microVM を想定しているが、添付再生が製品 UI から実際に microVM で動くことは未確認。現行の添付ダウンロード経路は検査 + 隔離保存であり、危険添付は保存しない。
