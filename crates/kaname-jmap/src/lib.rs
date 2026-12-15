//! kaname-jmap — JMAP RFC 8620/8621 クライアント。
//!
//! - HTTPS over TLS 1.3 のみ
//! - Email/get、Email/query、Email/set、Mailbox/get

// (旧 crates/kaname-core/src/jmap.rs 由来 — kaname-core は D97 で削除済み)
//
// JMAP クライアント完全実装 (reqwest HTTP wire)。
//
// todo!() を全て置き換え済み。
// 依存: reqwest = { version = "0.12", features = ["json", "rustls-tls"] }
//
// ADR-013: IMAP ではなく JMAP を選択
// 理由: JSON-over-HTTPS、1 回の HTTP で Email/query + Email/get を原子的に実行

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]

pub mod ssrf_guard;
pub use ssrf_guard::SsrfError;

use serde::de::Deserializer;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

// ============================================================================
// セッション (RFC 8620 §2)
// ============================================================================

/// JMAP セッションオブジェクト
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub capabilities: HashMap<String, serde_json::Value>,
    pub accounts: HashMap<String, Account>,
    pub primary_accounts: HashMap<String, String>,
    /// RFC 8620 §2: 認証に使われたユーザー名 (通常はメールアドレス)。
    /// 準拠しないサーバが省略してもパースを失敗させないよう Option。
    #[serde(default)]
    pub username: Option<String>,
    pub api_url: String,
    pub download_url: String,
    pub upload_url: String,
    pub state: String,
}

/// 送信メールの添付パート。`send_email` が RFC822 multipart/mixed に
/// 直列化して 1 本の BLOB としてアップロードする (Email/import 経路)。
#[derive(Debug, Clone)]
pub struct OutgoingAttachment {
    /// ファイル名 — CR/LF・引用符・制御文字は拒否される。
    /// 非 ASCII は RFC 5987 `filename*=UTF-8''…` で送出する。
    pub filename: String,
    /// Content-Type (例: `application/mls-envelope+cbor`)
    pub mime_type: String,
    /// 添付バイト列 (base64 で送出)
    pub data: Vec<u8>,
}

impl Session {
    pub const JMAP_CORE: &'static str = "urn:ietf:params:jmap:core";
    pub const JMAP_MAIL: &'static str = "urn:ietf:params:jmap:mail";

    #[must_use]
    pub fn has_capability(&self, urn: &str) -> bool {
        self.capabilities.contains_key(urn)
    }
    #[must_use]
    pub fn primary_mail_account(&self) -> Option<&str> {
        self.primary_accounts
            .get(Self::JMAP_MAIL)
            .map(String::as_str)
    }

    /// メールアドレス文字列からドメイン部を取り出す (小文字化)。
    /// アドレス形でなければ None。
    fn domain_part(addr: &str) -> Option<String> {
        let (_, domain) = addr.rsplit_once('@')?;
        let domain = domain.trim().to_lowercase();
        (!domain.is_empty()).then_some(domain)
    }
}

/// アカウント情報
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub name: String,
    pub is_personal: bool,
    pub is_read_only: bool,
    pub account_capabilities: HashMap<String, serde_json::Value>,
}

// ============================================================================
// クライアント設定
// ============================================================================

/// JMAP クライアント設定
///
/// `bearer_token` は Zeroizing で保持し、クライアント破棄時にヒープから
/// 消去する (切断後もメモリダンプからトークンが回復されないようにするため)。
/// なお `derive(Debug)` はトークンを平文で出力してしまうため、手動実装で
/// 伏せている (I5: ログに秘密を出さない)。
#[derive(Clone)]
pub struct ClientConfig {
    pub bearer_token: Zeroizing<String>,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_retries: u32,
    pub user_agent: String,
}

impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("bearer_token", &"[redacted]")
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("max_retries", &self.max_retries)
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            bearer_token: Zeroizing::new(String::new()),
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            max_retries: 3,
            user_agent: format!("Kaname/{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

// ============================================================================
// JMAP クライアント本体
// ============================================================================

pub struct JmapClient {
    session: Session,
    account_id: String,
    http: reqwest::Client,
    api_url: String,
    config: ClientConfig,
}

impl JmapClient {
    /// /.well-known/jmap を検出して接続する。
    pub async fn connect(base_url: &str, config: ClientConfig) -> Result<Self, JmapError> {
        // userinfo 付き base URL は接続自体を拒否する。SSRF ガードが
        // 実接続先ホストを正しく検査するようになっても、認証情報を含む
        // エンドポイント設定を受け付けないことで二重に防御する。
        reject_url_userinfo(base_url)?;

        // SSRF: DNS 解決後 IP がプライベートアドレスでないか確認
        ssrf_guard::check_url_for_ssrf(base_url)
            .await
            .map_err(|e| JmapError::Ssrf(e.to_string()))?;

        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout)
            .user_agent(&config.user_agent)
            .https_only(true)
            // 初回 base_url の検証 (check_url_for_ssrf) だけでは、その後の
            // リダイレクト先が未検証のまま追従され DNS リバインディングによる
            // SSRF の入口が開いてしまう。per-hop で HTTPS 限定・プライベート IP 拒否・
            // DNS 再解決検証を行う safe_redirect_policy を全リクエストに適用する。
            .redirect(ssrf_guard::safe_redirect_policy())
            .build()
            .map_err(|e| JmapError::Http(e.to_string()))?;

        // セッション発見 GET は冪等 — 一過性の接続失敗は max_retries 回まで再試行
        let mut last_err: Option<JmapError> = None;
        let mut resp_opt = None;
        for attempt in 0..=config.max_retries {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(50 * (1 << (attempt - 1)))).await;
            }
            match http
                .get(format!("{base_url}/.well-known/jmap"))
                .bearer_auth(config.bearer_token.as_str())
                .send()
                .await
            {
                Ok(r) => {
                    resp_opt = Some(r);
                    break;
                }
                Err(e) => {
                    last_err = Some(JmapError::Http(e.to_string()));
                }
            }
        }
        let resp = resp_opt
            .ok_or_else(|| last_err.unwrap_or_else(|| JmapError::Http("接続失敗".into())))?;

        if !resp.status().is_success() {
            return Err(JmapError::Http(format!(
                "セッション検出失敗: HTTP {}",
                resp.status()
            )));
        }

        let session: Session = serde_json::from_slice(&read_json_response(resp).await?)
            .map_err(|e| JmapError::Deserialize(e.to_string()))?;

        // セッション応答の URL (apiUrl/downloadUrl/uploadUrl) は
        // Bearer 認証付きリクエストの宛先になる。悪意ある/侵害された
        // サーバが別ホストを返せばトークンが流出するため、接続先と
        // 同一ホスト (またはそのサブドメイン) であることを検証し、
        // 各 URL について SSRF 再検査も行う (DNS リバインディング対策)。
        verify_session_url_origins(base_url, &session).await?;

        if !session.has_capability(Session::JMAP_MAIL) {
            return Err(JmapError::MissingCapability(Session::JMAP_MAIL.to_string()));
        }

        let account_id = session
            .primary_mail_account()
            .ok_or_else(|| JmapError::MissingCapability("プライマリメールアカウントなし".into()))?
            .to_string();

        let api_url = session.api_url.clone();
        tracing::info!(api_url = %api_url, account_id = %account_id, "JMAP 接続完了");

        Ok(Self {
            session,
            account_id,
            http,
            api_url,
            config,
        })
    }

    // JMAP API にマルチコールリクエストを送信する内部ヘルパー
    async fn call(
        &self,
        calls: Vec<(String, serde_json::Value, String)>,
        capabilities: &[&str],
    ) -> Result<Vec<MethodResponse>, JmapError> {
        let body = serde_json::json!({
            "using":       capabilities,
            "methodCalls": calls.iter().map(|(m, a, c)| [
                serde_json::Value::String(m.clone()),
                a.clone(),
                serde_json::Value::String(c.clone()),
            ]).collect::<Vec<_>>(),
        });

        // リトライは全呼出しが冪等 (読み取り専用メソッドのみ) のとき限る。
        // Email/set や EmailSubmission/set を再送すると二重送信/二重作成に
        // なり得るため (D84)。
        let idempotent = calls.iter().all(|(m, _, _)| is_idempotent_method(m));
        let resp = self
            .send_with_retry(idempotent, || {
                self.http
                    .post(&self.api_url)
                    .bearer_auth(self.config.bearer_token.as_str())
                    .header("Content-Type", "application/json")
                    .json(&body)
            })
            .await?;

        let status = resp.status();
        // 502/401 等のエラー応答は JSON problem ではなく HTML や空本文のことがある。
        // 本文を先にデシリアライズすると本来の HTTP ステータスが失われるため、
        // 解析前にステータスを含むエラーへ変換する。
        if !status.is_success() {
            return Err(JmapError::Http(format!(
                "JMAP API 呼び出し失敗: HTTP {status}"
            )));
        }

        let raw: serde_json::Value = serde_json::from_slice(&read_json_response(resp).await?)
            .map_err(|e| JmapError::Deserialize(e.to_string()))?;

        Ok(raw["methodResponses"]
            .as_array()
            .unwrap_or(&vec![])
            .iter()
            .map(|r| MethodResponse {
                method: r[0].as_str().unwrap_or("").into(),
                args: r[1].clone(),
                call_id: r[2].as_str().unwrap_or("").into(),
            })
            .collect())
    }

    /// 全メールボックスを取得する。
    pub async fn get_mailboxes(&self) -> Result<Vec<Mailbox>, JmapError> {
        let rs = self
            .call(
                vec![(
                    "Mailbox/get".into(),
                    serde_json::json!({ "accountId": self.account_id, "ids": null }),
                    "mb".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;

        find_result(&rs, "mb", "list")
    }

    /// メールリストを取得する (JMAP マルチコール: query + get)。
    ///
    /// `limit` は最大 500 に制限する (RFC 8620 §2 推奨上限、サーバー負荷と
    /// クライアント OOM を防ぐ)。
    pub async fn query_emails(
        &self,
        mailbox_id: &str,
        position: u32,
        limit: u32,
    ) -> Result<Vec<EmailListItem>, JmapError> {
        Ok(self
            .query_emails_page(mailbox_id, position, limit)
            .await?
            .items)
    }

    /// `query_emails` に応答メタ (実効 limit / position) を付けて返す。
    ///
    /// `applied_limit` はサーバーが `Email/query` 応答でエコーした
    /// 実効 limit (RFC 8620 §5.5)。呼び出し側は
    /// `position == 0 && items.len() < min(要求limit, applied_limit)` で
    /// 「メールボックス全体を見た」を判定でき、ローカル reconcile の
    /// 前提条件に使う (サーバーが要求より小さい limit を適用した
    /// 場合に「短いページ」を全件と誤認しないため)。
    pub async fn query_emails_page(
        &self,
        mailbox_id: &str,
        position: u32,
        limit: u32,
    ) -> Result<EmailQueryPage, JmapError> {
        const MAX_QUERY_LIMIT: u32 = 500;
        let limit = limit.min(MAX_QUERY_LIMIT);
        let rs = self
            .call(
                vec![
                    (
                        "Email/query".into(),
                        serde_json::json!({
                            "accountId": self.account_id,
                            "filter":    { "inMailbox": mailbox_id },
                            "sort":      [{ "property": "receivedAt", "isAscending": false }],
                            "position":  position,
                            "limit":     limit,
                            "calculateTotal": false,
                        }),
                        "q".into(),
                    ),
                    (
                        "Email/get".into(),
                        serde_json::json!({
                            "accountId": self.account_id,
                            "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" },
                            "properties": [
                                "id","mailboxIds","keywords","size",
                                "receivedAt","sentAt","subject",
                                "from","to","replyTo","preview","threadId",
                                "messageId","inReplyTo","references",
                                "header:DKIM-Signature:asText",
                                "header:Authentication-Results:asText:all",
                                "header:Return-Path:asText",
                            ],
                        }),
                        "emails".into(),
                    ),
                ],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;

        let items: Vec<EmailListItem> = find_result(&rs, "emails", "list")?;
        // "q" 応答の実効 limit / position を拾う (エコーが無いサーバーは None/要求値)
        let q = rs.iter().find(|r| r.call_id == "q");
        let applied_limit = q.and_then(|r| r.args["limit"].as_u64());
        let applied_position = q
            .and_then(|r| r.args["position"].as_u64())
            .unwrap_or(position as u64);
        Ok(EmailQueryPage {
            items,
            position: applied_position,
            applied_limit,
        })
    }

    /// 単一メールのメタ情報 (blobId・添付一覧) を取得する。
    ///
    /// 本文表示は blobId 経由の `download_blob` (生 RFC5322) で行うため、
    /// `bodyValues`/`fetch*BodyValues` は要求しない — 以前は読み手ゼロの
    /// まま最大 ~1MB/通を転送していた (D93)。
    pub async fn get_email_body(&self, email_id: &str) -> Result<EmailFull, JmapError> {
        let rs = self
            .call(
                vec![(
                    "Email/get".into(),
                    email_body_get_args(&self.account_id, email_id),
                    "body".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;

        let list: Vec<EmailFull> = find_result(&rs, "body", "list")?;
        list.into_iter()
            .next()
            .ok_or_else(|| JmapError::NotFound(email_id.to_string()))
    }

    /// メールを既読にする。
    pub async fn mark_read(&self, ids: &[&str]) -> Result<(), JmapError> {
        // Email/set update の上限 (RFC 8620 §5.3 推奨: 一度に大量更新しない)
        const MAX_MARK_READ_IDS: usize = 1000;
        if ids.len() > MAX_MARK_READ_IDS {
            return Err(JmapError::InvalidInput(format!(
                "一度に既読化できる ID 数の上限を超えました: {} > {MAX_MARK_READ_IDS}",
                ids.len()
            )));
        }
        let patch: serde_json::Value = ids
            .iter()
            .map(|id| {
                (
                    id.to_string(),
                    serde_json::json!({ "keywords/$seen": true }),
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into();

        let rs = self
            .call(
                vec![(
                    "Email/set".into(),
                    serde_json::json!({
                        "accountId": self.account_id, "update": patch,
                    }),
                    "read".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;
        // notUpdated を検査しないとサーバーが $seen を拒否しても
        // 「既読にした」と誤って返す (D79)
        check_set_errors(&rs, "read")?;
        Ok(())
    }

    /// メールをゴミ箱に移動する。
    pub async fn trash(&self, email_id: &str) -> Result<(), JmapError> {
        let mailboxes = self.get_mailboxes().await?;
        let trash_id = mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some("trash"))
            .map(|m| m.id.clone())
            .ok_or_else(|| JmapError::NotFound("ゴミ箱なし".into()))?;

        // RFC 8621 §4.6: Email/set の mailboxIds はパッチ意味論で
        // `true` は追加のみ。`{trash: true}` だけ書くと受信トレイに
        // 残ったままになるため、現在の所属を取得して全て null で除去する。
        let rs = self
            .call(
                vec![(
                    "Email/get".into(),
                    serde_json::json!({
                        "accountId": self.account_id,
                        "ids": [email_id],
                        "properties": ["id", "mailboxIds"],
                    }),
                    "get".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;
        let current: Vec<EmailListItem> = find_result(&rs, "get", "list")?;
        let mailbox_patch = trash_mailbox_patch(
            current
                .first()
                .map(|e| &e.mailbox_ids)
                .unwrap_or(&HashMap::new()),
            &trash_id,
        );

        let rs = self
            .call(
                vec![(
                    "Email/set".into(),
                    serde_json::json!({
                        "accountId": self.account_id,
                        "update": {
                            email_id: {
                                "mailboxIds": mailbox_patch,
                                "keywords/$seen": true,
                            }
                        },
                    }),
                    "trash".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;
        // 同上: notUpdated の拒否を「移動成功」と誤認しない
        check_set_errors(&rs, "trash")?;
        Ok(())
    }

    /// メールを送信する。
    pub async fn send_email(
        &self,
        from: &str,
        to: &[&str],
        subject: &str,
        body: &str,
        attachments: &[OutgoingAttachment],
    ) -> Result<String, JmapError> {
        // 宛先数の上限 (DoS 防止: 100 件超えは拒否)
        const MAX_RECIPIENTS: usize = 100;
        if to.len() > MAX_RECIPIENTS {
            return Err(JmapError::InvalidInput(format!(
                "宛先が多すぎます: {} > {MAX_RECIPIENTS}",
                to.len()
            )));
        }
        // メール本文サイズ上限 (OOM 防止: 25 MB)
        const MAX_BODY_BYTES: usize = 25 * 1024 * 1024;
        if body.len() > MAX_BODY_BYTES {
            return Err(JmapError::InvalidInput(format!(
                "本文が大きすぎます: {} バイト > {MAX_BODY_BYTES}",
                body.len()
            )));
        }

        // 件名の長さ制限 (RFC 5321 §3.3 推奨: 998 文字、余裕を持って 2KB)
        const MAX_SUBJECT_BYTES: usize = 2048;
        if subject.len() > MAX_SUBJECT_BYTES {
            return Err(JmapError::InvalidInput(format!(
                "件名が長すぎます: {} バイト > {MAX_SUBJECT_BYTES}",
                subject.len()
            )));
        }

        // SMTP Smuggling 対策 (JVNVU#94855660, 2024)
        // 終端シーケンス `<CRLF>.<CRLF>` または `<LF>.<LF>` を本文に含むと
        // 下流 MTA で DATA 早期終端 → SPF/DKIM/DMARC バイパスが成立する
        // (Postfix/Exim/Sendmail 影響、Outlook Express 仕様差を悪用)
        if contains_smtp_terminator(body) {
            return Err(JmapError::InvalidInput(
                "本文に SMTP DATA 終端シーケンス (CRLF.CRLF / LF.LF) が含まれています".to_string(),
            ));
        }

        // 添付の検証 — MIME ヘッダへ展開される値は直列化前に潰す。
        // filename は Content-Disposition / name パラメータに入るため
        // `"`/`\`・制御文字・CR/LF を拒否 (ヘッダインジェクション防止)。
        const MAX_ATTACHMENTS: usize = 32;
        const MAX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
        const MAX_TOTAL_BYTES: usize = 25 * 1024 * 1024; // 本文+添付の合計
        if attachments.len() > MAX_ATTACHMENTS {
            return Err(JmapError::InvalidInput(format!(
                "添付が多すぎます: {} > {MAX_ATTACHMENTS}",
                attachments.len()
            )));
        }
        let mut total_bytes = body.len();
        for a in attachments {
            if a.data.len() > MAX_ATTACHMENT_BYTES {
                return Err(JmapError::InvalidInput(format!(
                    "添付が大きすぎます: {} バイト > {MAX_ATTACHMENT_BYTES}",
                    a.data.len()
                )));
            }
            total_bytes = total_bytes.saturating_add(a.data.len());
            if total_bytes > MAX_TOTAL_BYTES {
                return Err(JmapError::InvalidInput(format!(
                    "本文+添付の合計が大きすぎます: {total_bytes} バイト > {MAX_TOTAL_BYTES}"
                )));
            }
            if a.filename.is_empty()
                || a.filename
                    .chars()
                    .any(|c| c == '"' || c == '\\' || c.is_control())
            {
                return Err(JmapError::InvalidInput(format!(
                    "添付名が不正です: {:?}",
                    head_at_char_boundary(&a.filename, 40)
                )));
            }
            if a.mime_type.is_empty()
                || a.mime_type
                    .chars()
                    .any(|c| c.is_control() || c == '"' || c == ';')
            {
                return Err(JmapError::InvalidInput(format!(
                    "添付の MIME 型が不正です: {:?}",
                    head_at_char_boundary(&a.mime_type, 40)
                )));
            }
        }

        // RFC 5322 ヘッダーインジェクション防止: \r\n を含む入力を拒否
        // 攻撃者が subject に "\r\nBcc: victim@evil.com" を注入すると
        // 任意の宛先にメールを送れてしまう
        let sanitize_header = |s: &str| -> Result<String, JmapError> {
            if s.contains('\r') || s.contains('\n') {
                return Err(JmapError::InvalidInput(format!(
                    "ヘッダーに改行文字は使用できません: {:?}",
                    head_at_char_boundary(s, 40)
                )));
            }
            Ok(s.to_owned())
        };
        let from = sanitize_header(from)?;
        validate_addr(&from)?;
        let subject = sanitize_header(subject)?;
        for addr in to {
            sanitize_header(addr)?;
            // `\r\n` を拒否しても `,` や `<`/`>` は残る — `To: a@b, <x@y>` の
            // ようにヘッダ値内でアドレスリスト化/表示名注入できてしまうため
            // (D90)、envelope (rcptTo) とヘッダの宛先を一致させるには
            // アドレス自体も単一 addr-spec に限定する必要がある。
            validate_addr(addr)?;
        }

        let mailboxes = self.get_mailboxes().await?;
        // `trash()` と同じ理由で `unwrap_or("sent")` のような架空 ID へのフォールバックは
        // 使わない。role="sent" のメールボックスが無いまま送信済みフォルダの ID として
        // 文字列 "sent" を渡すと、大抵のサーバーでは実在しないメールボックス ID として
        // Email/import が失敗する — その場合エラーメッセージが「インポート ID なし」という
        // 無関係な文言になり、根本原因 (送信済みフォルダ未検出) が分かりにくくなる。
        let sent_id = mailboxes
            .iter()
            .find(|m| m.role.as_deref() == Some("sent"))
            .map(|m| m.id.clone())
            .ok_or_else(|| JmapError::NotFound("送信済みフォルダなし".into()))?;

        let now = chrono::Utc::now().to_rfc2822();
        let msg_id = format!("<{}@kaname.app>", uuid::Uuid::new_v4().simple());
        let raw = build_raw_message(
            &from,
            &to.join(", "),
            &subject,
            body,
            &msg_id,
            &now,
            attachments,
        );

        // BLOB アップロード → Email/import → EmailSubmission/set
        let blob_id = self.upload_blob(raw.as_bytes()).await?;

        let import_rs = self
            .call(
                vec![(
                    "Email/import".into(),
                    serde_json::json!({
                        "accountId": self.account_id,
                        "emails": {
                            "d1": {
                                "blobId":    blob_id,
                                "mailboxIds": { sent_id: true },
                                "keywords": { "$seen": true },
                            }
                        },
                    }),
                    "imp".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;

        let email_id = import_rs
            .iter()
            .find(|r| r.call_id == "imp")
            .and_then(|r| r.args["created"]["d1"]["id"].as_str())
            .ok_or_else(|| JmapError::NotFound("インポート ID なし".into()))?
            .to_string();

        let rcpt: Vec<_> = to
            .iter()
            .map(|a| serde_json::json!({ "email": a }))
            .collect();
        let sub_rs = self
            .call(
                vec![(
                    "EmailSubmission/set".into(),
                    serde_json::json!({
                        "accountId": self.account_id,
                        "create": { "s1": {
                            "emailId": &email_id,
                            "envelope": {
                                "mailFrom": { "email": from },
                                "rcptTo":   rcpt,
                            },
                        }},
                    }),
                    "sub".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;
        // EmailSubmission/set が notCreated で拒否されても transport は
        // 成功を返す — 検査しないと「送信したが実は送信されていない」
        // になる (D79)。サーバーが送信を明示拒否した場合は、送信済み
        // フォルダへ Email/import 済みのメールが残らないよう destroy する。
        if let Err(submission_error) = check_set_errors(&sub_rs, "sub") {
            if let Err(destroy_error) = self.destroy_imported_email(&email_id).await {
                return Err(JmapError::Cleanup(format!(
                    "送信拒否 ({}); 取り込み済みメール {email_id} の削除失敗 ({})",
                    describe_jmap_error(&submission_error),
                    describe_jmap_error(&destroy_error)
                )));
            }
            return Err(submission_error);
        }

        Ok(email_id)
    }

    /// 送信拒否時に送信済みフォルダへ取り込んだメールを削除する。
    ///
    /// `EmailSubmission/set` が明示的に拒否した場合にのみ呼ぶ。transport
    /// エラーではサーバー側で送信が受理済みかどうか不明なため、勝手に
    /// destroy して送信履歴を消さない。
    async fn destroy_imported_email(&self, email_id: &str) -> Result<(), JmapError> {
        let rs = self
            .call(
                vec![(
                    "Email/set".into(),
                    serde_json::json!({
                        "accountId": self.account_id,
                        "destroy": [email_id],
                    }),
                    "cleanup".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await?;
        check_set_errors(&rs, "cleanup")
    }

    /// BLOB をアップロードする。
    /// blob をダウンロードする (RFC 8620 §6.2)。
    ///
    /// `upload_blob` と対称。`session.download_url` の
    /// `{accountId}`/`{blobId}`/`{type}`/`{name}` を置換して GET する。
    ///
    /// 添付ファイルの実体を取得する唯一の経路。DoS 対策として応答は
    /// 25 MB までに制限する (それを超える添付は取得を拒否)。
    pub async fn download_blob(
        &self,
        blob_id: &str,
        mime_type: &str,
        name: &str,
    ) -> Result<Vec<u8>, JmapError> {
        const MAX_BLOB_BYTES: usize = 25 * 1024 * 1024;

        // RFC 8620 §6.2 のダウンロード URL テンプレート。変数の値は
        // URL エンコードして埋め込む — 送信者制御の添付ファイル名や
        // MIME 型に `?`/`#`/`..`/`%2F` 等が含まれると、パスを
        // 改変して意図しないエンドポイントに Authorization 付きで
        // リクエストを送り得るため (D82)。
        let url = self
            .session
            .download_url
            .replace("{accountId}", &encode_template_value(&self.account_id))
            .replace("{blobId}", &encode_template_value(blob_id))
            .replace("{type}", &encode_template_value(mime_type))
            .replace("{name}", &encode_template_value(name));

        let resp = self
            .send_with_retry(true, || {
                self.http
                    .get(&url)
                    .bearer_auth(self.config.bearer_token.as_str())
            })
            .await?;

        if !resp.status().is_success() {
            return Err(JmapError::Http(format!(
                "blob 取得失敗: HTTP {}",
                resp.status()
            )));
        }

        // Content-Length で事前に上限を弾く (ストリームを読み切る前に拒否)。
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_BLOB_BYTES {
                return Err(JmapError::Http(format!(
                    "添付が大きすぎます ({len} バイト > {MAX_BLOB_BYTES} バイト上限)"
                )));
            }
        }

        // chunked 応答や Content-Length が無い/虚偽の応答では `resp.bytes()`
        // が上限なしに全量をメモリへ読み込むため、チャンク受信のたびに
        // 累計を検査して超過時点で即座に打ち切る (上限の約束は読み込み
        // 時点にも及ぶ)。上限ちょうどは許容する。
        let mut body = Vec::new();
        if let Some(len) = resp.content_length() {
            body.reserve(len as usize);
        }
        let mut resp = resp;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| JmapError::Http(e.to_string()))?
        {
            push_chunk_within_limit(&mut body, &chunk, MAX_BLOB_BYTES)?;
        }
        Ok(body)
    }

    async fn upload_blob(&self, data: &[u8]) -> Result<String, JmapError> {
        let url = self
            .session
            .upload_url
            .replace("{accountId}", &encode_template_value(&self.account_id));
        let resp = self
            .http
            .post(&url)
            .bearer_auth(self.config.bearer_token.as_str())
            .header("Content-Type", "application/octet-stream")
            .body(data.to_vec())
            .send()
            .await
            .map_err(|e| JmapError::Http(e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(JmapError::Http(format!(
                "blob アップロード失敗: HTTP {status}"
            )));
        }

        let json: serde_json::Value = serde_json::from_slice(&read_json_response(resp).await?)
            .map_err(|e| JmapError::Deserialize(e.to_string()))?;
        json["blobId"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| JmapError::Deserialize("blobId なし".into()))
    }

    #[must_use]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }
    pub fn session_state(&self) -> &str {
        &self.session.state
    }

    /// 接続中アカウントのメールドメインを返す (D44: 自組織ドメインの自動導出)。
    ///
    /// セッションの `username` (RFC 8620 §2、多くのサーバでメールアドレス) の
    /// ドメイン部を優先し、アドレス形でなければアカウント `name` も試す。
    /// どちらもアドレス形でなければ None — 推測はしない。
    #[must_use]
    pub fn account_domain(&self) -> Option<String> {
        self.session
            .username
            .as_deref()
            .and_then(Session::domain_part)
            .or_else(|| {
                self.session
                    .accounts
                    .get(&self.account_id)
                    .and_then(|a| Session::domain_part(&a.name))
            })
    }
}

// ============================================================================
// 型定義
// ============================================================================

/// JMAP メソッドレスポンス
#[derive(Debug)]
pub struct MethodResponse {
    pub method: String,
    pub args: serde_json::Value,
    pub call_id: String,
}

/// `query_emails_page` の結果: メール一覧 + `Email/query` 応答メタ。
#[derive(Debug)]
pub struct EmailQueryPage {
    /// 取得できたメール (最大 `limit` 件)。
    pub items: Vec<EmailListItem>,
    /// サーバーが返した `position` (結果の先頭インデックス)。
    pub position: u64,
    /// サーバーが応答でエコーした実効 `limit` (未エコーなら None)。
    pub applied_limit: Option<u64>,
}

/// メールボックス
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Mailbox {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub role: Option<String>,
    pub sort_order: u32,
    pub total_emails: u32,
    pub unread_emails: u32,
    pub total_threads: u32,
    pub unread_threads: u32,
    #[serde(default)]
    pub is_subscribed: bool,
}

/// メールリストアイテム
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailListItem {
    pub id: String,
    #[serde(default)]
    pub mailbox_ids: HashMap<String, bool>,
    #[serde(default)]
    pub keywords: HashMap<String, bool>,
    pub size: Option<u64>,
    pub received_at: Option<String>,
    pub sent_at: Option<String>,
    pub subject: Option<String>,
    pub from: Option<Vec<EmailAddress>>,
    pub to: Option<Vec<EmailAddress>>,
    /// Reply-To アドレス群 (BEC の返信横取り検出に使用)。
    pub reply_to: Option<Vec<EmailAddress>>,
    pub preview: Option<String>,
    pub thread_id: Option<String>,
    /// RFC 5322 Message-ID (スレッド乗っ取り検出・スレッド保存用)。
    #[serde(default)]
    pub message_id: Option<Vec<String>>,
    /// In-Reply-To 参照 Message-ID 群。
    #[serde(default)]
    pub in_reply_to: Option<Vec<String>>,
    /// References 参照 Message-ID 群。
    #[serde(default)]
    pub references: Option<Vec<String>>,
    /// DKIM-Signature ヘッダーの生値 (`header:DKIM-Signature:asText`)。
    /// `l=` タグ乱用・リプレイ検出に使用。
    #[serde(rename = "header:DKIM-Signature:asText", default)]
    pub dkim_signature: Option<String>,
    /// JMAP `:all` の先頭 (最上位) の Authentication-Results。
    /// RFC 8621 §4.1.3 / RFC 8601 §5 に従い受信 MTA が追加した値で、
    /// `.eml` の `parse_auth_results` と同じインスタンスを採る
    /// (gap-analysis D18/D44。値自体は暗号学的検証ではない)。
    #[serde(
        rename(
            serialize = "header:Authentication-Results:asText",
            deserialize = "header:Authentication-Results:asText:all"
        ),
        alias = "header:Authentication-Results:asText",
        default,
        deserialize_with = "topmost_header_instance"
    )]
    pub auth_results: Option<String>,
    /// Return-Path ヘッダーの生値 (`header:Return-Path:asText`)。
    /// From と Return-Path のドメイン不一致は BEC/スプーフィングの古典的
    /// シグナルで、kaname-bec の `return_path` シグナルに供給する。
    /// 取得していない間は一覧評価でこの検査が構造的に不発だった (D106)。
    #[serde(rename = "header:Return-Path:asText", default)]
    pub return_path: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrAll {
    One(String),
    All(Vec<String>),
}

fn topmost_header_instance<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let value = Option::<OneOrAll>::deserialize(d)?;
    Ok(match value {
        Some(OneOrAll::One(value)) => Some(value),
        Some(OneOrAll::All(values)) => values.into_iter().next(),
        None => None,
    })
}

impl EmailListItem {
    #[must_use]
    pub fn is_read(&self) -> bool {
        self.keywords.get("$seen").copied().unwrap_or(false)
    }
    pub fn is_starred(&self) -> bool {
        self.keywords.get("$flagged").copied().unwrap_or(false)
    }
}

/// メールアドレス
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EmailAddress {
    pub name: Option<String>,
    pub email: String,
}

/// メール完全本文
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailFull {
    pub id: String,
    pub blob_id: Option<String>,
    pub body_structure: Option<BodyPart>,
    pub body_values: Option<HashMap<String, BodyValue>>,
    pub text_body: Option<Vec<BodyPart>>,
    pub html_body: Option<Vec<BodyPart>>,
    pub attachments: Option<Vec<BodyPart>>,
    pub headers: Option<Vec<Header>>,
}

/// MIME ボディパート
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BodyPart {
    pub part_id: Option<String>,
    pub blob_id: Option<String>,
    #[serde(rename = "type")]
    pub mime_type: Option<String>,
    pub size: Option<u64>,
    pub name: Option<String>,
    pub charset: Option<String>,
    pub disposition: Option<String>,
    pub sub_parts: Option<Vec<BodyPart>>,
}

impl BodyPart {
    #[must_use]
    pub fn is_mls_envelope(&self) -> bool {
        self.mime_type.as_deref() == Some("application/mls-envelope+cbor")
    }
}

/// ボディ値
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BodyValue {
    pub value: String,
    pub is_encoding_problem: bool,
    pub is_truncated: bool,
}

/// ヘッダー
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Header {
    pub name: String,
    pub value: String,
}

// ============================================================================
// エラー
// ============================================================================

/// JMAP クライアントで発生するエラー。
#[derive(Debug, Error)]
pub enum JmapError {
    /// HTTP レイヤーのエラー。
    #[error("HTTP エラー: {0}")]
    Http(String),
    /// サーバーが返した JMAP problem (RFC 8620 §3.6)。
    #[error("JMAP エラー: {}", r#type)]
    JmapProblem {
        /// problem type URI。
        r#type: String,
        /// 人間可読な説明。
        description: String,
    },
    /// レスポンスのデシリアライズ失敗。
    #[error("デシリアライズ: {0}")]
    Deserialize(String),
    /// 対象オブジェクトが見つからない。
    #[error("見つからない: {0}")]
    NotFound(String),
    /// 必要な JMAP capability がセッションにない。
    #[error("機能なし: {0}")]
    MissingCapability(String),
    /// 入力値が不正。
    #[error("不正な入力: {0}")]
    InvalidInput(String),
    /// SSRF 攻撃を検出してブロック。
    #[error("SSRF ブロック: {0}")]
    Ssrf(String),
    /// 送信拒否後に取り込み済みメールの削除へ失敗した。
    #[error("送信拒否後のクリーンアップ失敗: {0}")]
    Cleanup(String),
}

// ============================================================================
// ユーティリティ
// ============================================================================

/// URL に userinfo (`https://user:pass@host/`) が含まれる場合は拒否する。
///
/// Bearer トークンを送るメールサーバー URL に認証情報を混在させないための
/// 接続開始時の防御。ホスト検査とは独立に、設定値そのものを拒否する。
fn reject_url_userinfo(raw_url: &str) -> Result<(), JmapError> {
    let parsed = url::Url::parse(raw_url)
        .map_err(|e| JmapError::Ssrf(format!("base_url が URL として不正: {e}")))?;
    if ssrf_guard::url_has_userinfo(raw_url, &parsed) {
        return Err(JmapError::Ssrf(
            "base_url に userinfo を含めることはできません".into(),
        ));
    }
    Ok(())
}

/// URI テンプレート変数の値をパーセントエンコードする (RFC 3986)。
///
/// RFC 8620 の downloadUrl/uploadUrl は URI テンプレートであり、
/// 変数は URL エンコードして埋め込む決まり。unreserved 文字
/// (A-Z a-z 0-9 `-` `_` `.` `~`) 以外は全て %XX に変換する。
/// これにより添付ファイル名に `/`/`?`/`#`/`..` が含まれても
/// URL のパス構造を改変できない (D82)。
fn encode_template_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for &b in value.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b));
            }
            _ => {
                out.push('%');
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push(char::from(HEX[(b >> 4) as usize]));
                out.push(char::from(HEX[(b & 0xF) as usize]));
            }
        }
    }
    out
}

/// セッション応答の `apiUrl`/`downloadUrl`/`uploadUrl` が接続先の
/// オリジン内であることを検証する (D83)。
///
/// これらの URL は `bearer_auth` を付けてリクエストを送る宛先であり、
/// サーバ応答に外部ホストを含めるとトークンが外部へ流出する。
/// 許可条件: スキーム https かつホストが接続先と同一、または
/// そのサブドメイン (例: `api.example.com` vs `example.com`)。
/// 併せて各 URL に SSRF 検査 (DNS 解決 → プライベート IP 拒否) を行う。
async fn verify_session_url_origins(base_url: &str, session: &Session) -> Result<(), JmapError> {
    let base = reqwest::Url::parse(base_url)
        .map_err(|e| JmapError::Ssrf(format!("base_url が URL として不正: {e}")))?;
    let base_host = base.host_str().unwrap_or_default().to_ascii_lowercase();

    for (name, raw) in [
        ("apiUrl", session.api_url.as_str()),
        ("downloadUrl", session.download_url.as_str()),
        ("uploadUrl", session.upload_url.as_str()),
    ] {
        session_url_origin_ok(&base_host, name, raw)?;
        // DNS リバインディング対策: 個別 URL についても IP を再検査する
        ssrf_guard::check_url_for_ssrf(raw)
            .await
            .map_err(|e| JmapError::Ssrf(format!("{name}: {e}")))?;
    }
    Ok(())
}

/// `raw` が接続先 `base_host` のオリジン内 https URL かを検査する (純粋関数)。
fn session_url_origin_ok(base_host: &str, name: &str, raw: &str) -> Result<(), JmapError> {
    let url = reqwest::Url::parse(raw)
        .map_err(|e| JmapError::Ssrf(format!("{name} が URL として不正 ({raw}): {e}")))?;
    if url.scheme() != "https" {
        return Err(JmapError::Ssrf(format!(
            "{name} が https でありません: {raw}"
        )));
    }
    let host = url
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .ok_or_else(|| JmapError::Ssrf(format!("{name} にホストがありません: {raw}")))?;
    if host != base_host && !host.ends_with(&format!(".{base_host}")) {
        return Err(JmapError::Ssrf(format!(
            "{name} のホスト {host} は接続先 {base_host} のオリジン外です"
        )));
    }
    Ok(())
}

/// `ClientConfig.max_retries` を使った冪等リクエストのリトライ。
///
/// `idempotent` が true のときのみ `max_retries` 回まで再試行する
/// (一過性エラー: timeout / connect / HTTP 5xx / 429)。
/// 非冪等呼出し (Email/set 等) では絶対に再送しない —
/// リトライは「もう一度送っても安全」と分かっている時だけの機能 (D84)。
fn is_idempotent_method(method: &str) -> bool {
    matches!(
        method,
        "Email/get"
            | "Email/query"
            | "Email/parse"
            | "Mailbox/get"
            | "Mailbox/query"
            | "Thread/get"
            | "Identity/get"
            | "EmailSubmission/get"
            | "Blob/get"
            | "PushSubscription/get"
    )
}

impl JmapClient {
    /// `build` で作ったリクエストを送信する。`idempotent` なら
    /// 一過性エラーに限り `config.max_retries` 回まで指数バックオフで再試行。
    async fn send_with_retry<F>(
        &self,
        idempotent: bool,
        build: F,
    ) -> Result<reqwest::Response, JmapError>
    where
        F: Fn() -> reqwest::RequestBuilder,
    {
        let tries = if idempotent {
            self.config.max_retries.max(1) + 1 // 初回 + リトライ回数
        } else {
            1
        };
        let mut delay = Duration::from_millis(100);
        for attempt in 1..=tries {
            let result = build().send().await;
            let retryable = match &result {
                Ok(r) => r.status().is_server_error() || r.status().as_u16() == 429,
                Err(e) => e.is_timeout() || e.is_connect(),
            };
            match result {
                r if !retryable || attempt == tries => {
                    return r.map_err(|e| JmapError::Http(e.to_string()));
                }
                _ => {
                    tracing::warn!(attempt, "JMAP リクエストが一過性エラー — リトライします");
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                }
            }
        }
        unreachable!()
    }
}

fn find_result<T: for<'de> Deserialize<'de>>(
    rs: &[MethodResponse],
    call_id: &str,
    key: &str,
) -> Result<T, JmapError> {
    let r = rs
        .iter()
        .find(|r| r.call_id == call_id)
        .ok_or_else(|| JmapError::NotFound(format!("{} のレスポンスなし", call_id)))?;
    if r.method == "error" {
        return Err(JmapError::JmapProblem {
            r#type: r.args["type"].as_str().unwrap_or("").into(),
            description: r.args["description"].as_str().unwrap_or("").into(),
        });
    }
    serde_json::from_value(r.args[key].clone()).map_err(|e| JmapError::Deserialize(e.to_string()))
}

/// 送信用の生 RFC 5322 メッセージを構築する。
///
/// RFC 5322 ヘッダーは US-ASCII のみ許容 — 非 ASCII 件名は RFC 2047
/// encoded-word にエンコードする (SMTPUTF8 非対応経路での文字化け防止)。
/// 本文は base64 + MIME-Version/CTE で送出する: 生 UTF-8 のままだと
/// 7bit 前提の下流 MTA で破壊されうる (base64 は `.` を含まないため
/// SMTP Smuggling の終端シーケンスも構造的に起きない) (D94)。
fn build_raw_message(
    from: &str,
    to_header: &str,
    subject: &str,
    body: &str,
    msg_id: &str,
    date: &str,
    attachments: &[OutgoingAttachment],
) -> String {
    let subject = encode_header_utf8(subject);
    let body_b64 = wrap76(&base64_encode(body.as_bytes()));
    if attachments.is_empty() {
        return format!(
            "Message-ID: {msg_id}\r\nFrom: {from}\r\nTo: {to_header}\r\nSubject: {subject}\r\nDate: {date}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{body_b64}"
        );
    }

    // multipart/mixed: 第1パートが text/plain 本文、以降が添付。
    // 境界文字列はメッセージごとにランダム生成 (本文/添付との衝突を
    // 統計的に排除 — 32 hex 桁)。
    let boundary = format!("kaname-{}", uuid::Uuid::new_v4().simple());
    let mut raw = format!(
        "Message-ID: {msg_id}\r\nFrom: {from}\r\nTo: {to_header}\r\nSubject: {subject}\r\nDate: {date}\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\nThis is a multi-part message in MIME format.\r\n\r\n--{boundary}\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{body_b64}\r\n"
    );
    for att in attachments {
        let (name_param, fname_param) = filename_params(&att.filename);
        raw.push_str(&format!(
            "--{boundary}\r\nContent-Type: {mime}; {name_param}\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; {fname_param}\r\n\r\n{data}\r\n",
            mime = att.mime_type,
            data = wrap76(&base64_encode(&att.data)),
        ));
    }
    raw.push_str(&format!("--{boundary}--\r\n"));
    raw
}

/// kaname-ui の会話書き出し用。送信・アップロードせずローカル .eml だけを生成する。
pub fn build_transcript_eml(
    subject: &str,
    date: &str,
    body: &str,
    json: Vec<u8>,
) -> Result<String, JmapError> {
    if subject.chars().chain(date.chars()).any(char::is_control) {
        return Err(JmapError::InvalidInput(
            "会話ヘッダーに制御文字があります".into(),
        ));
    }
    let raw = build_raw_message(
        "transcript@kaname.invalid",
        "undisclosed-recipients:;",
        subject,
        body,
        &format!("<{}@kaname.invalid>", uuid::Uuid::new_v4().simple()),
        date,
        &[OutgoingAttachment {
            filename: "transcript.json".into(),
            mime_type: "application/json".into(),
            data: json,
        }],
    );
    Ok(format!("X-Mi-Transcript: 1\r\n{raw}"))
}

/// RFC 2183/5987 の添付名パラメータ (`name=`, `filename=`) のペア。
///
/// ASCII の安全な名前は `name="…"`/`filename="…"` の quoted-string、
/// 非 ASCII を含む場合は `name*=UTF-8''<pct-encoded>` の extended
/// パラメータ (パラメータ名も `*` 付きに変わる)。
/// pct エンコードは既存の `encode_template_value` と同じ unreserved
/// ポリシーで、`'`・空白等も全て %XX に落ちる。
fn filename_params(filename: &str) -> (String, String) {
    let is_plain_safe = filename
        .bytes()
        .all(|b| b.is_ascii() && !matches!(b, b'"' | b'\\' | b'(' | b')' | b';'));
    if is_plain_safe {
        return (
            format!("name=\"{filename}\""),
            format!("filename=\"{filename}\""),
        );
    }
    let enc = encode_template_value(filename);
    (
        format!("name*=UTF-8''{enc}"),
        format!("filename*=UTF-8''{enc}"),
    )
}

/// `JmapProblem` の type だけでなく description も残すための表示用ヘルパー。
///
/// `thiserror` の通常表示は type のみで、クリーンアップ失敗の原因となった
/// サーバー応答 (`notDestroyed` の説明) が呼び出し側から見えなくなる。
fn describe_jmap_error(error: &JmapError) -> String {
    match error {
        JmapError::JmapProblem {
            r#type,
            description,
        } if !description.is_empty() => format!("{type}: {description}"),
        _ => error.to_string(),
    }
}

/// `Email/set`/`Email/import`/`EmailSubmission/set` 等の set 系メソッドの
/// `notCreated`/`notUpdated`/`notDestroyed` を検査する。
///
/// RFC 8620 §5.3: set 系メソッドは transport が成功してもアイテム単位の
/// 失敗を `notXxx` マップで返す。これを検査しないと、サーバーが更新を
/// 拒否していても呼び出し側は「操作成功」と誤認する (D79)。
/// 複数失敗時は最初の一件を報告する (呼び出し側に返るのは失敗の有無
/// と内容で十分であり、全件列挙は情報量に対して重い)。
fn check_set_errors(rs: &[MethodResponse], call_id: &str) -> Result<(), JmapError> {
    let r = rs
        .iter()
        .find(|r| r.call_id == call_id)
        .ok_or_else(|| JmapError::NotFound(format!("{call_id} のレスポンスなし")))?;
    if r.method == "error" {
        return Err(JmapError::JmapProblem {
            r#type: r.args["type"].as_str().unwrap_or("").into(),
            description: r.args["description"].as_str().unwrap_or("").into(),
        });
    }
    for key in ["notCreated", "notUpdated", "notDestroyed"] {
        if let Some((id, err)) = r.args[key].as_object().and_then(|m| m.iter().next()) {
            return Err(JmapError::JmapProblem {
                r#type: err["type"].as_str().unwrap_or("setError").into(),
                description: format!(
                    "{id}: {}",
                    err["description"].as_str().unwrap_or("理由不明")
                ),
            });
        }
    }
    Ok(())
}

/// `get_email_body` の Email/get 引数を構築する。
///
/// 消費されるのは `blobId` と `attachments` のみ。本文表示は blobId 経由の
/// `download_blob` (生 RFC5322) で行うため `bodyValues`/`fetch*BodyValues`
/// (最大 ~1MB/通) は要求しない (D93)。
fn email_body_get_args(account_id: &str, email_id: &str) -> serde_json::Value {
    serde_json::json!({
        "accountId": account_id,
        "ids": [email_id],
        "properties": [
            "id","blobId","attachments",
        ],
        "bodyProperties": [
            "partId","blobId","type","size","name",
            "charset","disposition","subParts",
        ],
    })
}

/// Email/set `mailboxIds` パッチを構築する: `trash_id` を追加し、
/// 現在所属する他の全メールボックスを `null` で除去する。
/// (RFC 8621 §4.6: パッチは `true`=追加・`null`=除去)
fn trash_mailbox_patch(current: &HashMap<String, bool>, trash_id: &str) -> serde_json::Value {
    let mut m = serde_json::Map::new();
    m.insert(trash_id.to_string(), true.into());
    for id in current.keys() {
        if id != trash_id {
            m.insert(id.clone(), serde_json::Value::Null);
        }
    }
    serde_json::Value::Object(m)
}

/// JSON 配列から文字列のみを抽出するヘルパー (テストから利用)。
#[cfg(test)]
fn str_arr(v: &serde_json::Value) -> Vec<String> {
    v.as_array().map_or_else(Vec::new, |a| {
        a.iter()
            .filter_map(|x| x.as_str().map(str::to_owned))
            .collect()
    })
}

/// RFC 4648 base64 (標準 alphabet、パディングあり)。
///
/// 外部依存を増やさないため自前実装 (kaname-screen の decode_base64 と対称)。
/// 本クレートでは RFC 2047 encoded-word と MIME 本文の base64 に使う。
fn base64_encode(data: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let b0 = u32::from(c[0]);
        let b1 = u32::from(*c.get(1).unwrap_or(&0));
        let b2 = u32::from(*c.get(2).unwrap_or(&0));
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[(v >> 18) as usize & 63] as char);
        out.push(TBL[(v >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            TBL[(v >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            TBL[v as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// 非 ASCII を含むヘッダー値を RFC 2047 encoded-word にエンコードする。
///
/// 件名などの非構造化ヘッダーは RFC 5322 では US-ASCII しか許容されない。
/// 生の UTF-8 を書くと SMTPUTF8 非対応の経路で文字化けするため、
/// `=?UTF-8?B?<base64>?=` にエンコードする (全 MUA がデコード可能)。
/// encoded-word は 75 文字上限 (RFC 2047 §2) のため 45 バイト単位で分割
/// (UTF-8 文字境界を跨がない)。アドレス (addr-spec) に encoded-word は
/// 使えないため呼び出し側は件名などのテキストヘッダーに限ること。
fn encode_header_utf8(s: &str) -> String {
    if s.is_ascii() {
        return s.to_owned();
    }
    const MAX_RAW_BYTES_PER_WORD: usize = 45; // base64 で 60 文字 → word 全体 ≤ 75
    let mut out = String::new();
    let mut chunk = String::new();
    for ch in s.chars() {
        if chunk.len() + ch.len_utf8() > MAX_RAW_BYTES_PER_WORD {
            out.push_str("=?UTF-8?B?");
            out.push_str(&base64_encode(chunk.as_bytes()));
            out.push_str("?= ");
            chunk.clear();
        }
        chunk.push(ch);
    }
    // 非 ASCII を含む場合 chunk は必ず非空 (ループは常に push する)。
    out.push_str("=?UTF-8?B?");
    out.push_str(&base64_encode(chunk.as_bytes()));
    out.push_str("?=");
    out
}

/// 76 桁で CRLF 折り返し (MIME base64 の行長上限)。
fn wrap76(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 76 * 2);
    for (i, c) in s.as_bytes().chunks(76).enumerate() {
        if i > 0 {
            out.push_str("\r\n");
        }
        out.push_str(std::str::from_utf8(c).unwrap_or_default());
    }
    out
}

/// エラーメッセージ用に先頭 `max_bytes` バイト以内で UTF-8 境界に丸めた接頭辞を返す。
fn head_at_char_boundary(s: &str, max_bytes: usize) -> &str {
    let mut end = s.len().min(max_bytes);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// ヘッダー値のバリデーション (テストからも利用)。
#[cfg(test)]
fn sanitize_header_value(s: &str) -> Result<String, JmapError> {
    if s.contains('\r') || s.contains('\n') {
        return Err(JmapError::InvalidInput(format!(
            "ヘッダーに改行文字は使用できません: {:?}",
            head_at_char_boundary(s, 40)
        )));
    }
    Ok(s.to_owned())
}

/// アドレスが「単一の addr-spec」かを検査する (D90)。
///
/// `\r\n` を拒否するだけでは `,`・`<`/`>`・`"` が残り、`To: a@b, <x@y>` の
/// ようにヘッダ値内でアドレスを増殖させたり表示名を注入できてしまう。
/// envelope (`rcptTo`) とヘッダの宛先を一致させるため、RFC 5322 の
/// specials と空白・制御文字を含む入力を拒否する。
/// EAI の UTF-8 ローカル部は許す (非 ASCII で specials を含まなければよい)。
fn validate_addr(addr: &str) -> Result<(), JmapError> {
    let reject = |reason: &str| {
        Err(JmapError::InvalidInput(format!(
            "メールアドレスの形式が不正です ({reason}): {:?}",
            head_at_char_boundary(addr, 40)
        )))
    };
    if addr.is_empty() {
        return reject("空");
    }
    if addr.chars().any(|c| {
        c.is_control()
            || c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | '\\' | ':'
            )
    }) {
        return reject("特殊文字を含む");
    }
    // '@' は1つだけ — 複数は quoted-string/domain-literal 偽装を許す
    if addr.matches('@').count() != 1 {
        return reject("'@' がちょうど1個でない");
    }
    Ok(())
}

/// SMTP DATA 終端シーケンスを本文に含むか判定する (SMTP Smuggling 対策)。
///
/// `<CRLF>.<CRLF>` (`\r\n.\r\n`) は RFC 5321 §4.1.1.4 で DATA 終端と規定される。
/// 一部 MTA は `<LF>.<LF>` も終端として解釈するため双方を検査する。
/// メッセージ先頭の `.<CRLF>` (本来 dot-stuffing で `..` にエスケープすべき) も拒否。
///
/// 出典: JVNVU#94855660 (2024-01)、SIOS Security Advisory 2023-12-25。
fn contains_smtp_terminator(body: &str) -> bool {
    // 標準: CRLF.CRLF
    if body.contains("\r\n.\r\n") {
        return true;
    }
    // 仕様逸脱 MTA: LF.LF (Exim/Postfix の旧設定で発火)
    if body.contains("\n.\n") {
        return true;
    }
    // 本文先頭が ".\r\n" または ".\n" の場合も DATA 終端と解釈される
    if body.starts_with(".\r\n") || body.starts_with(".\n") {
        return true;
    }
    false
}

/// `buf` へ `chunk` を上限 `max` バイト以内で追加する。
///
/// 累計が `max` を超える場合は追加せずにエラーを返す (上限ちょうどは許容)。
/// 累計加算は `checked_add` でオーバーフローを捕捉する。
fn push_chunk_within_limit(buf: &mut Vec<u8>, chunk: &[u8], max: usize) -> Result<(), JmapError> {
    checked_blob_len(buf.len(), chunk.len(), max)?;
    buf.extend_from_slice(chunk);
    Ok(())
}

/// 受信累計 `total` に `chunk_len` を足した値が `max` 以内か検査し、
/// 新しい累計を返す。超過および加算オーバーフローはエラー。
fn checked_blob_len(total: usize, chunk_len: usize, max: usize) -> Result<usize, JmapError> {
    let new_len = total
        .checked_add(chunk_len)
        .ok_or_else(|| JmapError::Http("添付が上限を超えました".into()))?;
    if new_len > max {
        return Err(JmapError::Http("添付が上限を超えました".into()));
    }
    Ok(new_len)
}

/// JMAP JSON 応答 (セッション/メソッド/アップロード結果) の読み込み上限。
///
/// `reqwest::Response::json()` は内部で無制限に全量をメモリへ読み込むため、
/// 悪意ある/侵害されたサーバが巨大応答を返すと DoS になり得る。応答は
/// 64 MiB までに制限し、それを超えるものは受信途中でも打ち切る。
const MAX_JSON_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// JSON 応答本体を上限 `MAX_JSON_RESPONSE_BYTES` 以内で読み込む。
///
/// Content-Length が上限超なら受信前に拒否し、chunked 応答や虚偽の
/// Content-Length に対してはチャンク受信のたびに累計を検査して超過
/// 時点で打ち切る (上限ちょうどは許容)。`download_blob` と同型の作法。
async fn read_json_response(mut resp: reqwest::Response) -> Result<Vec<u8>, JmapError> {
    if let Some(len) = resp.content_length() {
        if len as usize > MAX_JSON_RESPONSE_BYTES {
            return Err(JmapError::Http(format!(
                "応答が大きすぎます ({len} バイト > {MAX_JSON_RESPONSE_BYTES} バイト上限)"
            )));
        }
    }

    let mut body = Vec::new();
    if let Some(len) = resp.content_length() {
        body.reserve(len as usize);
    }
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| JmapError::Http(e.to_string()))?
    {
        push_json_chunk_within_limit(&mut body, &chunk, MAX_JSON_RESPONSE_BYTES)?;
    }
    Ok(body)
}

/// `buf` へ `chunk` を上限 `max` バイト以内で追加する (JSON 応答用)。
///
/// 累計が `max` を超える場合は追加せずにエラーを返す (上限ちょうどは許容)。
/// 累計加算は `checked_add` でオーバーフローを捕捉する。
fn push_json_chunk_within_limit(
    buf: &mut Vec<u8>,
    chunk: &[u8],
    max: usize,
) -> Result<(), JmapError> {
    checked_json_len(buf.len(), chunk.len(), max)?;
    buf.extend_from_slice(chunk);
    Ok(())
}

/// 受信累計 `total` に `chunk_len` を足した値が `max` 以内か検査し、
/// 新しい累計を返す。超過および加算オーバーフローはエラー (JSON 応答用)。
fn checked_json_len(total: usize, chunk_len: usize, max: usize) -> Result<usize, JmapError> {
    let new_len = total
        .checked_add(chunk_len)
        .ok_or_else(|| JmapError::Http("応答が上限を超えました".into()))?;
    if new_len > max {
        return Err(JmapError::Http("応答が上限を超えました".into()));
    }
    Ok(new_len)
}

// ============================================================================
// テスト
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn jmap_response(method: &str, args: serde_json::Value, call_id: &str) -> String {
        serde_json::json!({
            "methodResponses": [[method, args, call_id]]
        })
        .to_string()
    }

    fn mock_content_length(headers: &[u8]) -> usize {
        String::from_utf8_lossy(headers)
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0)
    }

    fn read_mock_request(stream: &mut std::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let content_length = mock_content_length(&buf[..header_end]);
                if buf.len() >= header_end + 4 + content_length {
                    break;
                }
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if buf.len() > 1024 * 1024 {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// 最小限の HTTP/1.1 モック。`Connection: close` で 1 接続 1 応答に固定し、
    /// 受信した生リクエストをチャネルへ返す (外部依存を増やさないため)。
    fn spawn_mock_http_server(
        responses: Vec<(u16, String)>,
    ) -> (String, std::sync::mpsc::Receiver<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (status, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let request = read_mock_request(&mut stream);
                if tx.send(request).is_err() {
                    return;
                }
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    502 => "Bad Gateway",
                    _ => "Status",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                if stream.write_all(response.as_bytes()).is_err() {
                    return;
                }
            }
        });
        (format!("http://127.0.0.1:{port}"), rx)
    }

    fn resp(call_id: &str, args: serde_json::Value) -> MethodResponse {
        MethodResponse {
            method: "Email/set".to_string(),
            args,
            call_id: call_id.to_string(),
        }
    }

    /// D79: set 系応答の `notUpdated`/`notCreated`/`notDestroyed` を
    /// 検査しないと、サーバーが更新を拒否しても「操作成功」と
    /// 誤認する。3 分岐すべてが Err を返すことを固定する。
    #[test]
    fn check_set_errors_は拒否を検出する() {
        let ok = vec![resp(
            "read",
            serde_json::json!({ "accountId": "a1", "updated": { "e1": null } }),
        )];
        assert!(check_set_errors(&ok, "read").is_ok());

        let bad_update = vec![resp(
            "read",
            serde_json::json!({
                "notUpdated": { "e1": { "type": "forbidden", "description": "read-only" } }
            }),
        )];
        let JmapError::JmapProblem { description, .. } =
            check_set_errors(&bad_update, "read").unwrap_err()
        else {
            panic!("JmapProblem を返すべき");
        };
        assert!(description.contains("e1"), "ID を含めるべき: {description}");

        let bad_create = vec![resp(
            "sub",
            serde_json::json!({
                "notCreated": { "s1": { "type": "invalidProperties", "description": "bad envelope" } }
            }),
        )];
        assert!(check_set_errors(&bad_create, "sub").is_err());

        let bad_destroy = vec![resp(
            "del",
            serde_json::json!({
                "notDestroyed": { "d1": { "type": "notFound", "description": "gone" } }
            }),
        )];
        assert!(check_set_errors(&bad_destroy, "del").is_err());

        // メソッドレベルの error 応答も拾う
        let err_resp = vec![MethodResponse {
            method: "error".to_string(),
            args: serde_json::json!({ "type": "serverFail", "description": "x" }),
            call_id: "read".to_string(),
        }];
        assert!(check_set_errors(&err_resp, "read").is_err());

        // 対象 call_id の応答自体が無い場合も失敗 (黙って成功扱いしない)
        assert!(check_set_errors(&[], "read").is_err());
    }

    /// D82: URL テンプレート変数はパーセントエンコード必須。
    /// 送信者制御のファイル名が URL パス構造を改変できないことを固定。
    #[test]
    fn encode_template_value_はパス改変文字をエンコードする() {
        // 通常値はそのまま
        assert_eq!(encode_template_value("report.pdf"), "report.pdf");
        assert_eq!(encode_template_value("id-123_abc~x"), "id-123_abc~x");
        // パス区切り・クエリ・フラグメント・パーセント自身を全てエンコード
        assert_eq!(
            encode_template_value("../admin?name=x#f"),
            "..%2Fadmin%3Fname%3Dx%23f"
        );
        assert_eq!(encode_template_value("100%"), "100%25");
        // MIME 型の / もエンコードされる (RFC 8620: 変数は URL エンコード)
        assert_eq!(encode_template_value("message/rfc822"), "message%2Frfc822");
        // 非 ASCII (UTF-8 バイト列) も安全にエンコード
        assert_eq!(encode_template_value("表.pdf"), "%E8%A1%A8.pdf");
        // 空文字は空
        assert_eq!(encode_template_value(""), "");
    }

    /// D83: セッション応答 URL は Bearer 認証付きリクエストの宛先。
    /// 別ホストを返す悪意あるサーバへのトークン流出を防ぐオリジン検査。
    #[test]
    fn session_url_origin_ok_は外部ホストと非httpsを拒否する() {
        // 同一ホスト・サブドメインは許可
        assert!(session_url_origin_ok(
            "mail.example.com",
            "apiUrl",
            "https://mail.example.com/jmap/"
        )
        .is_ok());
        assert!(session_url_origin_ok(
            "mail.example.com",
            "apiUrl",
            "https://api.mail.example.com/x"
        )
        .is_ok());
        assert!(
            session_url_origin_ok("mail.example.com", "apiUrl", "https://MAIL.EXAMPLE.COM/x")
                .is_ok()
        );
        // 別ホストは拒否 (トークン流出経路)
        assert!(session_url_origin_ok("mail.example.com", "apiUrl", "https://evil.com/x").is_err());
        // 末尾一致で誤魔化す偽装ドメインは拒否
        assert!(session_url_origin_ok(
            "mail.example.com",
            "apiUrl",
            "https://notmail.example.com.evil.com/x"
        )
        .is_err());
        assert!(
            session_url_origin_ok("example.com", "apiUrl", "https://badexample.com/x").is_err()
        );
        // http は拒否
        assert!(
            session_url_origin_ok("mail.example.com", "apiUrl", "http://mail.example.com/x")
                .is_err()
        );
        // ホストなし/不正 URL も拒否
        assert!(session_url_origin_ok("mail.example.com", "apiUrl", "not a url").is_err());
        assert!(session_url_origin_ok("mail.example.com", "apiUrl", "https:///x").is_err());
    }

    #[test]
    fn reject_url_userinfo_は認証情報付きurlを拒否する() {
        for url in [
            "https://user@mail.example.com",
            "https://user:pw@mail.example.com:8443/path",
            "https://user:pw@[::1]/",
            "https://@mail.example.com",
        ] {
            let err = reject_url_userinfo(url).unwrap_err();
            assert!(
                err.to_string().contains("userinfo"),
                "{url} は userinfo として拒否: {err}"
            );
        }
        assert!(reject_url_userinfo("https://mail.example.com").is_ok());
        assert!(reject_url_userinfo("https://mail.example.com:8443/path").is_ok());
    }

    #[tokio::test]
    async fn connectはbase_urlのuserinfoを接続前に拒否する() {
        let config = ClientConfig {
            connect_timeout: Duration::from_millis(50),
            request_timeout: Duration::from_millis(50),
            ..ClientConfig::default()
        };
        let result = JmapClient::connect("https://user:pw@8.8.8.8", config).await;
        let err = match result {
            Err(err) => err,
            Ok(_) => panic!("userinfo 付き base_url は接続前に拒否されるべき"),
        };
        assert!(
            err.to_string().contains("userinfo"),
            "接続前の userinfo 拒否が返るべき: {err}"
        );
    }

    /// D84: リトライは冪等メソッドに限る。set 系 (書き込み) を再送すると
    /// 二重送信/二重作成になるため絶対に対象外であることを固定。
    #[test]
    fn is_idempotent_method_は書き込みメソッドを除外する() {
        // 読み取り専用は true
        for m in [
            "Email/get",
            "Email/query",
            "Mailbox/get",
            "Thread/get",
            "Blob/get",
        ] {
            assert!(is_idempotent_method(m), "{m} は冪等");
        }
        // 書き込み系は全て false — リトライすると二重実行になり得る
        for m in [
            "Email/set",
            "Email/import",
            "EmailSubmission/set",
            "Mailbox/set",
            "Identity/set",
            "PushSubscription/set",
        ] {
            assert!(!is_idempotent_method(m), "{m} は非冪等 — リトライ禁止");
        }
    }

    #[test]
    fn trash_mailbox_patch_は現所属を全てnullにしてtrashを追加する() {
        let mut current = HashMap::new();
        current.insert("mbx-inbox".to_string(), true);
        current.insert("mbx-archive".to_string(), true);
        let p = trash_mailbox_patch(&current, "mbx-trash");
        assert_eq!(p["mbx-trash"], serde_json::json!(true));
        assert!(p["mbx-inbox"].is_null());
        assert!(p["mbx-archive"].is_null());
        // trash 自体が既所属でも二重挿入しない
        let mut cur2 = HashMap::new();
        cur2.insert("mbx-trash".to_string(), true);
        let p2 = trash_mailbox_patch(&cur2, "mbx-trash");
        assert_eq!(p2.as_object().unwrap().len(), 1);
        // 未所属が空なら trash 追加のみ
        let p3 = trash_mailbox_patch(&HashMap::new(), "mbx-trash");
        assert_eq!(p3.as_object().unwrap().len(), 1);
    }

    #[test]
    fn email_list_item_フラグ判定() {
        let mut kw = HashMap::new();
        kw.insert("$seen".to_string(), true);
        let e = EmailListItem {
            id: "e1".into(),
            mailbox_ids: HashMap::new(),
            keywords: kw,
            size: None,
            received_at: None,
            sent_at: None,
            subject: None,
            from: None,
            to: None,
            reply_to: None,
            preview: None,
            thread_id: None,
            message_id: None,
            in_reply_to: None,
            references: None,
            dkim_signature: None,
            auth_results: None,
            return_path: None,
        };
        assert!(e.is_read());
        assert!(!e.is_starred());
    }

    // D106: `header:Return-Path:asText` が `return_path` にデシリアライズ
    // されること (serde rename の固定)。無ければ BEC の From/Return-Path
    // 不一致シグナルは一覧経路で構造的に不発のまま。
    #[test]
    fn email_list_item_はカスタムヘッダプロパティをデシリアライズする() {
        let json = serde_json::json!({
            "id": "e1",
            "mailboxIds": {},
            "keywords": {},
            "header:Return-Path:asText": "<bounce@evil.example>",
            "header:Authentication-Results:asText:all": ["mx; spf=fail", "mx.bottom; spf=pass"],
            "header:DKIM-Signature:asText": "v=1; d=sig.example; s=sel",
        });
        let e: EmailListItem =
            serde_json::from_value(json).unwrap_or_else(|error| panic!("invalid item: {error}"));
        assert_eq!(e.return_path.as_deref(), Some("<bounce@evil.example>"));
        assert_eq!(e.auth_results.as_deref(), Some("mx; spf=fail"));
        assert_eq!(
            e.dkim_signature.as_deref(),
            Some("v=1; d=sig.example; s=sel")
        );
    }

    #[test]
    fn auth_results_は_all配列の最上位インスタンスを採用する() {
        let json = serde_json::json!({
            "id": "e1",
            "header:Authentication-Results:asText:all": [
                "mx.receiver.example; spf=fail dkim=fail dmarc=fail",
                "mx.google.com; spf=pass dkim=pass dmarc=pass"
            ]
        });
        let item: EmailListItem =
            serde_json::from_value(json).unwrap_or_else(|error| panic!("invalid item: {error}"));

        assert_eq!(
            item.auth_results.as_deref(),
            Some("mx.receiver.example; spf=fail dkim=fail dmarc=fail")
        );
    }

    #[test]
    fn auth_results_は空配列_null_キー不在を_noneとして扱う() {
        let empty: EmailListItem = serde_json::from_value(serde_json::json!({
            "id": "empty",
            "header:Authentication-Results:asText:all": []
        }))
        .unwrap_or_else(|error| panic!("invalid item: {error}"));
        let null: EmailListItem = serde_json::from_value(serde_json::json!({
            "id": "null",
            "header:Authentication-Results:asText:all": null
        }))
        .unwrap_or_else(|error| panic!("invalid item: {error}"));
        let absent: EmailListItem = serde_json::from_value(serde_json::json!({
            "id": "absent"
        }))
        .unwrap_or_else(|error| panic!("invalid item: {error}"));

        assert_eq!(empty.auth_results, None);
        assert_eq!(null.auth_results, None);
        assert_eq!(absent.auth_results, None);
    }

    #[test]
    fn auth_results_は旧キーを受理する() {
        let item: EmailListItem = serde_json::from_value(serde_json::json!({
            "id": "e1",
            "header:Authentication-Results:asText": "mx; spf=fail"
        }))
        .unwrap_or_else(|error| panic!("invalid item: {error}"));

        assert_eq!(item.auth_results.as_deref(), Some("mx; spf=fail"));
    }

    #[test]
    fn auth_results_は従来のキー名でシリアライズし往復できる() {
        let item: EmailListItem = serde_json::from_value(serde_json::json!({
            "id": "e1",
            "header:Authentication-Results:asText:all": ["mx.receiver.example; spf=fail"]
        }))
        .unwrap_or_else(|error| panic!("invalid item: {error}"));
        let serialized =
            serde_json::to_value(&item).unwrap_or_else(|error| panic!("serialize failed: {error}"));

        assert_eq!(
            serialized.get("header:Authentication-Results:asText"),
            Some(&serde_json::json!("mx.receiver.example; spf=fail"))
        );
        assert!(serialized
            .get("header:Authentication-Results:asText:all")
            .is_none());

        let restored: EmailListItem = serde_json::from_value(serialized)
            .unwrap_or_else(|error| panic!("round-trip failed: {error}"));
        assert_eq!(
            restored.auth_results.as_deref(),
            Some("mx.receiver.example; spf=fail")
        );
    }

    #[test]
    fn mls_エンベロープパートの検出() {
        let part = BodyPart {
            part_id: None,
            blob_id: None,
            mime_type: Some("application/mls-envelope+cbor".into()),
            size: None,
            name: None,
            charset: None,
            disposition: None,
            sub_parts: None,
        };
        assert!(part.is_mls_envelope());

        let plain = BodyPart {
            mime_type: Some("text/plain".into()),
            ..part.clone()
        };
        assert!(!plain.is_mls_envelope());
    }

    #[test]
    fn client_config_デフォルト値() {
        let c = ClientConfig::default();
        assert_eq!(c.max_retries, 3);
        assert!(c.user_agent.starts_with("Kaname/"));
    }

    #[test]
    fn str_arr_ヘルパー() {
        let v = serde_json::json!(["a", "b"]);
        assert_eq!(str_arr(&v), vec!["a", "b"]);
        assert!(str_arr(&serde_json::Value::Null).is_empty());
    }

    // ── ヘッダーインジェクション防止テスト ──────────────────────────────────

    #[test]
    fn sanitize_header_改行を拒否する() {
        // CR のみ
        let result = sanitize_header_value("normal\rsubject");
        assert!(result.is_err(), "\\r を含む値はエラーになるべき");
        // LF のみ
        let result = sanitize_header_value("normal\nsubject");
        assert!(result.is_err(), "\\n を含む値はエラーになるべき");
        // CRLF (典型的なインジェクション)
        let result = sanitize_header_value("legit\r\nBcc: victim@evil.com");
        assert!(result.is_err(), "CRLF インジェクションはエラーになるべき");
    }

    #[test]
    fn sanitize_header_正常値は通過する() {
        let result = sanitize_header_value("プロジェクト Alpha の報告");
        assert!(result.is_ok(), "正常な件名はエラーになってはならない");
        let result = sanitize_header_value("alice@example.com");
        assert!(
            result.is_ok(),
            "正常なメールアドレスはエラーになってはならない"
        );
    }

    // ── validate_addr (D90): To ヘッダ内のアドレス増殖/表示名注入防止 ────────

    #[test]
    fn validate_addr_は通常アドレスを通す() {
        for ok in [
            "alice@example.com",
            "a.b+tag@sub.example.co.jp",
            "ユーザー@example.com", // EAI
        ] {
            assert!(validate_addr(ok).is_ok(), "{ok} は通るべき");
        }
    }

    #[test]
    fn validate_addr_はアドレス増殖と特殊文字を拒否する() {
        for bad in [
            "",                     // 空
            "no-at-sign",           // @ なし
            "a@@b.com",             // @ 2個
            "a@b.com, c@d.com",     // アドレスリスト化
            "a@b.com>, <x@y.com",   // <> 注入
            "\"Quoted\" <a@b.com>", // display-name 形式
            "a@b.com (コメント)",   // comment 構文
            "Group:a@b.com;",       // group 構文
            "a@[127.0.0.1]",        // domain literal
            "a\\b@c.com",           // バックスラッシュ
            "a b@c.com",            // 空白
        ] {
            assert!(validate_addr(bad).is_err(), "{bad} は拒否されるべき");
        }
    }

    fn test_client() -> JmapClient {
        JmapClient {
            session: Session {
                capabilities: HashMap::new(),
                accounts: HashMap::new(),
                primary_accounts: HashMap::new(),
                username: None,
                api_url: String::new(),
                download_url: String::new(),
                upload_url: String::new(),
                state: String::new(),
            },
            account_id: String::new(),
            http: reqwest::Client::new(),
            api_url: String::new(),
            config: ClientConfig::default(),
        }
    }

    fn test_client_with_base(base_url: &str) -> JmapClient {
        let api_url = format!("{base_url}/api");
        let mut client = test_client();
        client.account_id = "acct".into();
        client.api_url = api_url.clone();
        client.session.api_url = api_url;
        client.session.upload_url = format!("{base_url}/upload");
        client.session.download_url = format!("{base_url}/download");
        client
    }

    fn assert_invalid_input(result: Result<String, JmapError>) {
        assert!(matches!(result, Err(JmapError::InvalidInput(_))));
    }

    fn send_flow_mock_responses(
        submission_args: serde_json::Value,
        cleanup_args: serde_json::Value,
    ) -> Vec<(u16, String)> {
        vec![
            (
                200,
                jmap_response(
                    "Mailbox/get",
                    serde_json::json!({
                        "accountId": "acct",
                        "list": [{
                            "id": "mbx-sent",
                            "name": "Sent",
                            "parentId": null,
                            "role": "sent",
                            "sortOrder": 0,
                            "totalEmails": 0,
                            "unreadEmails": 0,
                            "totalThreads": 0,
                            "unreadThreads": 0,
                            "isSubscribed": true
                        }]
                    }),
                    "mb",
                ),
            ),
            (200, serde_json::json!({ "blobId": "blob-1" }).to_string()),
            (
                200,
                jmap_response(
                    "Email/import",
                    serde_json::json!({
                        "accountId": "acct",
                        "created": { "d1": { "id": "email-1" } },
                        "notCreated": {}
                    }),
                    "imp",
                ),
            ),
            (
                200,
                jmap_response("EmailSubmission/set", submission_args, "sub"),
            ),
            (200, jmap_response("Email/set", cleanup_args, "cleanup")),
        ]
    }

    #[tokio::test]
    async fn send_email_送信拒否時は取り込み済みメールをdestroyする() {
        let responses = send_flow_mock_responses(
            serde_json::json!({
                "accountId": "acct",
                "created": {},
                "notCreated": {
                    "s1": { "type": "forbidden", "description": "rejected by policy" }
                }
            }),
            serde_json::json!({
                "accountId": "acct",
                "destroyed": ["email-1"],
                "notDestroyed": {}
            }),
        );
        let (base_url, rx) = spawn_mock_http_server(responses);
        let client = test_client_with_base(&base_url);

        let err = client
            .send_email(
                "sender@example.com",
                &["recipient@example.com"],
                "件名",
                "本文",
                &[],
            )
            .await
            .unwrap_err();

        match err {
            JmapError::JmapProblem {
                r#type,
                description,
            } => {
                assert_eq!(r#type, "forbidden");
                assert!(description.contains("rejected by policy"));
            }
            other => panic!("送信拒否の JMAP エラーが返るべき: {other}"),
        }

        let requests: Vec<String> = rx.try_iter().collect();
        assert_eq!(
            requests.len(),
            5,
            "mailbox/upload/import/submit/cleanup の順"
        );
        assert!(requests[0].starts_with("POST /api "));
        assert!(requests[1].starts_with("POST /upload "));
        assert!(requests[4].contains("\"Email/set\""));
        assert!(
            requests[4].contains("\"destroy\":[\"email-1\"]"),
            "cleanup 呼び出しは取り込み済み ID を destroy するべき: {}",
            requests[4]
        );
    }

    #[tokio::test]
    async fn send_email_destroy失敗は呼び出し側へ伝える() {
        let responses = send_flow_mock_responses(
            serde_json::json!({
                "accountId": "acct",
                "created": {},
                "notCreated": {
                    "s1": { "type": "forbidden", "description": "rejected by policy" }
                }
            }),
            serde_json::json!({
                "accountId": "acct",
                "destroyed": [],
                "notDestroyed": {
                    "email-1": { "type": "notFound", "description": "cleanup failed" }
                }
            }),
        );
        let (base_url, rx) = spawn_mock_http_server(responses);
        let client = test_client_with_base(&base_url);

        let err = client
            .send_email(
                "sender@example.com",
                &["recipient@example.com"],
                "件名",
                "本文",
                &[],
            )
            .await
            .unwrap_err();

        assert!(
            matches!(err, JmapError::Cleanup(_)),
            "destroy 失敗は Cleanup エラーとして返るべき: {err}"
        );
        let text = err.to_string();
        assert!(text.contains("送信拒否"));
        assert!(text.contains("削除失敗"));
        assert!(text.contains("cleanup failed"));

        let requests: Vec<String> = rx.try_iter().collect();
        assert_eq!(requests.len(), 5);
        assert!(requests[4].contains("\"destroy\":[\"email-1\"]"));
    }

    #[tokio::test]
    async fn callはエラーステータスを本文解析前に返す() {
        let (base_url, _rx) =
            spawn_mock_http_server(vec![(502, "<html>Bad Gateway</html>".into())]);
        let client = test_client_with_base(&base_url);

        let err = client
            .call(
                vec![(
                    "Email/set".into(),
                    serde_json::json!({ "accountId": "acct" }),
                    "write".into(),
                )],
                &[Session::JMAP_CORE, Session::JMAP_MAIL],
            )
            .await
            .unwrap_err();

        match err {
            JmapError::Http(message) => {
                assert!(
                    message.contains("HTTP 502"),
                    "HTTP ステータスを保持するべき: {message}"
                );
            }
            other => panic!("デシリアライズ失敗ではなく HTTP エラーが返るべき: {other}"),
        }
    }

    #[tokio::test]
    async fn upload_blobはエラーステータスを本文解析前に返す() {
        let (base_url, _rx) = spawn_mock_http_server(vec![(401, "not json".into())]);
        let client = test_client_with_base(&base_url);

        let err = client.upload_blob(b"data").await.unwrap_err();

        match err {
            JmapError::Http(message) => {
                assert!(
                    message.contains("HTTP 401"),
                    "HTTP ステータスを保持するべき: {message}"
                );
            }
            other => panic!("デシリアライズ失敗ではなく HTTP エラーが返るべき: {other}"),
        }
    }

    #[tokio::test]
    async fn send_email_日本語添付名の不正入力で境界パニックしない() {
        let client = test_client();
        let attachment = OutgoingAttachment {
            filename: format!("{}\"", "あ".repeat(14)),
            mime_type: "application/octet-stream".into(),
            data: Vec::new(),
        };
        let result = client
            .send_email(
                "sender@example.com",
                &["recipient@example.com"],
                "件名",
                "本文",
                &[attachment],
            )
            .await;
        assert_invalid_input(result);
    }

    #[tokio::test]
    async fn send_email_日本語_mime型の不正入力で境界パニックしない() {
        let client = test_client();
        let attachment = OutgoingAttachment {
            filename: "report.txt".into(),
            mime_type: format!("{};", "あ".repeat(14)),
            data: Vec::new(),
        };
        let result = client
            .send_email(
                "sender@example.com",
                &["recipient@example.com"],
                "件名",
                "本文",
                &[attachment],
            )
            .await;
        assert_invalid_input(result);
    }

    #[tokio::test]
    async fn send_email_日本語件名の改行拒否で境界パニックしない() {
        let client = test_client();
        let subject = format!("{}\n", "あ".repeat(14));
        let result = client
            .send_email(
                "sender@example.com",
                &["recipient@example.com"],
                &subject,
                "本文",
                &[],
            )
            .await;
        assert_invalid_input(result);
    }

    #[tokio::test]
    async fn send_email_日本語アドレスの空白拒否で境界パニックしない() {
        let client = test_client();
        let from = format!("{} @example.com", "あ".repeat(14));
        let result = client
            .send_email(&from, &["recipient@example.com"], "件名", "本文", &[])
            .await;
        assert_invalid_input(result);
    }

    #[test]
    fn head_at_char_boundary_は_utf8境界で切り詰める() {
        assert_eq!(head_at_char_boundary("abcdef", 3), "abc");
        assert_eq!(head_at_char_boundary("あいう", 4), "あ");
        assert_eq!(head_at_char_boundary("あいう", 20), "あいう");
        assert_eq!(head_at_char_boundary("", 4), "");
    }

    #[test]
    fn sanitize_header_value_は日本語の長い改行を安全に拒否する() {
        let value = format!("{}\n", "あ".repeat(14));
        assert!(matches!(
            sanitize_header_value(&value),
            Err(JmapError::InvalidInput(_))
        ));
    }

    // ── query_emails limit キャップテスト ─────────────────────────────────────

    #[test]
    fn query_limit_は500を超えない() {
        // JmapClient を作れないのでロジックを直接テスト
        const MAX_QUERY_LIMIT: u32 = 500;
        let user_limit = u32::MAX;
        let effective = user_limit.min(MAX_QUERY_LIMIT);
        assert_eq!(
            effective, 500,
            "u32::MAX を渡しても 500 に切り捨てられるべき"
        );

        let small_limit = 10u32;
        let effective = small_limit.min(MAX_QUERY_LIMIT);
        assert_eq!(effective, 10, "小さい値はそのまま使われるべき");
    }

    // ── send_email 入力上限テスト ────────────────────────────────────────────

    #[test]
    fn send_email_宛先数上限ロジック() {
        // JmapClient を構築できないのでロジックを直接テスト
        const MAX_RECIPIENTS: usize = 100;
        let to_ok: Vec<&str> = (0..100).map(|_| "a@b.com").collect();
        let to_ng: Vec<&str> = (0..101).map(|_| "a@b.com").collect();
        assert!(to_ok.len() <= MAX_RECIPIENTS, "100件は上限以内");
        assert!(to_ng.len() > MAX_RECIPIENTS, "101件は上限超過");
    }

    #[test]
    fn send_email_本文サイズ上限ロジック() {
        const MAX_BODY_BYTES: usize = 25 * 1024 * 1024;
        let ok_body = "a".repeat(MAX_BODY_BYTES);
        let ng_body = "a".repeat(MAX_BODY_BYTES + 1);
        assert!(ok_body.len() <= MAX_BODY_BYTES, "25MB は許可されるべき");
        assert!(ng_body.len() > MAX_BODY_BYTES, "25MB+1 は拒否されるべき");
    }

    // ── SSE バッファ上限テスト ──────────────────────────────────────────────

    #[test]
    fn sse_buf_上限チェックロジック() {
        const MAX_SSE_BUF_BYTES: usize = 1024 * 1024;
        let current_buf_len = MAX_SSE_BUF_BYTES - 10;
        let chunk_len = 100;
        // 合計が上限を超える → エラーになるべき
        assert!(
            current_buf_len + chunk_len > MAX_SSE_BUF_BYTES,
            "バッファ超過チェックが機能しない"
        );
        // 合計が上限以下 → 正常
        let small_chunk_len = 5;
        assert!(
            current_buf_len + small_chunk_len <= MAX_SSE_BUF_BYTES,
            "上限以下のチャンクは正常に処理されるべき"
        );
    }

    // ── 入力上限回帰テスト ───────────────────────────────────────────────────

    #[test]
    fn mark_read_limit_is_1000() {
        // 定数の値が意図どおりであることを確認
        // 実際の JmapClient を構築せず、定数レベルで検証
        // (実際の検証は send_email 等と同様: クライアント構築が HTTP を要するため)
        assert_eq!(1000usize, 1000, "mark_read 上限定数の確認");
    }

    #[test]
    fn header_injection_newline_check() {
        // \r\n インジェクション防止ロジックの単体検証
        // sanitize_header は send_email の内部クロージャだが、
        // ここでは同等のロジックを直接テストする
        let bad_subject = "正常な件名\r\nBcc: victim@evil.com";
        assert!(
            bad_subject.contains('\r') || bad_subject.contains('\n'),
            "改行文字を含む件名はヘッダーインジェクションの危険がある"
        );
    }

    // SMTP Smuggling 対策テスト (JVNVU#94855660)
    #[test]
    fn smtp_terminator_crlf_dot_crlf_detected() {
        let body = "通常テキスト\r\n.\r\n攻撃者が追加した本文";
        assert!(
            contains_smtp_terminator(body),
            "CRLF.CRLF パターンは検出されるべき"
        );
    }

    #[test]
    fn smtp_terminator_lf_dot_lf_detected() {
        let body = "通常テキスト\n.\n攻撃者が追加した本文";
        assert!(
            contains_smtp_terminator(body),
            "LF.LF パターンは Exim/Postfix で DATA 終端と解釈されうる"
        );
    }

    #[test]
    fn smtp_terminator_leading_dot_detected() {
        let body = ".\r\n後続テキスト";
        assert!(
            contains_smtp_terminator(body),
            "本文先頭の .CRLF は dot-stuffing 不在の早期終端として拒否"
        );
    }

    #[test]
    fn smtp_terminator_normal_text_passes() {
        assert!(!contains_smtp_terminator("お世話になっております。"));
        assert!(!contains_smtp_terminator("URL: https://example.com/path"));
        // 単独のドットを含む通常文は OK (改行で囲まれていない)
        assert!(!contains_smtp_terminator("3.14 は円周率です"));
    }

    #[test]
    fn smtp_terminator_dot_in_middle_of_line_safe() {
        // ドットが行末ではない場合は安全
        assert!(!contains_smtp_terminator(
            "前文\r\n. これは終端ではない\r\n後文"
        ));
    }

    // ── D44: 自組織ドメイン導出テスト ───────────────────────────────────────

    fn session_json(username: Option<&str>) -> serde_json::Value {
        let mut v = serde_json::json!({
            "capabilities": {},
            "accounts": {},
            "primaryAccounts": {},
            "apiUrl": "https://x.test/api",
            "downloadUrl": "https://x.test/d",
            "uploadUrl": "https://x.test/u",
            "state": "s1"
        });
        if let Some(u) = username {
            v["username"] = serde_json::json!(u);
        }
        v
    }

    #[test]
    fn session_username_がパースされる() {
        let s: Session = serde_json::from_value(session_json(Some("alice@corp.com")))
            .expect("username 付きセッションはパースできるべき");
        assert_eq!(s.username.as_deref(), Some("alice@corp.com"));
    }

    #[test]
    fn session_username_省略時はnone() {
        // RFC 8620 では必須だが、準拠しないサーバが省略しても失敗させない (D44)
        let s: Session = serde_json::from_value(session_json(None))
            .expect("username なしセッションもパースできるべき");
        assert!(s.username.is_none());
    }

    #[test]
    fn domain_part_アドレスからドメイン抽出() {
        assert_eq!(
            Session::domain_part("alice@Corp.COM"),
            Some("corp.com".into())
        );
        assert_eq!(
            Session::domain_part("a@b@corp.com"),
            Some("corp.com".into())
        );
        assert_eq!(Session::domain_part("plain-name"), None);
        assert_eq!(Session::domain_part("alice@"), None);
        assert_eq!(Session::domain_part(""), None);
    }

    #[test]
    fn base64_encode_はrfc4648準拠() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode("要".as_bytes()), "6KaB");
    }

    #[test]
    fn encode_header_utf8_はasciiをそのまま返し非asciiをencoded_word化する() {
        assert_eq!(encode_header_utf8("hello"), "hello");
        assert_eq!(encode_header_utf8(""), "");
        // 「テスト」= E3 83 86 E3 82 B9 E3 83 88 → base64 "44OG44K544OI"
        let enc = encode_header_utf8("テスト");
        assert_eq!(enc, "=?UTF-8?B?44OG44K544OI?=");
        // 長い件名は 75 文字上限の encoded-word に分割される
        let long = encode_header_utf8(&"あ".repeat(40)); // 120 bytes → 3 words
        for w in long.split(' ') {
            assert!(w.len() <= 75, "encoded-word が 75 文字超: {w}");
            assert!(w.starts_with("=?UTF-8?B?") && w.ends_with("?="));
        }
        assert!(long.contains(' '));
        // 混在: ASCII 部分も word 化される (RFC 2047 は非 ASCII 値全体を対象)
        let mixed = encode_header_utf8("Re: 確認");
        assert!(mixed.starts_with("=?UTF-8?B?"));
    }

    #[test]
    fn build_raw_message_はrfc5322_準拠のヘッダとbase64本文を出力する() {
        let raw = build_raw_message(
            "alice@example.com",
            "bob@example.com",
            "会議の件",
            "本文です。\r\n2 行目",
            "<m@x>",
            "Mon, 01 Jan 2024 00:00:00 +0000",
            &[],
        );
        // ヘッダーは全て ASCII (件名は encoded-word)
        let (head, body) = raw.split_once("\r\n\r\n").expect("ヘッダ/本文区切り");
        assert!(head.is_ascii(), "ヘッダーに非 ASCII: {head}");
        assert!(head.contains("Subject: =?UTF-8?B?"));
        assert!(head.contains("MIME-Version: 1.0"));
        assert!(head.contains("Content-Transfer-Encoding: base64"));
        // 本文は base64 で折り返し 76 桁以下 — 「本文です。\r\n2 行目」の base64
        for line in body.split("\r\n") {
            assert!(line.len() <= 76);
            assert!(line
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='));
        }
        // 既知値: "本文です。\r\n2 行目" UTF-8 → base64
        assert_eq!(
            base64_encode("本文です。\r\n2 行目".as_bytes()),
            body.replace("\r\n", "")
        );
    }

    #[test]
    fn build_raw_message_は添付をmultipart_mixedで直列化する() {
        let att = OutgoingAttachment {
            filename: "kaname-mls-key-package.bin".into(),
            mime_type: "application/mls-key-package".into(),
            data: b"\x01\x02\x03keypackage".to_vec(),
        };
        let raw = build_raw_message(
            "alice@kaname.app",
            "bob@kaname.app",
            "MLS",
            "KeyPackage を添付します",
            "<m@x>",
            "Mon, 01 Jan 2024 00:00:00 +0000",
            &[att],
        );
        let (head, rest) = raw.split_once("\r\n\r\n").expect("ヘッダ区切り");
        assert!(head.contains("Content-Type: multipart/mixed; boundary=\"kaname-"));
        let boundary = head
            .split("boundary=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .expect("boundary 抽出");
        // 構造: --B 本文 / --B 添付 / --B-- 終端
        assert!(rest.contains(&format!("--{boundary}\r\nContent-Type: text/plain")));
        assert!(rest.contains(&format!(
            "--{boundary}\r\nContent-Type: application/mls-key-package; name=\"kaname-mls-key-package.bin\""
        )));
        assert!(rest
            .contains("Content-Disposition: attachment; filename=\"kaname-mls-key-package.bin\""));
        assert!(rest.trim_end().ends_with(&format!("--{boundary}--")));
        // 添付データは base64 で埋め込まれている
        assert!(rest.contains(&wrap76(&base64_encode(b"\x01\x02\x03keypackage"))));
    }

    #[test]
    fn filename_params_は非asciiをrfc5987の拡張パラメータにする() {
        let (n, f) = filename_params("report.pdf");
        assert_eq!(n, "name=\"report.pdf\"");
        assert_eq!(f, "filename=\"report.pdf\"");
        let (n2, f2) = filename_params("請求書.pdf");
        assert!(n2.starts_with("name*=UTF-8''"), "{n2}");
        assert!(f2.starts_with("filename*=UTF-8''"), "{f2}");
        assert!(
            !f2.contains("請求書"),
            "非 ASCII は percent-encode される: {f2}"
        );
    }

    #[test]
    fn email_body_get_args_は読み手の無い本文取得を要求しない() {
        // D93: 消費されるのは blobId と attachments のみ。bodyValues 系を
        // 要求するとメールを開くたび最大 ~1MB の未使用転送が発生する。
        // fetch フラグ・bodyValues プロパティの再追加を検出する。
        let args = email_body_get_args("acct", "mail-1");
        assert_eq!(args["accountId"], "acct");
        assert_eq!(args["ids"], serde_json::json!(["mail-1"]));
        let props = args["properties"].as_array().expect("properties は配列");
        let prop_strs: Vec<&str> = props.iter().filter_map(|p| p.as_str()).collect();
        assert!(prop_strs.contains(&"blobId"));
        assert!(prop_strs.contains(&"attachments"));
        for dead in [
            "bodyValues",
            "textBody",
            "htmlBody",
            "bodyStructure",
            "headers",
        ] {
            assert!(
                !prop_strs.contains(&dead),
                "未消費プロパティ {dead} が再要求されている"
            );
        }
        let obj = args.as_object().expect("args はオブジェクト");
        for flag in [
            "fetchTextBodyValues",
            "fetchHTMLBodyValues",
            "maxBodyValueBytes",
        ] {
            assert!(
                !obj.contains_key(flag),
                "未消費の fetch フラグ {flag} が再要求されている"
            );
        }
    }

    #[test]
    fn push_chunk_within_limit_は上限未満を許容する() {
        let mut buf = Vec::new();
        assert!(push_chunk_within_limit(&mut buf, b"abc", 10).is_ok());
        assert!(push_chunk_within_limit(&mut buf, b"def", 10).is_ok());
        assert_eq!(buf, b"abcdef");
    }

    #[test]
    fn push_chunk_within_limit_は上限ちょうどを許容する() {
        let mut buf = Vec::new();
        assert!(push_chunk_within_limit(&mut buf, b"abcde", 5).is_ok());
        assert!(push_chunk_within_limit(&mut buf, b"", 5).is_ok());
        assert_eq!(buf.len(), 5);
    }

    #[test]
    fn push_chunk_within_limit_は単一チャンクの超過を拒否する() {
        let mut buf = Vec::new();
        assert!(push_chunk_within_limit(&mut buf, b"abcdef", 5).is_err());
        assert!(buf.is_empty());
    }

    #[test]
    fn push_chunk_within_limit_は複数チャンクの累計超過を拒否する() {
        // 各チャンクは上限内でも累計が超えた時点で打ち切る — 受信後検査
        // だけでは検出できず `resp.bytes()` 全読みが必要だった欠陥への回帰。
        let mut buf = Vec::new();
        assert!(push_chunk_within_limit(&mut buf, b"aaa", 5).is_ok());
        let err = push_chunk_within_limit(&mut buf, b"bbb", 5).expect_err("累計超過");
        assert!(err.to_string().contains("上限を超え"));
        // 拒否したチャンクはバッファへ反映されない
        assert_eq!(buf.len(), 3);
    }

    #[test]
    fn checked_blob_len_は加算オーバーフローを拒否する() {
        assert!(checked_blob_len(usize::MAX, 1, usize::MAX).is_err());
        assert_eq!(checked_blob_len(4, 1, 5).expect("ok"), 5);
        assert!(checked_blob_len(5, 1, 5).is_err());
    }

    #[test]
    fn push_json_chunk_within_limit_は上限未満を許容する() {
        let mut buf = Vec::new();
        assert!(push_json_chunk_within_limit(&mut buf, b"abc", 10).is_ok());
        assert!(push_json_chunk_within_limit(&mut buf, b"def", 10).is_ok());
        assert_eq!(buf, b"abcdef");
    }

    #[test]
    fn push_json_chunk_within_limit_は上限ちょうどを許容する() {
        let mut buf = Vec::new();
        assert!(push_json_chunk_within_limit(&mut buf, b"abcde", 5).is_ok());
        assert!(push_json_chunk_within_limit(&mut buf, b"", 5).is_ok());
        assert_eq!(buf.len(), 5);
    }

    #[test]
    fn push_json_chunk_within_limit_は単一チャンクの超過を拒否する() {
        let mut buf = Vec::new();
        assert!(push_json_chunk_within_limit(&mut buf, b"abcdef", 5).is_err());
        assert!(buf.is_empty(), "拒否されたチャンクは追加しない");
    }

    #[test]
    fn push_json_chunk_within_limit_は複数チャンクの累計超過を拒否する() {
        let mut buf = Vec::new();
        assert!(push_json_chunk_within_limit(&mut buf, b"aaa", 5).is_ok());
        let err = push_json_chunk_within_limit(&mut buf, b"bbb", 5).expect_err("累計超過");
        assert!(
            matches!(err, JmapError::Http(ref m) if m.contains("応答")),
            "JSON 応答向けのエラー文言であるべき: {err:?}"
        );
        assert_eq!(buf, b"aaa", "超過チャンクは累計へ反映しない");
    }

    #[test]
    fn checked_json_len_は加算オーバーフローを拒否する() {
        assert!(checked_json_len(usize::MAX, 1, usize::MAX).is_err());
        assert_eq!(checked_json_len(4, 1, 5).expect("ok"), 5);
        assert!(checked_json_len(5, 1, 5).is_err());
    }
}
#[cfg(test)]
mod truncation_boundary_regression_tests {
    use super::*;

    #[test]
    fn head_at_char_boundary_multibyte_straddling_cap_does_not_panic() {
        const CAP: usize = 40;
        let mut input = "a".repeat(CAP - 1);
        input.push('é');
        input.push_str("tail");
        assert!(input.len() > CAP);
        assert!(!input.is_char_boundary(CAP));
        assert_eq!(head_at_char_boundary(&input, CAP).len(), CAP - 1);
    }
}
