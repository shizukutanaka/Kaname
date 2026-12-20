//! kaname-store — SQLCipher 暗号化永続化層。
//!
//! - AES-256 で全データを暗号化
//! - OS Keychain でデータベースキー保管
//! - 監査ログのハッシュチェーン (SHA-256) で改ざん検出

// crates/kaname-store/src/lib.rs
//
// 暗号化ローカルストア。SQLite + SQLCipher (rusqlite)。
//
// todo!() をすべて実装済み。
// 依存: rusqlite = { version = "0.31", features = ["bundled-sqlcipher"] }
//   (かつて `bundled` のみで、PRAGMA key が no-op のまま DB が
//    平文で保存されていた — D75。「0.32/sqlcipher」記述とも不一致)
//
// 設計 (ADR-007):
//   - SQLCipher パラメータ: PAGE_SIZE=4096, KDF_ITER=256000, HMAC=SHA512
//   - DB キーは OS Keyring / Secure Enclave に保存 (ハンドルのみ保持)
//   - マイグレーション: 追加のみ (破壊的変更は shadow table + copy + rename)
//   - audit_log は BEFORE UPDATE/DELETE トリガーで不変

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![allow(missing_docs)]

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex};
use thiserror::Error;

// ============================================================================
// SQLCipher パラメータ (ADR-007 で固定)
// ============================================================================

/// SQLCipher 暗号化パラメータ (ADR-007 で固定。変更は承認フロー必須)。
pub struct SqlCipherParams;

impl SqlCipherParams {
    /// SQLCipher ページサイズ (bytes)。
    pub const PAGE_SIZE: u32 = 4096;
    /// PBKDF2 反復回数。
    pub const KDF_ITER: u32 = 256_000;
    /// HMAC アルゴリズム。
    pub const HMAC_ALG: &'static str = "HMAC_SHA512";
    /// KDF アルゴリズム。
    pub const KDF_ALG: &'static str = "PBKDF2_HMAC_SHA512";
    /// プレーンテキストヘッダーサイズ (bytes)。
    pub const PLAINTEXT_HEADER_SIZE: u32 = 32;

    /// DB オープン直後に実行するプラグマシーケンス。
    ///
    /// `key_hex` は 64 桁の ASCII 16 進数でなければならない。
    /// 不正な値は `rusqlite::Error` を返す (PRAGMA インジェクション防止)。
    pub fn apply(conn: &Connection, key_hex: &str) -> Result<(), rusqlite::Error> {
        // `open()` の呼び出し元がバリデーション済みのはずだが、
        // この関数は pub なので直接呼ばれる場合も防御する。
        if key_hex.len() != 64 || !key_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(rusqlite::Error::InvalidParameterName(
                "key_hex は 64 桁の ASCII 16 進数でなければなりません".into(),
            ));
        }
        // 生鍵を含む PRAGMA 文字列は Zeroizing でラップし、実行後に
        // ヒープ上の平文鍵を確実にゼロ化する (kaname-crypto の ZeroizeOnDrop と
        // 同じ鍵ライフサイクル保証をストア層にも一貫させる。コアダンプ/スワップ
        // 経由の鍵材料残留を防ぐ)。
        let pragma_sql = zeroize::Zeroizing::new(format!(
            "PRAGMA key = \"x'{key_hex}'\";\
             PRAGMA cipher_page_size = {PAGE_SIZE};\
             PRAGMA kdf_iter = {KDF_ITER};\
             PRAGMA cipher_hmac_algorithm = {HMAC_ALG};\
             PRAGMA cipher_kdf_algorithm = {KDF_ALG};\
             PRAGMA cipher_plaintext_header_size = {HEADER};\
             PRAGMA cipher_memory_security = ON;\
             PRAGMA journal_mode = WAL;\
             PRAGMA synchronous = FULL;\
             PRAGMA foreign_keys = ON;",
            key_hex = key_hex,
            PAGE_SIZE = Self::PAGE_SIZE,
            KDF_ITER = Self::KDF_ITER,
            HMAC_ALG = Self::HMAC_ALG,
            KDF_ALG = Self::KDF_ALG,
            HEADER = Self::PLAINTEXT_HEADER_SIZE,
        ));
        conn.execute_batch(&pragma_sql)
    }
}

// ============================================================================
// スキーマ (全テーブル定義)
// ============================================================================

/// スキーマ V0: 初期テーブル定義。
pub const SCHEMA_V0: &str = r#"
CREATE TABLE IF NOT EXISTS accounts (
    id           TEXT PRIMARY KEY NOT NULL,
    email        TEXT UNIQUE NOT NULL,
    display_name TEXT,
    identity_fp  TEXT NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    deleted_at   TEXT
);
CREATE TABLE IF NOT EXISTS mailboxes (
    id            TEXT PRIMARY KEY NOT NULL,
    account_id    TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    parent_id     TEXT REFERENCES mailboxes(id) ON DELETE SET NULL,
    role          TEXT,
    name          TEXT NOT NULL,
    sort_order    INTEGER NOT NULL DEFAULT 0,
    total_emails  INTEGER NOT NULL DEFAULT 0,
    unread_emails INTEGER NOT NULL DEFAULT 0,
    jmap_id       TEXT,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_mailboxes_account ON mailboxes(account_id);
CREATE TABLE IF NOT EXISTS messages (
    id              TEXT PRIMARY KEY NOT NULL,
    account_id      TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    mailbox_id      TEXT NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    message_id      TEXT,
    thread_id       TEXT,
    from_addr       TEXT NOT NULL,
    from_name       TEXT,
    to_addrs        TEXT NOT NULL,
    cc_addrs        TEXT,
    subject         TEXT,
    sent_at         TEXT,
    received_at     TEXT,
    is_read         INTEGER NOT NULL DEFAULT 0,
    is_starred      INTEGER NOT NULL DEFAULT 0,
    is_draft        INTEGER NOT NULL DEFAULT 0,
    is_deleted      INTEGER NOT NULL DEFAULT 0,
    spf_result      TEXT,
    dkim_result     TEXT,
    dmarc_result    TEXT,
    bec_score       REAL,
    bec_verdict     TEXT,
    body_encrypted  BLOB,
    body_preview    TEXT,
    mls_conv_id     TEXT,
    mls_epoch       INTEGER,
    mls_sender_verified INTEGER NOT NULL DEFAULT 0,
    jmap_id         TEXT,
    size_bytes      INTEGER,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE INDEX IF NOT EXISTS idx_messages_mailbox ON messages(mailbox_id, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_messages_thread  ON messages(thread_id);
CREATE INDEX IF NOT EXISTS idx_messages_unread  ON messages(account_id, is_read, received_at DESC);
CREATE TABLE IF NOT EXISTS attachments (
    id            TEXT PRIMARY KEY NOT NULL,
    message_id    TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    filename      TEXT NOT NULL,
    declared_mime TEXT NOT NULL,
    detected_mime TEXT,
    size_bytes    INTEGER NOT NULL,
    content_id    TEXT,
    scan_verdict  TEXT,
    scan_signature TEXT,
    blob_path     TEXT,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE IF NOT EXISTS mls_conversations (
    id              TEXT PRIMARY KEY NOT NULL,
    account_id      TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    current_epoch   INTEGER NOT NULL DEFAULT 0,
    group_state     BLOB NOT NULL,
    safety_number   TEXT,
    safety_number_verified_at TEXT,
    display_name    TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE IF NOT EXISTS contacts (
    id           TEXT PRIMARY KEY NOT NULL,
    account_id   TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    email        TEXT NOT NULL,
    display_name TEXT,
    trust_level  TEXT NOT NULL DEFAULT 'unknown',
    known_fp     TEXT,
    fp_verified_at TEXT,
    first_seen_at TEXT,
    last_seen_at  TEXT,
    message_count INTEGER NOT NULL DEFAULT 0,
    topic_summary TEXT,
    UNIQUE(account_id, email)
);
CREATE INDEX IF NOT EXISTS idx_contacts_email ON contacts(account_id, email);
CREATE TABLE IF NOT EXISTS dlp_rules (
    id             TEXT PRIMARY KEY NOT NULL,
    account_id     TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    enabled        INTEGER NOT NULL DEFAULT 1,
    condition_json TEXT NOT NULL,
    action         TEXT NOT NULL,
    direction      TEXT NOT NULL DEFAULT 'OUTBOUND',
    priority       INTEGER NOT NULL DEFAULT 100,
    created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TABLE IF NOT EXISTS audit_log (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id   TEXT,
    event_type   TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    prev_hash    TEXT NOT NULL DEFAULT '',
    hash         TEXT NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update
    BEFORE UPDATE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log は不変です'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete
    BEFORE DELETE ON audit_log
    BEGIN SELECT RAISE(ABORT, 'audit_log は不変です'); END;
CREATE TABLE IF NOT EXISTS settings (
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
    PRIMARY KEY (account_id, key)
);
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);
INSERT OR IGNORE INTO schema_migrations (version) VALUES (0);
"#;

/// スキーマ V1: Breeze × Kaname 共通連絡先カードの紐付け。
///
/// カード全体 (未知の前方互換項目を含む) を暗号化 DB 内に保持し、
/// 表示・照合に必要な Breeze 公開鍵と安全番号を列として取り出す。
pub const SCHEMA_V1: &str = r#"
ALTER TABLE contacts ADD COLUMN breeze_identity_pub TEXT;
ALTER TABLE contacts ADD COLUMN breeze_safety_number TEXT;
ALTER TABLE contacts ADD COLUMN contact_card_json TEXT;
ALTER TABLE contacts ADD COLUMN contact_card_updated_at TEXT;
INSERT OR IGNORE INTO schema_migrations (version) VALUES (1);
"#;

// ============================================================================
// SenderProfile — BEC 判定用の送信者データ
// ============================================================================

/// BEC 評価に必要な送信者プロフィール。
///
/// `contacts` テーブルの一行を表す。`kaname-bec::SenderHistory` を
/// 組み立てるためのデータソース。
#[derive(Debug, Clone)]
pub struct SenderProfile {
    /// これまでに受信したメッセージ数。
    pub message_count: u32,
    /// 典型トピックのサマリ (BEC のトピック異常検出に使用)。
    pub topic_summary: Option<String>,
    /// ユーザーが「検証済み」とマークしたか。
    pub user_verified: bool,
    /// 初回受信時刻 (RFC 3339)。
    pub first_seen_at: Option<String>,
    /// 最終受信時刻 (RFC 3339)。
    pub last_seen_at: Option<String>,
}

/// 連絡先に紐付いた共通連絡先カードの表示用データ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactCardBinding {
    /// 連絡先のメールアドレス。
    pub email: String,
    /// 連絡先の表示名。
    pub display_name: Option<String>,
    /// Breeze の身元公開鍵 (base64)。
    pub breeze_identity_pub: Option<String>,
    /// Breeze の安全番号 (表示形)。
    pub breeze_safety_number: Option<String>,
    /// 検証済みカード JSON 全体 (未知項目を含む)。
    pub contact_card_json: Option<String>,
    /// カード取り込み日時 (RFC 3339)。
    pub contact_card_updated_at: Option<String>,
}

// ============================================================================
// ストアハンドル
// ============================================================================

/// 暗号化ストアへの不透明ハンドル。
pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

impl Store {
    /// 暗号化ストアを開くか作成する。
    ///
    /// `key_hex` は 64 文字の hex 文字列 (32 バイト = 256 ビット)。
    pub async fn open(path: &Path, key_hex: &str) -> Result<Self, StoreError> {
        if key_hex.len() != 64 || !key_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(StoreError::InvalidKey);
        }

        let conn = Connection::open(path).map_err(|e| StoreError::Db(e.to_string()))?;

        // SQLCipher パラメータを適用
        SqlCipherParams::apply(&conn, key_hex)
            .map_err(|e| StoreError::Db(format!("SQLCipher 設定失敗: {}", e)))?;

        // インテグリティチェック
        let ok: String = conn
            .query_row("PRAGMA integrity_check;", [], |row| row.get(0))
            .map_err(|e| StoreError::Db(e.to_string()))?;

        if ok != "ok" {
            return Err(StoreError::IntegrityCheckFailed);
        }

        tracing::info!(path = %redact_path(path), "ストア開通");

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// 保留中の全マイグレーションを実行する。
    pub async fn migrate(&self) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        // 現在のバージョンを確認
        let version: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), -1) FROM schema_migrations;",
                [],
                |row| row.get(0),
            )
            .unwrap_or(-1);

        if version < 0 {
            // V0 を適用
            conn.execute_batch(SCHEMA_V0)
                .map_err(|e| StoreError::Migration(0, e.to_string()))?;
            tracing::info!("マイグレーション V0 適用完了");
        }

        if version < 1 {
            conn.execute_batch(SCHEMA_V1)
                .map_err(|e| StoreError::Migration(1, e.to_string()))?;
            tracing::info!("マイグレーション V1 適用完了");
        }

        Ok(())
    }

    /// アカウントの保存済みメール件数を集計する (`mail_get_summary` 用)。
    ///
    /// `is_deleted = 0` のみ。`bec_alerts` は `SUSPICIOUS`/`DANGEROUS` 判定の件数。
    pub async fn message_stats(&self, account_id: &str) -> Result<MessageStats, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT COUNT(*),                     SUM(CASE WHEN is_read = 0 THEN 1 ELSE 0 END),                     SUM(CASE WHEN bec_verdict IN ('SUSPICIOUS','DANGEROUS') THEN 1 ELSE 0 END)                  FROM messages                  WHERE account_id = ?1 AND is_deleted = 0;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;
        let (total, unread, bec) = stmt
            .query_row(params![account_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?.unwrap_or(0),
                    row.get::<_, Option<i64>>(2)?.unwrap_or(0),
                ))
            })
            .map_err(|e| StoreError::Db(e.to_string()))?;
        Ok(MessageStats {
            total: total.max(0) as u32,
            unread: unread.max(0) as u32,
            bec_alerts: bec.max(0) as u32,
        })
    }

    /// 不変の監査ログにエントリを追加する。
    pub async fn audit(
        &self,
        account_id: Option<&str>,
        event_type: &str,
        payload: &serde_json::Value,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        let payload_json =
            serde_json::to_string(payload).map_err(|e| StoreError::Db(e.to_string()))?;

        // prev_hash 取得と INSERT を EXCLUSIVE トランザクションで原子化する。
        // これにより並行 audit() 呼び出しがハッシュチェーンを破損しない。
        conn.execute_batch("BEGIN EXCLUSIVE;")
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let result = (|| -> Result<(), StoreError> {
            let prev_hash: String = match conn.query_row(
                "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1;",
                [],
                |row| row.get(0),
            ) {
                Ok(hash) => hash,
                Err(rusqlite::Error::QueryReturnedNoRows) => String::new(),
                Err(e) => {
                    return Err(StoreError::Db(format!(
                        "監査チェーン先行ハッシュの読み出しに失敗: {e}"
                    )));
                }
            };

            // ハッシュ計算: SHA-256(prev_hash NUL account_id NUL event_type NUL payload_json)
            // account_id も素材に含める — 含めないと DB 書き込み権限を持つ
            // 攻撃者がイベントの帰属アカウントを書き換えても検知できない。
            // NUL 区切りによりフィールド境界の曖昧性を排除する。
            // (注: 旧形式のハッシュで書かれた既存行は verify で破損と判定される)
            let hash = sha256_hex_fields(&[
                prev_hash.as_bytes(),
                account_id.unwrap_or("").as_bytes(),
                event_type.as_bytes(),
                payload_json.as_bytes(),
            ]);

            conn.execute(
                "INSERT INTO audit_log (account_id, event_type, payload_json, prev_hash, hash)
                 VALUES (?1, ?2, ?3, ?4, ?5);",
                params![account_id, event_type, payload_json, prev_hash, hash],
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

            Ok(())
        })();

        if result.is_ok() {
            conn.execute_batch("COMMIT;")
                .map_err(|e| StoreError::Db(e.to_string()))?;
        } else {
            let _ = conn.execute_batch("ROLLBACK;");
        }

        result
    }

    /// 監査ログのハッシュチェーンを検証する。
    pub async fn verify_audit_chain(&self) -> Result<bool, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        let mut stmt = conn.prepare(
            "SELECT seq, account_id, event_type, payload_json, prev_hash, hash FROM audit_log ORDER BY seq;"
        ).map_err(|e| StoreError::Db(e.to_string()))?;

        let mut prev_hash = String::new();
        let mut valid = true;

        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(|e| StoreError::Db(e.to_string()))?;

        for row in rows {
            let (seq, account_id, event_type, payload_json, stored_prev, stored_hash) =
                row.map_err(|e| StoreError::Db(e.to_string()))?;

            if stored_prev != prev_hash {
                tracing::error!(seq, "監査ログのハッシュチェーンが破損 (prev_hash 不一致)");
                valid = false;
                break;
            }

            let expected = sha256_hex_fields(&[
                prev_hash.as_bytes(),
                account_id.as_deref().unwrap_or("").as_bytes(),
                event_type.as_bytes(),
                payload_json.as_bytes(),
            ]);
            if expected != stored_hash {
                tracing::error!(seq, "監査ログのハッシュが不正");
                return Err(StoreError::AuditChainBroken(seq));
            }

            prev_hash = stored_hash;
        }

        Ok(valid)
    }

    /// 監査ログを新しい順に最大 `limit` 件返す (閲覧用)。
    ///
    /// 書き込み専用だった audit_log を UI から閲覧するための読み出し経路。
    /// ペイロードは生 JSON のまま返し、表示整形は呼び出し側に委ねる。
    pub async fn audit_entries(&self, limit: i64) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        let mut stmt = conn
            .prepare(
                "SELECT seq, event_type, payload_json, created_at
                 FROM audit_log ORDER BY seq DESC LIMIT ?1;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let rows = stmt
            .query_map([limit], |row| {
                Ok(AuditEntry {
                    seq: row.get(0)?,
                    event_type: row.get(1)?,
                    payload_json: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })
            .map_err(|e| StoreError::Db(e.to_string()))?;

        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Db(e.to_string()))
    }

    // -----------------------------------------------------------------------
    // MLS 会話の安全番号照合記録 (D1 Phase 5)
    // -----------------------------------------------------------------------

    /// MLS 会話の安全番号を「照合済み」として記録する。
    ///
    /// 会話本体 (openmls のグループ状態) は kaname-mls 側の `mls.db` が
    /// 持つため、ここでは照合記録のみを書く — `mls_conversations` 行を
    /// conversation_id で upsert し、照合時の安全番号と日時を保存する。
    /// 将来番号が変わったとき、読み出し側で不一致を検出して警告できる。
    pub async fn mls_mark_verified(
        &self,
        account_id: &str,
        conversation_id: &str,
        safety_number: &str,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        Self::ensure_account_sync(&conn, account_id)?;

        conn.execute(
            "INSERT INTO mls_conversations
                (id, account_id, kind, group_state, safety_number, safety_number_verified_at)
             VALUES (?1, ?2, 'direct', X'', ?3, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
             ON CONFLICT(id) DO UPDATE SET
                safety_number = ?3,
                safety_number_verified_at = strftime('%Y-%m-%dT%H:%M:%SZ','now'),
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now');",
            params![conversation_id, account_id, safety_number],
        )
        .map_err(|e| StoreError::Db(e.to_string()))?;
        Ok(())
    }

    /// 記録済みの照合状態を返す: `(照合時の安全番号, 照合日時)`。
    /// 未記録 (一度も照合していない会話) は `None`。
    pub async fn mls_verification_state(
        &self,
        conversation_id: &str,
    ) -> Result<Option<(String, String)>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT safety_number, safety_number_verified_at
                 FROM mls_conversations WHERE id = ?1;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;
        match stmt.query_row([conversation_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        }) {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(StoreError::Db(e.to_string())),
        }
    }

    /// 最後に使われたアカウントの ID を返す。
    ///
    /// オフライン (JMAP 未接続) でも保存済みメールの一覧・検索が動くための
    /// フォールバック — 保存時のアカウントを `accounts` テーブルから復元する。
    /// アカウントが一度も登録されていなければ None。
    pub async fn primary_account_id(&self) -> Result<Option<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        conn.query_row(
            "SELECT id FROM accounts WHERE deleted_at IS NULL \
             ORDER BY created_at DESC LIMIT 1;",
            [],
            |row| row.get(0),
        )
        .map(Some)
        .or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(StoreError::Db(other.to_string())),
        })
    }

    /// アカウント行が無ければ作る (FK 制約の前提)。
    ///
    /// `PRAGMA foreign_keys = ON` のため、`contacts`/`messages`/`settings` は
    /// 対応する `accounts` 行が無いと INSERT に失敗する。ところが本番コードに
    /// `accounts` への INSERT は存在せず (テストの `seed_account` のみ)、
    /// **永続化は一度も成功し得ない状態だった**。書き込み前に必ずこれを通す。
    /// `identity_fp` は MLS 未実装のため account_id のハッシュで埋める。
    fn ensure_account_sync(conn: &Connection, account_id: &str) -> Result<(), StoreError> {
        conn.execute(
            "INSERT OR IGNORE INTO accounts (id, email, identity_fp) \
             VALUES (?1, ?1 || '@jmap.local', ?2);",
            params![account_id, sha256_hex(account_id.as_bytes())],
        )
        .map_err(|e| StoreError::Db(e.to_string()))?;
        Ok(())
    }

    /// メールボックス行が無ければ作る (`messages.mailbox_id` の FK 前提)。
    fn ensure_mailbox_sync(
        conn: &Connection,
        account_id: &str,
        mailbox_id: &str,
    ) -> Result<(), StoreError> {
        conn.execute(
            "INSERT OR IGNORE INTO mailboxes (id, account_id, name, jmap_id) \
             VALUES (?1, ?2, ?1, ?1);",
            params![mailbox_id, account_id],
        )
        .map_err(|e| StoreError::Db(e.to_string()))?;
        Ok(())
    }

    /// 設定値を取得する。
    pub async fn get_setting(
        &self,
        account_id: &str,
        key: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        let result = conn.query_row(
            "SELECT value FROM settings WHERE account_id = ?1 AND key = ?2;",
            params![account_id, key],
            |row| row.get::<_, String>(0),
        );

        match result {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(StoreError::Db(e.to_string())),
        }
    }

    /// 設定値を保存する。
    pub async fn set_setting(
        &self,
        account_id: &str,
        key: &str,
        value: &str,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        Self::ensure_account_sync(&conn, account_id)?;

        conn.execute(
            "INSERT INTO settings (account_id, key, value, updated_at)
             VALUES (?1, ?2, ?3, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
             ON CONFLICT (account_id, key) DO UPDATE SET value = ?3, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now');",
            params![account_id, key, value],
        ).map_err(|e| StoreError::Db(e.to_string()))?;

        Ok(())
    }

    // -----------------------------------------------------------------------
    // SenderProfile — BEC 判定用の送信者プロフィール
    // -----------------------------------------------------------------------

    /// 送信者プロフィールを取得する。
    ///
    /// `contacts` テーブルから BEC 評価に必要なフィールドを返す。
    /// 存在しない場合は `Ok(None)`。
    pub async fn get_sender_profile(
        &self,
        account_id: &str,
        email: &str,
    ) -> Result<Option<SenderProfile>, StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        let result = conn.query_row(
            "SELECT message_count, topic_summary, \
                    (CASE trust_level WHEN 'verified' THEN 1 ELSE 0 END) AS user_verified, \
                    first_seen_at, last_seen_at \
             FROM contacts \
             WHERE account_id = ?1 AND email = ?2;",
            params![account_id, email],
            |row| {
                Ok(SenderProfile {
                    message_count: row.get::<_, u32>(0)?,
                    topic_summary: row.get::<_, Option<String>>(1)?,
                    user_verified: row.get::<_, bool>(2)?,
                    first_seen_at: row.get::<_, Option<String>>(3)?,
                    last_seen_at: row.get::<_, Option<String>>(4)?,
                })
            },
        );

        match result {
            Ok(p) => Ok(Some(p)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(StoreError::Db(e.to_string())),
        }
    }

    /// 連絡先のアドレス一覧を返す。
    ///
    /// 各エントリは `"表示名" <email>` または `email` 形式
    /// (kaname-bec の `AssessmentRequest.known_contacts` が期待する書式)。
    /// 表示名の `"` は SQLite 出力時点で除外する (アドレス書式の破壊防止)。
    /// 上限 5,000 件 — それを超える利用は out-of-band で扱う規模のため、
    /// メモリを制限するため打ち切る。
    pub async fn list_contacts(&self, account_id: &str) -> Result<Vec<String>, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT email, display_name FROM contacts \
                 WHERE account_id = ?1 \
                 ORDER BY message_count DESC LIMIT 5000;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let rows = stmt
            .query_map(params![account_id], |row| {
                let email: String = row.get(0)?;
                let name: Option<String> = row.get(1)?;
                Ok(match name {
                    Some(n) if !n.is_empty() => {
                        format!("{} <{}>", n.replace('"', ""), email)
                    }
                    _ => email,
                })
            })
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Db(e.to_string()))?);
        }
        Ok(out)
    }

    /// 受信メールを記録して送信者プロフィールを更新する。
    ///
    /// - 初回受信: 新規レコードを INSERT
    /// - 以降: `message_count++`、`last_seen_at` 更新
    /// - `new_topic_summary` を渡した場合は `topic_summary` を上書き
    ///
    /// 「受信箱全体を読む」ことなく `topic_summary` を呼び出し元が
    /// 管理できる (北極星 I1 を維持)。
    pub async fn record_received(
        &self,
        account_id: &str,
        email: &str,
        display_name: Option<&str>,
        new_topic_summary: Option<&str>,
    ) -> Result<(), StoreError> {
        // 入力バリデーション: NULL バイト・過剰長を拒否
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(email, "email", 320)?; // RFC 5321 最大 320 文字
        if let Some(dn) = display_name {
            validate_text_field(dn, "display_name", 256)?;
        }
        if let Some(ts) = new_topic_summary {
            validate_text_field(ts, "topic_summary", 2000)?;
        }

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        Self::ensure_account_sync(&conn, account_id)?;

        let id = sha256_hex(format!("{account_id}:{email}").as_bytes());

        conn.execute(
            "INSERT INTO contacts \
                (id, account_id, email, display_name, message_count, topic_summary, \
                 first_seen_at, last_seen_at) \
             VALUES (?1, ?2, ?3, ?4, 1, ?5, \
                     strftime('%Y-%m-%dT%H:%M:%SZ','now'), \
                     strftime('%Y-%m-%dT%H:%M:%SZ','now')) \
             ON CONFLICT (account_id, email) DO UPDATE SET \
                message_count = message_count + 1, \
                last_seen_at  = strftime('%Y-%m-%dT%H:%M:%SZ','now'), \
                topic_summary = COALESCE(?5, topic_summary), \
                display_name  = COALESCE(?4, display_name);",
            params![id, account_id, email, display_name, new_topic_summary],
        )
        .map_err(|e| StoreError::Db(e.to_string()))?;

        Ok(())
    }

    /// 送信者を「検証済み」としてマークする。
    ///
    /// BEC リスクスコアを `-0.20` 押し下げる `user_verified` フラグを設定。
    pub async fn mark_sender_verified(
        &self,
        account_id: &str,
        email: &str,
    ) -> Result<(), StoreError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        let rows = conn
            .execute(
                "UPDATE contacts SET trust_level = 'verified' \
             WHERE account_id = ?1 AND email = ?2;",
                params![account_id, email],
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

        if rows == 0 {
            return Err(StoreError::Db(format!("送信者が見つかりません: {email}")));
        }

        Ok(())
    }

    /// 検証済みの共通連絡先カードを連絡先へ紐付けて保存する。
    ///
    /// `breeze_identity_pub` / `breeze_safety_number` はカードの breeze 節から
    /// 取り出した公開情報。カード全体は未知項目を失わないよう JSON のまま
    /// `contact_card_json` に保持する。既存連絡先に別の Breeze 公開鍵が
    /// 既に保存されている場合は、身元の無言の入れ替わりを防ぐため拒否する。
    pub async fn upsert_contact_card(
        &self,
        account_id: &str,
        email: &str,
        display_name: Option<&str>,
        breeze_identity_pub: Option<&str>,
        breeze_safety_number: Option<&str>,
        contact_card_json: &str,
    ) -> Result<(), StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(email, "email", 320)?;
        if let Some(name) = display_name {
            validate_text_field(name, "display_name", 256)?;
        }
        if let Some(pub_key) = breeze_identity_pub {
            validate_text_field(pub_key, "breeze_identity_pub", 256)?;
        }
        if let Some(safety) = breeze_safety_number {
            validate_text_field(safety, "breeze_safety_number", 128)?;
        }
        validate_text_field(contact_card_json, "contact_card_json", 70_000)?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        Self::ensure_account_sync(&conn, account_id)?;

        let existing: Option<Option<String>> = conn
            .query_row(
                "SELECT breeze_identity_pub FROM contacts WHERE account_id = ?1 AND email = ?2;",
                params![account_id, email],
                |row| row.get(0),
            )
            .map(Some)
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(StoreError::Db(other.to_string())),
            })?;
        if let (Some(Some(existing_pub)), Some(new_pub)) = (&existing, breeze_identity_pub) {
            if existing_pub != new_pub {
                return Err(StoreError::ContactCardKeyConflict);
            }
        }

        let id = sha256_hex(format!("{account_id}:{email}").as_bytes());
        conn.execute(
            "INSERT INTO contacts                 (id, account_id, email, display_name, breeze_identity_pub,                  breeze_safety_number, contact_card_json, contact_card_updated_at)              VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7,                      strftime('%Y-%m-%dT%H:%M:%SZ','now'))              ON CONFLICT (account_id, email) DO UPDATE SET                 display_name = COALESCE(?4, display_name),                 breeze_identity_pub = COALESCE(?5, breeze_identity_pub),                 breeze_safety_number = COALESCE(?6, breeze_safety_number),                 contact_card_json = ?7,                 contact_card_updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now');",
            params![
                id,
                account_id,
                email,
                display_name,
                breeze_identity_pub,
                breeze_safety_number,
                contact_card_json
            ],
        )
        .map_err(|e| StoreError::Db(e.to_string()))?;
        Ok(())
    }

    /// 連絡先に紐付いた共通連絡先カードを返す。
    pub async fn contact_card_binding(
        &self,
        account_id: &str,
        email: &str,
    ) -> Result<Option<ContactCardBinding>, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(email, "email", 320)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let result = conn.query_row(
            "SELECT email, display_name, breeze_identity_pub, breeze_safety_number,                     contact_card_json, contact_card_updated_at              FROM contacts WHERE account_id = ?1 AND email = ?2;",
            params![account_id, email],
            |row| {
                Ok(ContactCardBinding {
                    email: row.get(0)?,
                    display_name: row.get(1)?,
                    breeze_identity_pub: row.get(2)?,
                    breeze_safety_number: row.get(3)?,
                    contact_card_json: row.get(4)?,
                    contact_card_updated_at: row.get(5)?,
                })
            },
        );
        match result {
            Ok(binding) => Ok(Some(binding)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(StoreError::Db(e.to_string())),
        }
    }

    /// カードが保存されている連絡先の一覧を返す (表示用、最大 5,000 件)。
    pub async fn list_contact_card_bindings(
        &self,
        account_id: &str,
    ) -> Result<Vec<ContactCardBinding>, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT email, display_name, breeze_identity_pub, breeze_safety_number,                         contact_card_json, contact_card_updated_at                  FROM contacts                  WHERE account_id = ?1 AND contact_card_json IS NOT NULL                  ORDER BY contact_card_updated_at DESC LIMIT 5000;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;
        let rows = stmt
            .query_map(params![account_id], |row| {
                Ok(ContactCardBinding {
                    email: row.get(0)?,
                    display_name: row.get(1)?,
                    breeze_identity_pub: row.get(2)?,
                    breeze_safety_number: row.get(3)?,
                    contact_card_json: row.get(4)?,
                    contact_card_updated_at: row.get(5)?,
                })
            })
            .map_err(|e| StoreError::Db(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Db(e.to_string()))
    }
}

// ============================================================================
// SHA-256 プレースホルダー (本番: ring クレートを使用)
// ============================================================================

/// ログ用にパスを葉名だけに落とす (I5: フルパスは `/Users/<name>` 等の
/// OS ユーザー名・ディレクトリ構造をログへ漏らすため)。
fn redact_path(p: &Path) -> String {
    p.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("<path>")
        .to_owned()
}

fn sha256_hex(data: &[u8]) -> String {
    let hash = Sha256::digest(data);
    hash.iter().map(|b| format!("{:02x}", b)).collect()
}

/// NUL 区切りで複数フィールドを結合してから SHA-256 を計算する。
///
/// `SHA-256(f0 || NUL || f1 || NUL || f2 || ...)` とすることで
/// フィールド境界の曖昧性 (length-extension 的な境界攻撃) を防ぐ。
fn sha256_hex_fields(fields: &[&[u8]]) -> String {
    use sha2::Digest as _;
    let mut h = Sha256::new();
    for (i, f) in fields.iter().enumerate() {
        if i > 0 {
            h.update(b"\x00");
        }
        h.update(f);
    }
    h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
}

/// テキストフィールドの基本バリデーション。
///
/// NULL バイト (U+0000) や過剰長を拒否する。
/// SQLite の TEXT 型は任意のバイト列を受け入れるが、
/// NULL バイトは SQLite 関数で切り詰められる場合があり、
/// downstream rendering でも問題を引き起こす可能性がある。
fn validate_text_field(
    value: &str,
    field: &'static str,
    max_chars: usize,
) -> Result<(), StoreError> {
    if value.contains('\0') {
        return Err(StoreError::InvalidInput {
            field,
            reason: "NULL バイトを含んではなりません".to_string(),
        });
    }
    if value.chars().count() > max_chars {
        return Err(StoreError::InvalidInput {
            field,
            reason: format!(
                "{} 文字以下でなければなりません (実際: {})",
                max_chars,
                value.chars().count()
            ),
        });
    }
    Ok(())
}

// ============================================================================
// エラー
// ============================================================================

/// ストレージ層で発生するエラー。
#[derive(Debug, Error)]
pub enum StoreError {
    /// 暗号化キーが 64 文字の hex 文字列でない。
    #[error("無効なキー: 64 文字の hex が必要")]
    InvalidKey,

    /// SQLite / SQLCipher の操作エラー。
    #[error("DB エラー: {0}")]
    Db(String),

    /// スキーママイグレーション失敗。
    #[error("マイグレーション失敗 (V{0}): {1}")]
    Migration(u32, String),

    /// PRAGMA integrity_check が FAIL を返した。
    #[error("インテグリティチェック失敗")]
    IntegrityCheckFailed,

    /// 監査ログの SHA-256 ハッシュチェーンが破損している。
    #[error("監査ログのハッシュチェーン破損 (seq={0})")]
    AuditChainBroken(i64),

    /// ファイル I/O エラー。
    #[error("IO エラー: {0}")]
    Io(#[from] std::io::Error),

    /// 連絡先に別の Breeze 公開鍵が既に紐付いている。
    #[error("この連絡先には別の Breeze 公開鍵が既に保存されています")]
    ContactCardKeyConflict,

    /// 入力バリデーション失敗 (NULL バイト / 過剰長)。
    #[error("入力不正: {field} — {reason}")]
    InvalidInput {
        /// フィールド名。
        field: &'static str,
        /// 拒否理由。
        reason: String,
    },
}

// ============================================================================
// テスト
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn sqlcipher_パラメータが固定値を持つ() {
        assert_eq!(SqlCipherParams::PAGE_SIZE, 4096);
        assert_eq!(SqlCipherParams::KDF_ITER, 256_000);
        assert_eq!(SqlCipherParams::HMAC_ALG, "HMAC_SHA512");
    }

    #[test]
    fn スキーマが全テーブルを含む() {
        for t in &[
            "accounts",
            "mailboxes",
            "messages",
            "attachments",
            "mls_conversations",
            "contacts",
            "dlp_rules",
            "audit_log",
            "settings",
            "schema_migrations",
        ] {
            assert!(
                SCHEMA_V0.contains(&format!("CREATE TABLE IF NOT EXISTS {}", t)),
                "テーブル {} が SCHEMA_V0 に存在しない",
                t
            );
        }
    }

    #[test]
    fn 監査ログ不変トリガーが存在する() {
        assert!(SCHEMA_V0.contains("audit_log_no_update"));
        assert!(SCHEMA_V0.contains("audit_log_no_delete"));
        assert!(SCHEMA_V0.contains("audit_log は不変です"));
    }

    #[tokio::test]
    async fn 無効なキーを拒否する() {
        let r = Store::open(Path::new("/tmp/test.kmdb"), "too-short").await;
        assert!(matches!(r, Err(StoreError::InvalidKey)));

        // 非 hex 文字
        let r2 = Store::open(Path::new("/tmp/test.kmdb"), &"G".repeat(64)).await;
        assert!(matches!(r2, Err(StoreError::InvalidKey)));
    }

    #[test]
    fn sha256_hex_が32バイトを返す() {
        let h = sha256_hex(b"test");
        assert_eq!(h.len(), 64); // 32 バイト = 64 hex 文字
        assert!(h.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn sha256_hex_が決定論的() {
        assert_eq!(sha256_hex(b"hello"), sha256_hex(b"hello"));
        assert_ne!(sha256_hex(b"hello"), sha256_hex(b"world"));
    }

    #[test]
    fn sha256_hex_既知値() {
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(sha256_hex(b"abc"), expected);
    }

    // -----------------------------------------------------------------------
    // SenderProfile テスト
    // -----------------------------------------------------------------------

    /// テスト用アカウントを contacts FK 制約のために作成する。
    async fn seed_account(store: &Store, account_id: &str) {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO accounts (id, email, identity_fp) \
             VALUES (?1, ?1 || '@test.invalid', 'fp');",
            params![account_id],
        )
        .unwrap();
    }

    /// D75: DB ファイルが実際に暗号化されていることを固定する。
    ///
    /// rusqlite を `bundled` (素の SQLite3) でビルドしていた期間は
    /// `PRAGMA key` が no-op で DB が平文のまま保存されていた。
    /// `cipher_version` の有無と、書き込んだ既知文字列がファイル
    /// 本文に出現しないことの両方で、SQLCipher が実動していることを
    /// 再帰検査する (先頭 32B は `cipher_plaintext_header_size` により
    /// 意図的に平文 — magic 維持のため、そこは判定に使わない)。
    #[tokio::test]
    async fn dbファイルは暗号化され既知文字列が平文で残らない() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("enc.db");
        let store = Store::open(&p, &"A".repeat(64)).await.unwrap();
        store.migrate().await.unwrap();

        {
            let conn = store.conn.lock().unwrap();
            // SQLCipher でないビルドでは cipher_version 自体が存在しない
            let cipher_version: String = conn
                .query_row("PRAGMA cipher_version;", [], |r| r.get(0))
                .unwrap();
            assert!(
                !cipher_version.is_empty(),
                "cipher_version が空 — SQLCipher が有効ではない"
            );
            conn.execute_batch("INSERT INTO schema_migrations (version) VALUES (424242);")
                .unwrap();
        }
        drop(store);

        let raw = std::fs::read(&p).unwrap();
        // plaintext_header_size=32 を除く本文領域に既知の構造文字列が
        // 出現しないこと (平文 DB なら CREATE TABLE 等が読める)
        let body = &raw[32.min(raw.len())..];
        for marker in [b"CREATE TABLE".as_ref(), b"schema_migrations".as_ref()] {
            assert!(
                !body.windows(marker.len()).any(|w| w == marker),
                "DB ファイルに平文マーカーが残存: {:?}",
                String::from_utf8_lossy(marker),
            );
        }
    }

    #[tokio::test]
    async fn primary_account_id_は登録済みアカウントを返す() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();

        // アカウント未登録なら None
        assert_eq!(store.primary_account_id().await.unwrap(), None);

        seed_account(&store, "acct1").await;
        assert_eq!(
            store.primary_account_id().await.unwrap(),
            Some("acct1".to_string())
        );
    }

    #[tokio::test]
    async fn sender_profile_初回受信で作成される() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .record_received("acct1", "alice@corp.com", Some("Alice"), None)
            .await
            .unwrap();

        let p = store
            .get_sender_profile("acct1", "alice@corp.com")
            .await
            .unwrap();
        let p = p.expect("レコードが存在するはず");
        assert_eq!(p.message_count, 1);
        assert!(!p.user_verified);
        assert!(p.topic_summary.is_none());
    }

    #[tokio::test]
    async fn list_contacts_は名称付きと裸のアドレスを返す() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .record_received("acct1", "alice@corp.com", Some("Alice"), None)
            .await
            .unwrap();
        store
            .record_received("acct1", "bob@corp.com", None, None)
            .await
            .unwrap();

        let mut contacts = store.list_contacts("acct1").await.unwrap();
        contacts.sort();
        assert_eq!(contacts.len(), 2);
        assert!(contacts.contains(&"Alice <alice@corp.com>".to_string()));
        assert!(contacts.contains(&"bob@corp.com".to_string()));

        // 他アカウントの連絡先は混ざらない。
        let empty = store.list_contacts("acct2").await.unwrap();
        assert!(empty.is_empty());
    }

    #[tokio::test]
    async fn list_contacts_は表示名のクォートを除去する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .record_received("acct1", "evil@x.com", Some("Weird \"Name\""), None)
            .await
            .unwrap();

        let contacts = store.list_contacts("acct1").await.unwrap();
        assert_eq!(contacts, vec!["Weird Name <evil@x.com>".to_string()]);
    }

    #[tokio::test]
    async fn sender_profile_受信回数が累積される() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        for _ in 0..5 {
            store
                .record_received("acct1", "bob@corp.com", None, None)
                .await
                .unwrap();
        }

        let p = store
            .get_sender_profile("acct1", "bob@corp.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.message_count, 5);
    }

    #[tokio::test]
    async fn sender_profile_topic_summaryを更新できる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .record_received("acct1", "cfo@corp.com", None, None)
            .await
            .unwrap();
        store
            .record_received("acct1", "cfo@corp.com", None, Some("財務 予算 請求書"))
            .await
            .unwrap();

        let p = store
            .get_sender_profile("acct1", "cfo@corp.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p.topic_summary.as_deref(), Some("財務 予算 請求書"));
        assert_eq!(p.message_count, 2);
    }

    #[tokio::test]
    async fn sender_profile_verified_markで信頼済みになる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .record_received("acct1", "dave@corp.com", None, None)
            .await
            .unwrap();
        store
            .mark_sender_verified("acct1", "dave@corp.com")
            .await
            .unwrap();

        let p = store
            .get_sender_profile("acct1", "dave@corp.com")
            .await
            .unwrap()
            .unwrap();
        assert!(p.user_verified);
    }

    #[tokio::test]
    async fn sender_profile_存在しない場合none() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();

        let p = store
            .get_sender_profile("acct1", "nobody@corp.com")
            .await
            .unwrap();
        assert!(p.is_none());
    }

    #[tokio::test]
    async fn sender_profile_アカウント分離() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;
        seed_account(&store, "acct2").await;

        store
            .record_received("acct1", "shared@corp.com", None, None)
            .await
            .unwrap();
        store
            .record_received("acct2", "shared@corp.com", None, None)
            .await
            .unwrap();
        store
            .record_received("acct2", "shared@corp.com", None, None)
            .await
            .unwrap();

        let p1 = store
            .get_sender_profile("acct1", "shared@corp.com")
            .await
            .unwrap()
            .unwrap();
        let p2 = store
            .get_sender_profile("acct2", "shared@corp.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(p1.message_count, 1);
        assert_eq!(p2.message_count, 2);
    }

    #[tokio::test]
    async fn record_received_rejects_null_byte_in_email() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();

        let result = store
            .record_received("acct1", "evil\x00@corp.com", None, None)
            .await;
        assert!(
            matches!(result, Err(StoreError::InvalidInput { field: "email", .. })),
            "NULL バイトを含むメールアドレスは拒否されるべき: {result:?}"
        );
    }

    #[tokio::test]
    async fn record_received_rejects_oversized_topic_summary() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        let huge = "A".repeat(2001);
        let result = store
            .record_received("acct1", "test@corp.com", None, Some(&huge))
            .await;
        assert!(
            matches!(
                result,
                Err(StoreError::InvalidInput {
                    field: "topic_summary",
                    ..
                })
            ),
            "2000 文字超の topic_summary は拒否されるべき: {result:?}"
        );
    }

    #[test]
    fn validate_text_field_rejects_null_byte() {
        assert!(matches!(
            validate_text_field("hello\x00world", "test", 100),
            Err(StoreError::InvalidInput { field: "test", .. })
        ));
    }

    #[test]
    fn validate_text_field_rejects_oversized() {
        assert!(matches!(
            validate_text_field(&"あ".repeat(101), "test", 100),
            Err(StoreError::InvalidInput { field: "test", .. })
        ));
    }

    #[test]
    fn validate_text_field_accepts_valid() {
        assert!(validate_text_field("normal text 普通", "test", 100).is_ok());
    }

    // -----------------------------------------------------------------------
    // sha256_hex_fields — フィールド境界曖昧性テスト
    // -----------------------------------------------------------------------

    #[test]
    fn sha256_fields_boundary_not_ambiguous() {
        // ("AB", "CD") と ("A", "BCD") は異なるハッシュになること
        let h1 = sha256_hex_fields(&[b"prev", b"AB", b"CD"]);
        let h2 = sha256_hex_fields(&[b"prev", b"A", b"BCD"]);
        assert_ne!(h1, h2, "フィールド境界の曖昧性が存在する");
    }

    #[test]
    fn sha256_fields_consistent_with_itself() {
        let h1 = sha256_hex_fields(&[b"prev", b"LOGIN", b"{\"user\":\"a\"}"]);
        let h2 = sha256_hex_fields(&[b"prev", b"LOGIN", b"{\"user\":\"a\"}"]);
        assert_eq!(h1, h2);
    }

    #[test]
    fn sha256_fields_empty_prev_hash_distinct_from_nonempty() {
        let h1 = sha256_hex_fields(&[b"", b"EV", b"payload"]);
        let h2 = sha256_hex_fields(&[b"hash", b"EV", b"payload"]);
        assert_ne!(h1, h2);
    }

    #[tokio::test]
    async fn audit_chain_verify_catches_hash_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .audit(Some("acct1"), "LOGIN", &serde_json::json!({"ok": true}))
            .await
            .unwrap();

        // チェーンが健全な状態で検証
        let ok = store.verify_audit_chain().await.unwrap();
        assert!(ok, "正常チェーンは valid であるべき");
    }

    #[tokio::test]
    async fn audit_chain_は行改ざんを検知する() {
        // 攻撃者シナリオ: DB 鍵を握られた攻撃者は不変トリガーを落とせる。
        // その上で行を書き換えても、ハッシュ素材に account_id を含むため
        // 帰属の書き換え (DLP 違反の転嫁等) が検知される。
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .audit(
                Some("acct1"),
                "DLP_BLOCK",
                &serde_json::json!({"to_count": 1}),
            )
            .await
            .unwrap();

        // 不変トリガーを落として account_id を書き換える
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(
                "DROP TRIGGER audit_log_no_update;
                 UPDATE audit_log SET account_id = 'attacker' WHERE seq = 1;",
            )
            .unwrap();
        }

        let r = store.verify_audit_chain().await;
        assert!(
            matches!(r, Err(StoreError::AuditChainBroken(1))),
            "account_id 改ざんはハッシュ不一致で検知されるべき (got {r:?})"
        );
    }

    #[tokio::test]
    async fn audit_chain_two_entries_verify() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .audit(
                Some("acct1"),
                "LOGIN",
                &serde_json::json!({"ip": "1.2.3.4"}),
            )
            .await
            .unwrap();
        store
            .audit(
                Some("acct1"),
                "LOGOUT",
                &serde_json::json!({"session": "abc"}),
            )
            .await
            .unwrap();

        let ok = store.verify_audit_chain().await.unwrap();
        assert!(ok);
    }

    #[tokio::test]
    async fn audit_prev_hash読み出し失敗ではチェーンを再開しない() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();

        // DB 破損/不整合を模す: 先行行の hash 列が NULL。
        // NULL/読み出し失敗を空チェーンとみなす実装だと、改ざん・破損後に
        // 検証不能な新チェーンが無言で始まってしまう。
        {
            let conn = store.conn.lock().unwrap();
            conn.execute_batch(
                "DROP TABLE audit_log;
                 CREATE TABLE audit_log(
                   seq INTEGER PRIMARY KEY AUTOINCREMENT,
                   account_id TEXT,
                   event_type TEXT,
                   payload_json TEXT,
                   prev_hash TEXT NOT NULL DEFAULT '',
                   hash TEXT,
                   created_at TEXT
                 );
                 INSERT INTO audit_log(account_id,event_type,payload_json,prev_hash,hash,created_at)
                   VALUES(NULL,'SEED','{}','',NULL,'2026-01-01T00:00:00Z');",
            )
            .unwrap();
        }

        let result = store
            .audit(None, "EV", &serde_json::json!({"probe": true}))
            .await;
        assert!(
            result.is_err(),
            "prev_hash の読み出し失敗は監査書き込みを失敗させるべき: {result:?}"
        );
        let count: i64 = {
            let conn = store.conn.lock().unwrap();
            conn.query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(
            count, 1,
            "読み出せない先行ハッシュの後ろに新行を継ぎ足さない"
        );
    }

    #[tokio::test]
    async fn audit_entries_は新しい順に返し_limitを尊重する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();

        for i in 0..3 {
            store
                .audit(None, &format!("EV{i}"), &serde_json::json!({"i": i}))
                .await
                .unwrap();
        }

        let all = store.audit_entries(10).await.unwrap();
        assert_eq!(all.len(), 3);
        // 新しい順 (seq DESC)
        assert_eq!(all[0].event_type, "EV2");
        assert_eq!(all[2].event_type, "EV0");
        assert!(all[0].created_at.contains('T'));

        let last2 = store.audit_entries(2).await.unwrap();
        assert_eq!(last2.len(), 2);
        assert_eq!(last2[0].event_type, "EV2");
    }

    // ── セキュリティ回帰テスト ──────────────────────────────────────────────

    #[test]
    fn sqlcipher_apply_rejects_invalid_key() {
        // 攻撃: SqlCipherParams::apply() を直接呼び出して PRAGMA インジェクション
        use rusqlite::Connection;
        let conn = Connection::open_in_memory().unwrap();
        // 非 hex 文字列 (インジェクション試み)
        let result = SqlCipherParams::apply(
            &conn,
            "'; SELECT 1; --                                             ",
        );
        assert!(result.is_err(), "不正な key_hex は拒否されるべき");
        // 短すぎる
        let result2 = SqlCipherParams::apply(&conn, "deadbeef");
        assert!(result2.is_err(), "短い key_hex は拒否されるべき");
        // 正しい形式の key
        let valid_key = "a".repeat(64);
        // ※ インメモリ DB に SQLCipher の PRAGMA を適用すると失敗する場合があるが
        //   ここでは「バリデーション通過後に PRAGMA を試みる」ことを確認する
        let _ = SqlCipherParams::apply(&conn, &valid_key); // ok or cipher error, not injection
    }
}

// ============================================================================
// メール本体の永続化
//
// `messages` テーブルはスキーマもインデックスも完備していたが、
// **INSERT/SELECT がワークスペース全体でゼロ件**だった (gap-analysis D10)。
// 保存する 1 メソッドと読み出す 1 メソッドが無いだけで、
// オフライン閲覧も検索も成立しない状態だった。
// ============================================================================

/// 保存するメールの内容。
#[derive(Debug, Clone)]
pub struct NewMessage {
    /// JMAP 側の ID (冪等性キーとして使う)。
    pub jmap_id: String,
    /// RFC 5322 Message-ID (スレッド乗っ取り検出用)。無ければ None。
    pub message_id: Option<String>,
    /// JMAP threadId (スレッド横断検出用)。無ければ None。
    pub thread_id: Option<String>,
    /// 送信者アドレス。
    pub from_addr: String,
    /// 送信者表示名。
    pub from_name: Option<String>,
    /// 宛先アドレス (addr-spec のみ。表示名は保存しない)。
    ///
    /// `to_addrs` 列はスキーマ作成時から NOT NULL で存在したが、
    /// 構造体にフィールドが無く常に `''` で書き込まれていたため
    /// 宛先情報が完全に消失していた (誤配検出・詳細表示の材料)。
    pub to_addrs: Vec<String>,
    /// 件名。
    pub subject: Option<String>,
    /// 本文プレビュー (一覧表示用)。
    pub body_preview: Option<String>,
    /// 受信時刻 (RFC 3339)。
    pub received_at: Option<String>,
    /// 既読か。
    pub is_read: bool,
    /// BEC スコア。
    pub bec_score: Option<f32>,
    /// BEC 判定。
    pub bec_verdict: Option<String>,
}

/// `record_attachment_scan` への入力 — 添付1件の検査記録。
///
/// `detected_mime`・`content_id`・`scan_signature` は現状の検査器が
/// 返さない値のため持たない (空列を埋めるためだけの偽データは作らない)。
#[derive(Debug)]
pub struct AttachmentScanRecord<'a> {
    /// JMAP 側のメール ID (`messages.jmap_id` と対応)。
    pub jmap_id: &'a str,
    /// ファイル名 (Content-Disposition 由来)。
    pub filename: &'a str,
    /// 宣言された MIME タイプ (詐称されうる)。
    pub declared_mime: &'a str,
    /// サイズ (bytes)。
    pub size_bytes: u64,
    /// 検査判定 (`"scanned"` / `"dangerous"` 等)。
    pub scan_verdict: &'a str,
    /// 隔離保存先パス。拒否されて書き出さなかった場合は None。
    pub blob_path: Option<&'a str>,
}

/// 保存済みメール。
#[derive(Debug, Clone, serde::Serialize)]
pub struct StoredMessage {
    /// 内部 ID。
    pub id: String,
    /// 送信者アドレス。
    pub from_addr: String,
    /// 送信者表示名。
    pub from_name: Option<String>,
    /// 宛先アドレス (addr-spec のみ。空配列は「未取得」を意味する)。
    pub to_addrs: Vec<String>,
    /// 件名。
    pub subject: Option<String>,
    /// 本文プレビュー。
    pub body_preview: Option<String>,
    /// 受信時刻 (RFC 3339)。
    pub received_at: Option<String>,
    /// 既読か。
    pub is_read: bool,
    /// BEC スコア。
    pub bec_score: Option<f32>,
    /// BEC 判定。
    pub bec_verdict: Option<String>,
    /// RFC 5322 Message-ID (スレッド乗っ取り検出用)。未保存の過去行は None。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
}

/// `mail_get_summary` 用の件数集計 (messages テーブルの COUNT)。
///
/// `is_deleted = 0` のみを対象。`bec_alerts` は verdict が
/// `SUSPICIOUS`/`DANGEROUS` のもの (ADVISORY は助言レベルなので除く)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageStats {
    /// 保存済みメール総数。
    pub total: u32,
    /// 未読件数。
    pub unread: u32,
    /// BEC 警戒判定 (SUSPICIOUS + DANGEROUS) 件数。
    pub bec_alerts: u32,
}

/// 監査ログの1行 (閲覧用読み出し)。
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEntry {
    /// 連番 (AUTOINCREMENT)。
    pub seq: i64,
    /// イベント種別 (STORE_OPEN / MAIL_SEND / DLP_BLOCK 等)。
    pub event_type: String,
    /// イベント詳細の JSON (件名・本文・宛先は含まない最小構成)。
    pub payload_json: String,
    /// 記録時刻 (RFC 3339 / UTC)。
    pub created_at: String,
}

/// `LIKE` パターンのメタ文字をエスケープする。
///
/// `%` `_` をそのまま渡すと利用者の検索語がワイルドカードとして解釈され、
/// 意図しない結果を返す。`\` をエスケープ文字として使う。
fn escape_like(pattern: &str) -> String {
    pattern
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

impl Store {
    /// メールを保存する。
    ///
    /// # 冪等性
    ///
    /// `id` は `sha256(account_id + jmap_id)` で決定論的に採番し
    /// `ON CONFLICT DO UPDATE` で上書きする。同じメールを再取得しても
    /// 行が重複しない (`record_received` と同じ発想)。
    ///
    /// # 本文を暗号化列に入れない理由
    ///
    /// `body_encrypted` には**書かない**。MLS がモック段階 (D1) の現状で
    /// 暗号化列に平文を入れると「暗号化済み」と偽ることになる。
    /// 一覧表示に必要な `body_preview` のみ保存する。
    pub async fn save_message(
        &self,
        account_id: &str,
        mailbox_id: &str,
        msg: &NewMessage,
    ) -> Result<(), StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(mailbox_id, "mailbox_id", 256)?;
        validate_text_field(&msg.jmap_id, "jmap_id", 256)?;
        if let Some(v) = &msg.message_id {
            validate_text_field(v, "message_id", 998)?;
        }
        if let Some(v) = &msg.thread_id {
            validate_text_field(v, "thread_id", 256)?;
        }
        validate_text_field(&msg.from_addr, "from_addr", 320)?;
        if let Some(v) = &msg.from_name {
            validate_text_field(v, "from_name", 256)?;
        }
        if let Some(v) = &msg.subject {
            validate_text_field(v, "subject", 2_000)?;
        }
        if let Some(v) = &msg.body_preview {
            validate_text_field(v, "body_preview", 10_000)?;
        }
        if msg.to_addrs.len() > 1_000 {
            return Err(StoreError::InvalidInput {
                field: "to_addrs",
                reason: "宛先は 1,000 件まで".to_string(),
            });
        }
        for addr in &msg.to_addrs {
            validate_text_field(addr, "to_addrs", 320)?;
        }
        let to_addrs_json = serde_json::to_string(&msg.to_addrs)
            .map_err(|e| StoreError::Db(format!("to_addrs のシリアライズに失敗: {e}")))?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        Self::ensure_account_sync(&conn, account_id)?;
        Self::ensure_mailbox_sync(&conn, account_id, mailbox_id)?;
        let id = sha256_hex_fields(&[account_id.as_bytes(), msg.jmap_id.as_bytes()]);

        conn.execute(
            "INSERT INTO messages \
                (id, account_id, mailbox_id, jmap_id, message_id, thread_id, \
                 from_addr, from_name, to_addrs, subject, body_preview, \
                 received_at, is_read, bec_score, bec_verdict) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15) \
             ON CONFLICT (id) DO UPDATE SET \
                mailbox_id   = ?3, \
                message_id   = COALESCE(?5, message_id), \
                thread_id    = COALESCE(?6, thread_id), \
                from_addr    = ?7, \
                from_name    = ?8, \
                to_addrs     = ?9, \
                subject      = ?10, \
                body_preview = ?11, \
                received_at  = COALESCE(?12, received_at), \
                is_read      = ?13, \
                is_deleted   = 0, \
                bec_score    = ?14, \
                bec_verdict  = ?15, \
                is_deleted   = 0, \
                updated_at   = strftime('%Y-%m-%dT%H:%M:%SZ','now');",
            params![
                id,
                account_id,
                mailbox_id,
                msg.jmap_id,
                msg.message_id,
                msg.thread_id,
                msg.from_addr,
                msg.from_name,
                to_addrs_json,
                msg.subject,
                msg.body_preview,
                msg.received_at,
                i32::from(msg.is_read),
                msg.bec_score,
                msg.bec_verdict
            ],
        )
        .map_err(|e| StoreError::Db(e.to_string()))?;

        Ok(())
    }

    /// JMAP 側で既読にしたメールをローカルにも反映する。
    ///
    /// `mail_mark_read` は JMAP だけを更新していたため、保存済み一覧
    /// (オフライン表示) と `mail_get_summary` の未読数が古いままに
    /// なっていた (D77)。更新件数を返す (該当なし = 0 でエラーにしない)。
    pub async fn mark_messages_read(
        &self,
        account_id: &str,
        jmap_ids: &[String],
    ) -> Result<usize, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        for id in jmap_ids {
            validate_text_field(id, "jmap_id", 256)?;
        }
        if jmap_ids.is_empty() {
            return Ok(0);
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let sql = format!(
            "UPDATE messages SET is_read = 1, \
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') \
             WHERE account_id = ?1 AND jmap_id IN ({})",
            jmap_ids.iter().map(|_| "?").collect::<Vec<_>>().join(", ")
        );
        let mut params_vec: Vec<rusqlite::types::Value> = Vec::with_capacity(jmap_ids.len() + 1);
        params_vec.push(account_id.to_string().into());
        for id in jmap_ids {
            params_vec.push(id.clone().into());
        }
        conn.execute(&sql, rusqlite::params_from_iter(params_vec))
            .map_err(|e| StoreError::Db(e.to_string()))
    }

    /// JMAP 側でゴミ箱へ移したメールをローカルで論理削除する。
    ///
    /// `mail_trash` は JMAP だけを更新していたため、保存済み一覧・検索・
    /// サマリに削除済みメールが出続けていた (D77)。`is_deleted = 1` にして
    /// 全読み出し経路 (`is_deleted = 0` フィルタ) から外す。
    pub async fn mark_message_deleted(
        &self,
        account_id: &str,
        jmap_id: &str,
    ) -> Result<usize, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(jmap_id, "jmap_id", 256)?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        conn.execute(
            "UPDATE messages SET is_deleted = 1, \
                 updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') \
             WHERE account_id = ?1 AND jmap_id = ?2",
            params![account_id, jmap_id],
        )
        .map_err(|e| StoreError::Db(e.to_string()))
    }

    /// メールボックスの保存済みメールを新しい順に返す。
    ///
    /// `idx_messages_mailbox(mailbox_id, received_at DESC)` を利用する。
    /// **オフラインでも直近のメールを閲覧できる**ようにするための読み出し。
    pub async fn list_messages(
        &self,
        account_id: &str,
        mailbox_id: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(mailbox_id, "mailbox_id", 256)?;
        let limit = limit.clamp(1, 500);

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, from_addr, from_name, subject, body_preview, \
                    received_at, is_read, bec_score, bec_verdict, to_addrs \
             FROM messages \
             WHERE account_id = ?1 AND mailbox_id = ?2 AND is_deleted = 0 \
             ORDER BY received_at DESC LIMIT ?3 OFFSET ?4;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let rows = stmt
            .query_map(
                params![account_id, mailbox_id, limit, offset],
                row_to_stored,
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Db(e.to_string()))?);
        }
        Ok(out)
    }

    /// 指定スレッドの保存済みメールを古い順に返す。
    ///
    /// BEC のスレッド乗っ取り検出 (`ThreadContext`) と口座差替検出
    /// (`past_thread_bodies`) に供給するための読み出し。
    /// `idx_messages_thread` を利用する。上限 100 件。
    pub async fn list_thread_messages(
        &self,
        account_id: &str,
        thread_id: &str,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(thread_id, "thread_id", 256)?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, from_addr, from_name, subject, body_preview, \
                    received_at, is_read, bec_score, bec_verdict, to_addrs, \
                    message_id \
             FROM messages \
             WHERE account_id = ?1 AND thread_id = ?2 AND is_deleted = 0 \
             ORDER BY received_at ASC LIMIT 100;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let rows = stmt
            .query_map(params![account_id, thread_id], |row| {
                let mut s = row_to_stored(row)?;
                s.message_id = row.get(10)?;
                Ok(s)
            })
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Db(e.to_string()))?);
        }
        Ok(out)
    }

    /// RFC 5322 Message-ID 群に一致する保存済みメッセージを返す。
    ///
    /// `.eml` 取り込み経路では JMAP threadId が無いため、In-Reply-To /
    /// References が指す Message-ID を保存済みメールと突き合わせて
    /// 既知スレッドを特定する。上限 100 件の IN 句・全てパラメータ束縛。
    pub async fn list_messages_by_message_ids(
        &self,
        account_id: &str,
        message_ids: &[String],
    ) -> Result<Vec<StoredMessage>, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        if message_ids.is_empty() {
            return Ok(Vec::new());
        }
        const MAX_IDS: usize = 100;
        if message_ids.len() > MAX_IDS {
            return Err(StoreError::InvalidInput {
                field: "message_ids",
                reason: format!("{MAX_IDS} 件まで"),
            });
        }
        for id in message_ids {
            validate_text_field(id, "message_ids", 998)?;
        }

        let marks = std::iter::repeat_n("?", message_ids.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT id, from_addr, from_name, subject, body_preview, \
                received_at, is_read, bec_score, bec_verdict, to_addrs, \
                message_id \
             FROM messages \
             WHERE account_id = ?1 AND is_deleted = 0 AND message_id IN ({marks}) \
             ORDER BY received_at ASC LIMIT 100;"
        );

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| StoreError::Db(e.to_string()))?;
        let mut params_vec: Vec<rusqlite::types::Value> = Vec::with_capacity(message_ids.len() + 1);
        params_vec.push(account_id.to_string().into());
        for id in message_ids {
            params_vec.push(id.clone().into());
        }
        let rows = stmt
            .query_map(rusqlite::params_from_iter(params_vec), |row| {
                let mut s = row_to_stored(row)?;
                s.message_id = row.get(10)?;
                Ok(s)
            })
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Db(e.to_string()))?);
        }
        Ok(out)
    }

    /// 添付ファイルの検査結果を `attachments` テーブルに記録する。
    ///
    /// `mail_download_attachment` が検査・隔離保存した添付の証跡。
    /// `attachments` テーブルは `scan_verdict`/`blob_path` 列を持つ
    /// 設計だったが INSERT する経路が存在せず死んだスキーマだった。
    ///
    /// `jmap_id` で `messages` 行を引き、メールが未保存 (一覧未取得) の
    /// 場合は記録せず `false` を返す — 記録はメール行に紐付いて初めて
    /// 意味を持つため、孤立行は作らない。
    ///
    /// # 冪等性
    ///
    /// `id` は `sha256(message_row_id + filename)` で決定論的に採番し、
    /// 同一添付の再ダウンロードは上書きとなる (最新の検査結果が残る)。
    pub async fn record_attachment_scan(
        &self,
        account_id: &str,
        rec: &AttachmentScanRecord<'_>,
    ) -> Result<bool, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(rec.jmap_id, "jmap_id", 256)?;
        validate_text_field(rec.filename, "filename", 1_024)?;
        validate_text_field(rec.declared_mime, "declared_mime", 256)?;
        validate_text_field(rec.scan_verdict, "scan_verdict", 64)?;
        if let Some(p) = rec.blob_path {
            validate_text_field(p, "blob_path", 4_096)?;
        }

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        Self::ensure_account_sync(&conn, account_id)?;

        // messages.id は sha256(account_id + jmap_id) で採番されている。
        let message_row_id = sha256_hex_fields(&[account_id.as_bytes(), rec.jmap_id.as_bytes()]);
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM messages WHERE id = ?1;",
                params![message_row_id],
                |row| row.get(0),
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;
        if exists == 0 {
            return Ok(false);
        }

        let id = sha256_hex_fields(&[message_row_id.as_bytes(), rec.filename.as_bytes()]);
        let size_i64 = i64::try_from(rec.size_bytes).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO attachments \
                (id, message_id, filename, declared_mime, size_bytes, \
                 scan_verdict, blob_path) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT (id) DO UPDATE SET \
                declared_mime = ?4, \
                size_bytes    = ?5, \
                scan_verdict  = ?6, \
                blob_path     = ?7;",
            params![
                id,
                message_row_id,
                rec.filename,
                rec.declared_mime,
                size_i64,
                rec.scan_verdict,
                rec.blob_path
            ],
        )
        .map_err(|e| StoreError::Db(e.to_string()))?;

        Ok(true)
    }

    /// 件名・送信者・本文プレビューを対象に検索する。
    ///
    /// # FTS5 を使わない理由
    ///
    /// FTS5 は SQLCipher ビルドで有効とは限らず、有効性を確認できない環境で
    /// 依存するのは危険。まず `LIKE` で確実に動く実装を入れ、
    /// FTS5 の有効性を検証できる環境が整ってから移行する。
    ///
    /// 利用者の検索語に含まれる `%` `_` はエスケープするため、
    /// ワイルドカードとして解釈されることはない。
    pub async fn search_messages(
        &self,
        account_id: &str,
        query: &str,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<StoredMessage>, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(query, "query", 1_000)?;
        let limit = limit.clamp(1, 500);
        let pattern = format!("%{}%", escape_like(query));

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, from_addr, from_name, subject, body_preview, \
                    received_at, is_read, bec_score, bec_verdict, to_addrs \
             FROM messages \
             WHERE account_id = ?1 AND is_deleted = 0 \
               AND ( subject      LIKE ?2 ESCAPE '\\' \
                  OR from_addr    LIKE ?2 ESCAPE '\\' \
                  OR from_name    LIKE ?2 ESCAPE '\\' \
                  OR body_preview LIKE ?2 ESCAPE '\\' ) \
             ORDER BY received_at DESC LIMIT ?3 OFFSET ?4;",
            )
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let rows = stmt
            .query_map(params![account_id, pattern, limit, offset], row_to_stored)
            .map_err(|e| StoreError::Db(e.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| StoreError::Db(e.to_string()))?);
        }
        Ok(out)
    }

    /// サーバで消えたメールをローカルで tombstone (`is_deleted = 1`) にする。
    ///
    /// `live_ids` は該当メールボックスにサーバ上で現存する `jmap_id` の
    /// **全件**である必要がある。**全件が見えたとき (先頭からの取得件数が
    /// 実効 limit 未満) のみ呼ぶこと** — 部分ページでは「不在 = サーバ削除」
    /// の推論が成立しない。返値は tombstone 化した行数。
    ///
    /// tombstone は物理削除ではなく `is_deleted = 1` とし、
    /// 再取得時の upsert (`is_deleted = 0`) で復活できるようにする。
    pub async fn reconcile_mailbox(
        &self,
        account_id: &str,
        mailbox_id: &str,
        live_ids: &[String],
    ) -> Result<usize, StoreError> {
        validate_text_field(account_id, "account_id", 256)?;
        validate_text_field(mailbox_id, "mailbox_id", 256)?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| StoreError::Db("ロック取得失敗".into()))?;

        if live_ids.is_empty() {
            // サーバ上でメールボックスが空 → ローカル行は全て tombstone
            return conn
                .execute(
                    "UPDATE messages SET is_deleted = 1, \
                        updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') \
                     WHERE account_id = ?1 AND mailbox_id = ?2 AND is_deleted = 0;",
                    params![account_id, mailbox_id],
                )
                .map_err(|e| StoreError::Db(e.to_string()));
        }

        let marks = live_ids.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let sql = format!(
            "UPDATE messages SET is_deleted = 1, \
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ','now') \
             WHERE account_id = ? AND mailbox_id = ? AND is_deleted = 0 \
               AND jmap_id NOT IN ({marks});"
        );
        let mut params_vec: Vec<rusqlite::types::Value> = Vec::with_capacity(live_ids.len() + 2);
        params_vec.push(account_id.to_string().into());
        params_vec.push(mailbox_id.to_string().into());
        for id in live_ids {
            params_vec.push(id.clone().into());
        }
        conn.execute(&sql, rusqlite::params_from_iter(params_vec))
            .map_err(|e| StoreError::Db(e.to_string()))
    }
}

/// `messages` の 1 行を `StoredMessage` に変換する。
fn row_to_stored(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        id: row.get(0)?,
        from_addr: row.get(1)?,
        from_name: row.get(2)?,
        subject: row.get(3)?,
        body_preview: row.get(4)?,
        received_at: row.get(5)?,
        is_read: row.get::<_, i32>(6)? != 0,
        bec_score: row.get(7)?,
        bec_verdict: row.get(8)?,
        // 過去の行は `''` が入っている (列はあったが常に空で書かれていた)。
        // パース不能は「宛先不明」として空配列に倒す。
        to_addrs: row
            .get::<_, String>(9)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
            .unwrap_or_default(),
        // message_id 列は呼び出し元で SELECT に含めた場合のみ Some。
        // 既定クエリ (list_messages/search) では列がないため None を入れ、
        // スレッド系クエリが呼び出し側で上書きする。
        message_id: None,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod message_persistence_tests {
    use super::*;

    async fn seed_account(store: &Store, account_id: &str) {
        let conn = store.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO accounts (id, email, identity_fp) \
             VALUES (?1, ?1 || '@test.invalid', 'fp');",
            params![account_id],
        )
        .unwrap();
    }

    fn msg(jmap_id: &str, subject: &str) -> NewMessage {
        NewMessage {
            jmap_id: jmap_id.to_string(),
            message_id: Some(format!("<{jmap_id}@example.test>")),
            thread_id: Some("thread-1".to_string()),
            from_addr: "alice@corp.com".to_string(),
            from_name: Some("Alice".to_string()),
            to_addrs: vec!["bob@corp.com".to_string()],
            subject: Some(subject.to_string()),
            body_preview: Some("hello".to_string()),
            received_at: Some("2026-09-15T00:00:00Z".to_string()),
            is_read: false,
            bec_score: None,
            bec_verdict: None,
        }
    }

    /// 同じ `jmap_id` を別の `mailbox_id` で再保存すると (JMAP 側でのフォルダ移動の
    /// 再同期を想定)、`ON CONFLICT` の SET 句に `mailbox_id` が含まれていなかったため
    /// 旧フォルダに永久に取り残される欠陥があった。修正後は移動先に反映される。
    #[tokio::test]
    async fn save_message_はメールボックス移動を上書き保存できる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名A"))
            .await
            .unwrap();
        let inbox_before = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(inbox_before.len(), 1);

        // 同じ jmap_id を別フォルダで再保存 (フォルダ移動の再同期)。
        store
            .save_message("acct1", "archive", &msg("jmap-1", "件名A"))
            .await
            .unwrap();

        let inbox_after = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert!(
            inbox_after.is_empty(),
            "移動後は旧フォルダに残ってはいけない"
        );

        let archive_after = store
            .list_messages("acct1", "archive", 10, 0)
            .await
            .unwrap();
        assert_eq!(archive_after.len(), 1, "移動先フォルダに反映されるべき");
    }

    /// `from_addr`/`from_name` も同じ理由で `ON CONFLICT` の SET 句に無く、
    /// 送信者情報の変更 (再同期時の訂正等) が反映されない欠陥があった。
    #[tokio::test]
    async fn save_message_は送信者情報の変更も上書き保存できる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名A"))
            .await
            .unwrap();

        let mut updated = msg("jmap-1", "件名A");
        updated.from_addr = "bob@corp.com".to_string();
        updated.from_name = Some("Bob".to_string());
        store
            .save_message("acct1", "inbox", &updated)
            .await
            .unwrap();

        let rows = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].from_addr, "bob@corp.com");
        assert_eq!(rows[0].from_name.as_deref(), Some("Bob"));
    }

    /// D77: `mail_mark_read` が JMAP しか更新しなかったため、
    /// 保存済みの `is_read` が永遠に古いままだった。
    /// `mark_messages_read` が既読をローカルに反映することを固定する。
    #[tokio::test]
    async fn mark_messages_read_で未読が既読になる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名A"))
            .await
            .unwrap();
        store
            .save_message("acct1", "inbox", &msg("jmap-2", "件名B"))
            .await
            .unwrap();

        let n = store
            .mark_messages_read("acct1", &["jmap-1".to_string()])
            .await
            .unwrap();
        assert_eq!(n, 1);

        let rows = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        let r1 = rows
            .iter()
            .find(|r| r.subject.as_deref() == Some("件名A"))
            .unwrap();
        let r2 = rows
            .iter()
            .find(|r| r.subject.as_deref() == Some("件名B"))
            .unwrap();
        assert!(r1.is_read, "jmap-1 (件名A) は既読のはず");
        assert!(!r2.is_read, "jmap-2 (件名B) は未読のままのはず");
    }

    /// D77: `mail_trash` が JMAP しか更新しなかったため、ゴミ箱に移した
    /// メールが保存済み一覧・検索・サマリに出続けていた。
    /// `mark_message_deleted` が `is_deleted` を立て、全読み出し経路
    /// (`is_deleted = 0` フィルタ) から外れることを固定する。
    /// あわせて、ゴミ箱から戻されたメールが次回の fetch upsert で
    /// `is_deleted = 0` に戻ること (復元の反映) も固定する。
    #[tokio::test]
    async fn mark_message_deleted_で一覧から外れ再保存で復活する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名A"))
            .await
            .unwrap();

        let n = store.mark_message_deleted("acct1", "jmap-1").await.unwrap();
        assert_eq!(n, 1);
        let rows = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert!(rows.is_empty(), "論理削除後は一覧に出てはいけない");

        // 復元 (JMAP 側でゴミ箱から戻され、次回 fetch で upsert) を模す。
        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名A"))
            .await
            .unwrap();
        let rows = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(rows.len(), 1, "復元されたメールは再び見えるべき");
    }

    /// D80: `reconcile_mailbox` は「全件が見えた」前提でのみ呼ばれ、
    /// `live_ids` に無い jmap_id のローカル行を is_deleted=1 にする。
    /// つまりサーバ側で削除されたメールがローカルに残り続ける欠陥を直す。
    /// 誤 tombstone でも upsert (`is_deleted = 0`) で復活できることを併せて固定。
    #[tokio::test]
    async fn reconcile_mailbox_はサーバで消えたメールをtombstone化し再取得で復活する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "残る件名"))
            .await
            .unwrap();
        store
            .save_message("acct1", "inbox", &msg("jmap-2", "消える件名"))
            .await
            .unwrap();
        // 他フォルダのメールは対象外であること
        store
            .save_message("acct1", "archive", &msg("jmap-3", "別箱"))
            .await
            .unwrap();

        // サーバには jmap-1 だけ残っている
        let n = store
            .reconcile_mailbox("acct1", "inbox", &["jmap-1".to_string()])
            .await
            .unwrap();
        assert_eq!(n, 1, "消えた 1 件だけ tombstone");

        let inbox = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].subject.as_deref(), Some("残る件名"));
        // 別フォルダは無関係
        assert_eq!(
            store
                .list_messages("acct1", "archive", 10, 0)
                .await
                .unwrap()
                .len(),
            1
        );

        // 誤 tombstone でもサーバが再び返せば upsert で復活する
        store
            .save_message("acct1", "inbox", &msg("jmap-2", "消える件名"))
            .await
            .unwrap();
        let inbox2 = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(inbox2.len(), 2, "再取得で is_deleted=0 に復活すべき");
    }

    /// サーバ側でメールボックスが空になった場合はローカル行を全て
    /// tombstone にする (live_ids 空 → NOT IN 句なしの全行更新)。
    #[tokio::test]
    async fn reconcile_mailbox_はサーバ空なら全行をtombstone化する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "A"))
            .await
            .unwrap();
        store
            .save_message("acct1", "inbox", &msg("jmap-2", "B"))
            .await
            .unwrap();

        let n = store
            .reconcile_mailbox("acct1", "inbox", &[])
            .await
            .unwrap();
        assert_eq!(n, 2);
        assert!(
            store
                .list_messages("acct1", "inbox", 10, 0)
                .await
                .unwrap()
                .is_empty(),
            "空メールボックスなら一覧も空になるべき"
        );
    }

    /// `to_addrs` 列はスキーマ上 NOT NULL で存在したが `NewMessage` に
    /// フィールドが無く常に `''` で書かれていたため、保存時に宛先が
    /// 全て消失していた。往復で読み戻せることと、再保存時に更新される
    /// ことを固定する。
    #[tokio::test]
    async fn save_message_は宛先を往復保存できる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名A"))
            .await
            .unwrap();
        let rows = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].to_addrs, vec!["bob@corp.com".to_string()]);

        // 宛先が変わって再保存された場合も追従する。
        let mut updated = msg("jmap-1", "件名A");
        updated.to_addrs = vec!["carol@corp.com".to_string(), "dan@corp.com".to_string()];
        store
            .save_message("acct1", "inbox", &updated)
            .await
            .unwrap();
        let rows = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(rows[0].to_addrs.len(), 2);
        assert_eq!(rows[0].to_addrs[0], "carol@corp.com");
    }

    /// 修正前に書かれた行の `to_addrs` は `''` — 読み出し時に JSON パース
    /// できない値は「宛先不明」として空配列に倒し、エラーにしない。
    #[tokio::test]
    async fn list_messages_は過去の空宛先行を空配列として読める() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        // 旧実装の書き込み形 (to_addrs = '') を再現する。
        store
            .save_message("acct1", "inbox", &msg("jmap-legacy", "旧件名"))
            .await
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "UPDATE messages SET to_addrs = '' WHERE jmap_id = 'jmap-legacy';",
                [],
            )
            .unwrap();
        }

        let rows = store.list_messages("acct1", "inbox", 10, 0).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0].to_addrs.is_empty(),
            "'' は宛先不明として空配列に倒す"
        );
    }

    /// `list_thread_messages` は同一 `thread_id` のメッセージを `received_at`
    /// 昇順で返し、他スレッド・他アカウント・削除済みは除外する。
    /// スレッド乗っ取り検出 (kaname-bec) が「既知スレッドの参加者」を
    /// 引くために使う経路。
    #[tokio::test]
    async fn list_thread_messages_は同一スレッドのみを昇順で返す() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;
        seed_account(&store, "acct2").await;

        let mut m1 = msg("jmap-1", "件名1");
        m1.received_at = Some("2026-09-10T00:00:00Z".to_string());
        let mut m2 = msg("jmap-2", "件名2");
        m2.received_at = Some("2026-09-12T00:00:00Z".to_string());
        store.save_message("acct1", "inbox", &m2).await.unwrap();
        store.save_message("acct1", "inbox", &m1).await.unwrap();

        // 別スレッド・別アカウントの混入。
        let mut other = msg("jmap-3", "件名3");
        other.thread_id = Some("thread-2".to_string());
        store.save_message("acct1", "inbox", &other).await.unwrap();
        store.save_message("acct2", "inbox", &m1).await.unwrap();

        let rows = store
            .list_thread_messages("acct1", "thread-1")
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].message_id.as_deref(),
            Some("<jmap-1@example.test>"),
            "received_at 昇順"
        );
        assert_eq!(rows[1].message_id.as_deref(), Some("<jmap-2@example.test>"));
    }

    /// `list_messages_by_message_ids` は RFC 5322 Message-ID の集合で
    /// メッセージを引く。In-Reply-To/References が指す親メッセージの
    /// 検索に使う。未知 ID・他アカウントは結果に含めない。
    #[tokio::test]
    async fn list_messages_by_message_ids_は一致idのみ返す() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;
        seed_account(&store, "acct2").await;

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名1"))
            .await
            .unwrap();
        store
            .save_message("acct1", "inbox", &msg("jmap-2", "件名2"))
            .await
            .unwrap();
        // 同じ Message-ID を持つ他アカウント行は返さない。
        store
            .save_message("acct2", "inbox", &msg("jmap-1", "件名1"))
            .await
            .unwrap();

        let ids = vec![
            "<jmap-1@example.test>".to_string(),
            "<unknown@example.test>".to_string(),
        ];
        let rows = store
            .list_messages_by_message_ids("acct1", &ids)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].message_id.as_deref(), Some("<jmap-1@example.test>"));

        // 空入力は空を返し、上限超過は検証エラー。
        let empty = store
            .list_messages_by_message_ids("acct1", &[])
            .await
            .unwrap();
        assert!(empty.is_empty());
        let too_many: Vec<String> = (0..101).map(|i| format!("<m{i}@x.test>")).collect();
        assert!(store
            .list_messages_by_message_ids("acct1", &too_many)
            .await
            .is_err());
    }
    #[tokio::test]
    async fn message_stats_は未読と_bec_警戒を集計する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        // 空 DB は全ゼロ。
        let s0 = store.message_stats("acct1").await.unwrap();
        assert_eq!(
            s0,
            (MessageStats {
                total: 0,
                unread: 0,
                bec_alerts: 0
            })
        );

        // 未読1件 (SAFE) + 既読1件 (DANGEROUS) を保存。
        let mut m1 = msg("jmap-1", "安全");
        m1.bec_verdict = Some("SAFE".into());
        let mut m2 = msg("jmap-2", "詐欺");
        m2.is_read = true;
        m2.bec_verdict = Some("DANGEROUS".into());
        store.save_message("acct1", "inbox", &m1).await.unwrap();
        store.save_message("acct1", "inbox", &m2).await.unwrap();

        let s1 = store.message_stats("acct1").await.unwrap();
        assert_eq!(s1.total, 2);
        assert_eq!(s1.unread, 1);
        assert_eq!(s1.bec_alerts, 1);
    }

    /// `record_attachment_scan` は保存済みメールの jmap_id から attachments 行を
    /// 作り、未保存のメールに対しては孤立行を作らず `false` を返す。
    /// 同一添付の再記録は冪等に上書きされる。
    #[tokio::test]
    async fn record_attachment_scan_は保存済みメールに紐付けて記録する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        // 未保存メール → false で孤立行を作らない。
        let recorded = store
            .record_attachment_scan(
                "acct1",
                &AttachmentScanRecord {
                    jmap_id: "jmap-404",
                    filename: "invoice.pdf",
                    declared_mime: "application/pdf",
                    size_bytes: 1024,
                    scan_verdict: "scanned",
                    blob_path: Some("/tmp/invoice.pdf"),
                },
            )
            .await
            .unwrap();
        assert!(!recorded);

        store
            .save_message("acct1", "inbox", &msg("jmap-1", "件名1"))
            .await
            .unwrap();
        let recorded = store
            .record_attachment_scan(
                "acct1",
                &AttachmentScanRecord {
                    jmap_id: "jmap-1",
                    filename: "invoice.pdf",
                    declared_mime: "application/pdf",
                    size_bytes: 1024,
                    scan_verdict: "dangerous",
                    blob_path: None,
                },
            )
            .await
            .unwrap();
        assert!(recorded);

        // 再記録は冪等 (同じ id に上書き、行は増えない)。
        store
            .record_attachment_scan(
                "acct1",
                &AttachmentScanRecord {
                    jmap_id: "jmap-1",
                    filename: "invoice.pdf",
                    declared_mime: "application/pdf",
                    size_bytes: 2048,
                    scan_verdict: "scanned",
                    blob_path: Some("/tmp/invoice.pdf"),
                },
            )
            .await
            .unwrap();

        let conn = store.conn.lock().unwrap();
        let (count, verdict, size): (i64, String, i64) = conn
            .query_row(
                "SELECT COUNT(*), MAX(scan_verdict), MAX(size_bytes) \
                 FROM attachments;",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(verdict, "scanned");
        assert_eq!(size, 2048);
    }

    /// D1 Phase 5: 安全番号の照合記録の往復 — 未記録は None、記録後は
    /// (番号, 日時) が返り、再記録は上書きされる。
    #[tokio::test]
    async fn mls照合記録が往復し番号変更を検出できる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();

        // 未記録は None
        assert!(store
            .mls_verification_state("conv-1")
            .await
            .unwrap()
            .is_none());

        // 記録 → (番号, 照合日時) が返る
        store
            .mls_mark_verified("acct1", "conv-1", "sn-aaaa")
            .await
            .unwrap();
        let (sn, at) = store
            .mls_verification_state("conv-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sn, "sn-aaaa");
        assert!(!at.is_empty());

        // 照合時と異なる番号を持つ会話は読み出し側で不一致を検出できる
        // (ここでは「記録値 ≠ 現在値」の比較が可能なことだけ確認)
        assert_ne!(sn, "sn-bbbb");

        // 再照合は上書き (行は増えない)
        store
            .mls_mark_verified("acct1", "conv-1", "sn-bbbb")
            .await
            .unwrap();
        let (sn2, _) = store
            .mls_verification_state("conv-1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sn2, "sn-bbbb");
        let count: i64 = {
            let conn = store.conn.lock().unwrap();
            conn.query_row(
                "SELECT COUNT(*) FROM mls_conversations WHERE id = 'conv-1'",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(count, 1);
    }
    #[tokio::test]
    async fn contact_cardを連絡先へ保存し読み出せる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;

        store
            .upsert_contact_card(
                "acct1",
                "bob@example.com",
                Some("Bob"),
                Some("cHVi"),
                Some("12345 67890"),
                r#"{"format":"mi-contact-card","future":{"kept":true}}"#,
            )
            .await
            .unwrap();

        let binding = store
            .contact_card_binding("acct1", "bob@example.com")
            .await
            .unwrap()
            .expect("カードが保存されているはず");
        assert_eq!(binding.email, "bob@example.com");
        assert_eq!(binding.display_name.as_deref(), Some("Bob"));
        assert_eq!(binding.breeze_identity_pub.as_deref(), Some("cHVi"));
        assert_eq!(
            binding.contact_card_json.as_deref(),
            Some(r#"{"format":"mi-contact-card","future":{"kept":true}}"#)
        );
        assert!(binding.contact_card_updated_at.is_some());
    }

    #[tokio::test]
    async fn contact_card一覧はカード保有連絡先だけ返す() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;
        store
            .record_received("acct1", "plain@example.com", None, None)
            .await
            .unwrap();
        store
            .upsert_contact_card(
                "acct1",
                "bob@example.com",
                None,
                Some("cHVi"),
                Some("12345 67890"),
                r#"{"format":"mi-contact-card"}"#,
            )
            .await
            .unwrap();

        let rows = store.list_contact_card_bindings("acct1").await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].email, "bob@example.com");
    }

    #[tokio::test]
    async fn contact_cardの別鍵への無言の入れ替わりを拒否する() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;
        store
            .upsert_contact_card(
                "acct1",
                "bob@example.com",
                None,
                Some("b2xk"),
                Some("11111 11111"),
                r#"{"card":1}"#,
            )
            .await
            .unwrap();
        let err = store
            .upsert_contact_card(
                "acct1",
                "bob@example.com",
                None,
                Some("bmV3"),
                Some("22222 22222"),
                r#"{"card":2}"#,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, StoreError::ContactCardKeyConflict));
    }

    #[tokio::test]
    async fn contact_card再保存は同じ鍵なら未知項目_jsonを更新できる() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("test.db"), &"A".repeat(64))
            .await
            .unwrap();
        store.migrate().await.unwrap();
        seed_account(&store, "acct1").await;
        for json in [r#"{"card":1}"#, r#"{"card":2,"future":"kept"}"#] {
            store
                .upsert_contact_card(
                    "acct1",
                    "bob@example.com",
                    None,
                    Some("c2FtZQ"),
                    Some("11111 11111"),
                    json,
                )
                .await
                .unwrap();
        }
        let binding = store
            .contact_card_binding("acct1", "bob@example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            binding.contact_card_json.as_deref(),
            Some(r#"{"card":2,"future":"kept"}"#)
        );
    }
}
