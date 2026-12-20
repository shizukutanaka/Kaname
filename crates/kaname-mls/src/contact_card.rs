//! Breeze × Kaname 共通連絡先カード (`mi-contact-card` v1)。
//!
//! カードは利用者の端末同士で直接受け渡す JSON であり、このモジュールは
//! 生成・検証・再書き出しをすべてローカルで行う。未知の項目は serde の
//! flatten で保持し、再書き出し時に失わない。秘密鍵素材は扱わず、
//! 公開鍵と安全番号だけを扱う。

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

/// カード形式識別子。
pub const CONTACT_CARD_FORMAT: &str = "mi-contact-card";
/// この実装が読み書きするカード版数。
pub const CONTACT_CARD_VERSION: u32 = 1;
/// カード JSON の最大サイズ (64 KiB)。Breeze 側実装と揃える。
pub const CONTACT_CARD_MAX_BYTES: usize = 64 * 1024;

/// カード検証・入出力の失敗理由。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactCardError {
    /// 機械可読な理由コード。
    pub code: &'static str,
    /// 不正があった JSON フィールド。
    pub field: Option<String>,
    /// 人間可読な拒否理由。
    pub reason: String,
}

impl ContactCardError {
    fn new(code: &'static str, field: Option<&str>, reason: impl Into<String>) -> Self {
        Self {
            code,
            field: field.map(str::to_owned),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for ContactCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.field {
            Some(field) => write!(f, "{}: {} ({})", self.code, self.reason, field),
            None => write!(f, "{}: {}", self.code, self.reason),
        }
    }
}

impl Error for ContactCardError {}

/// 連絡先カードの身元節 (Breeze 用)。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ContactIdentitySection {
    /// 身元公開鍵 (base64)。
    pub identity_pub: String,
    /// 公開鍵から再計算できる安全番号 (表示形)。
    pub safety_number: String,
    /// v1 で未定義の節内項目。前方互換のため保持する。
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

/// 連絡先カードの Kaname 身元節。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KanameIdentitySection {
    /// Kaname のメールアドレス。
    pub email: String,
    /// Kaname の身元公開鍵 (base64)。
    pub identity_pub: String,
    /// 公開鍵から再計算できる安全番号 (表示形)。
    pub safety_number: String,
    /// v1 で未定義の節内項目。前方互換のため保持する。
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

/// `mi-contact-card` v1。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ContactCard {
    /// 常に `mi-contact-card`。
    pub format: String,
    /// 常に 1。
    pub version: u32,
    /// 表示名 (任意)。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Breeze の身元 (任意だが breeze/kaname のどちらかは必要)。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breeze: Option<ContactIdentitySection>,
    /// Kaname の身元 (任意だが breeze/kaname のどちらかは必要)。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kaname: Option<KanameIdentitySection>,
    /// 作成時刻 (ISO 8601 / RFC 3339)。
    pub created: String,
    /// v1 で未定義の最上位項目。前方互換のため保持する。
    #[serde(flatten)]
    pub unknown: BTreeMap<String, Value>,
}

fn invalid(field: &str, reason: impl Into<String>) -> ContactCardError {
    ContactCardError::new("invalid-field", Some(field), reason)
}

fn has_bad_control(s: &str) -> bool {
    s.chars().any(|c| {
        let v = u32::from(c);
        v <= 8 || v == 11 || v == 12 || (14..=31).contains(&v)
    })
}

fn clean_text(value: &str, max_chars: usize) -> bool {
    !value.is_empty() && value.chars().count() <= max_chars && !has_bad_control(value)
}

fn scan_json(value: &Value, depth: usize, path: &str) -> Result<(), ContactCardError> {
    if depth > 12 {
        return Err(invalid(path, "JSON の入れ子が深すぎます"));
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
        Value::String(s) => {
            if s.chars().count() > 2048 || has_bad_control(s) {
                Err(invalid(path, "文字列が長すぎるか制御文字を含みます"))
            } else {
                Ok(())
            }
        }
        Value::Array(items) => {
            if items.len() > 64 {
                return Err(invalid(path, "配列が大きすぎます"));
            }
            for (i, item) in items.iter().enumerate() {
                scan_json(item, depth + 1, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        Value::Object(map) => {
            if map.len() > 64 {
                return Err(invalid(path, "オブジェクトの項目数が多すぎます"));
            }
            for (key, item) in map {
                if key.chars().count() > 64
                    || matches!(key.as_str(), "__proto__" | "constructor" | "prototype")
                {
                    return Err(invalid(
                        &format!("{path}.{key}"),
                        "オブジェクトキーが不正です",
                    ));
                }
                scan_json(item, depth + 1, &format!("{path}.{key}"))?;
            }
            Ok(())
        }
    }
}

/// kaname-mls のカードと会話で共用する正準 base64 公開鍵の復号。
pub(crate) fn decode_identity_pub(identity_pub: &str) -> Option<Vec<u8>> {
    if identity_pub.len() > 256 || identity_pub.len() % 4 != 0 {
        return None;
    }
    let bytes = BASE64.decode(identity_pub).ok()?;
    if BASE64.encode(&bytes) != identity_pub {
        return None;
    }
    Some(bytes)
}

fn valid_created(value: &str) -> bool {
    value.len() <= 64 && DateTime::parse_from_rfc3339(value).is_ok()
}

/// kaname-mls のカードと会話で共用するメールアドレスの形式検査。
pub(crate) fn valid_card_email(value: &str) -> bool {
    if !clean_text(value, 254) || value.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.chars().count() <= 64
        && !domain.is_empty()
        && domain.chars().count() <= 253
        && !domain.contains('@')
}

fn validate_breeze_section(section: &ContactIdentitySection) -> Result<(), ContactCardError> {
    let Some(bytes) = decode_identity_pub(&section.identity_pub) else {
        return Err(invalid(
            "breeze.identity_pub",
            "公開鍵が正準形の base64 ではありません",
        ));
    };
    if !matches!(bytes.len(), 32 | 65) {
        return Err(invalid(
            "breeze.identity_pub",
            "Breeze 公開鍵は 32 または 65 バイトである必要があります",
        ));
    }
    if !clean_text(&section.safety_number, 128) {
        return Err(invalid(
            "breeze.safety_number",
            "安全番号が空・過長・制御文字を含みます",
        ));
    }
    Ok(())
}

fn validate_kaname_section(section: &KanameIdentitySection) -> Result<(), ContactCardError> {
    if !valid_card_email(&section.email) {
        return Err(invalid("kaname.email", "メールアドレスの形式が不正です"));
    }
    let Some(bytes) = decode_identity_pub(&section.identity_pub) else {
        return Err(invalid(
            "kaname.identity_pub",
            "公開鍵が正準形の base64 ではありません",
        ));
    };
    if !(16..=128).contains(&bytes.len()) {
        return Err(invalid(
            "kaname.identity_pub",
            "公開鍵は 16〜128 バイトである必要があります",
        ));
    }
    if !clean_text(&section.safety_number, 128) {
        return Err(invalid(
            "kaname.safety_number",
            "安全番号が空・過長・制御文字を含みます",
        ));
    }
    Ok(())
}

/// 構造化済みカードの v1 必須条件を検査する (安全番号は除く)。
pub fn validate_contact_card_shape(card: &ContactCard) -> Result<(), ContactCardError> {
    if card.format != CONTACT_CARD_FORMAT {
        return Err(ContactCardError::new(
            "format",
            Some("format"),
            "format が mi-contact-card ではありません",
        ));
    }
    if card.version != CONTACT_CARD_VERSION {
        return Err(ContactCardError::new(
            "version",
            Some("version"),
            "version 1 以外は読み込めません",
        ));
    }
    if !valid_created(&card.created) {
        return Err(invalid("created", "ISO 8601/RFC 3339 時刻ではありません"));
    }
    if let Some(name) = &card.name {
        if !clean_text(name, 128) {
            return Err(invalid("name", "表示名が空・過長・制御文字を含みます"));
        }
    }
    if let Some(breeze) = &card.breeze {
        validate_breeze_section(breeze)?;
    }
    if let Some(kaname) = &card.kaname {
        validate_kaname_section(kaname)?;
    }
    if card.breeze.is_none() && card.kaname.is_none() {
        return Err(ContactCardError::new(
            "missing-sections",
            None,
            "breeze と kaname の両方がありません",
        ));
    }
    Ok(())
}

fn raw_object<'a>(
    value: &'a Value,
    field: &str,
) -> Result<&'a serde_json::Map<String, Value>, ContactCardError> {
    value
        .as_object()
        .ok_or_else(|| invalid(field, "オブジェクトではありません"))
}

fn raw_string<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<&'a str, ContactCardError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(path, "文字列ではありません"))
}

fn validate_raw_section(
    card_obj: &serde_json::Map<String, Value>,
    section: &str,
) -> Result<bool, ContactCardError> {
    let Some(value) = card_obj.get(section) else {
        return Ok(false);
    };
    let obj = raw_object(value, section)?;
    let identity = raw_string(obj, "identity_pub", &format!("{section}.identity_pub"))?;
    let safety = raw_string(obj, "safety_number", &format!("{section}.safety_number"))?;
    let probe = ContactIdentitySection {
        identity_pub: identity.to_string(),
        safety_number: safety.to_string(),
        unknown: BTreeMap::new(),
    };
    if section == "breeze" {
        validate_breeze_section(&probe)?;
    } else {
        let email = raw_string(obj, "email", "kaname.email")?;
        let kaname = KanameIdentitySection {
            email: email.to_string(),
            identity_pub: probe.identity_pub,
            safety_number: probe.safety_number,
            unknown: BTreeMap::new(),
        };
        validate_kaname_section(&kaname)?;
    }
    Ok(true)
}

fn validate_raw_card(value: &Value) -> Result<(), ContactCardError> {
    scan_json(value, 0, "$")?;
    let obj = raw_object(value, "$")?;
    if obj.get("format").and_then(Value::as_str) != Some(CONTACT_CARD_FORMAT) {
        return Err(ContactCardError::new(
            "format",
            Some("format"),
            "format が mi-contact-card ではありません",
        ));
    }
    if obj.get("version").and_then(Value::as_u64) != Some(u64::from(CONTACT_CARD_VERSION)) {
        return Err(ContactCardError::new(
            "version",
            Some("version"),
            "version 1 以外は読み込めません",
        ));
    }
    let created = raw_string(obj, "created", "created")?;
    if !valid_created(created) {
        return Err(invalid("created", "ISO 8601/RFC 3339 時刻ではありません"));
    }
    if let Some(name) = obj.get("name") {
        let Some(name) = name.as_str() else {
            return Err(invalid("name", "表示名が文字列ではありません"));
        };
        if !clean_text(name, 128) {
            return Err(invalid("name", "表示名が空・過長・制御文字を含みます"));
        }
    }
    let has_breeze = validate_raw_section(obj, "breeze")?;
    let has_kaname = validate_raw_section(obj, "kaname")?;
    if !has_breeze && !has_kaname {
        return Err(ContactCardError::new(
            "missing-sections",
            None,
            "breeze と kaname の両方がありません",
        ));
    }
    Ok(())
}

fn verify_safety_numbers(card: &ContactCard) -> Result<(), ContactCardError> {
    // SPEC の照合分担: Kaname は自アプリ節 (kaname) のみ再計算照合する。
    // breeze 節は形状検証済みの値を保持・表示し、相手アプリ方式の再計算はしない。
    if let Some(kaname) = &card.kaname {
        let expected =
            kaname_card_safety_number(&kaname.email, &kaname.identity_pub).map_err(|e| {
                invalid(
                    "kaname.identity_pub",
                    format!("Kaname 安全番号を計算できません: {e}"),
                )
            })?;
        if kaname.safety_number != expected {
            return Err(ContactCardError::new(
                "safety-mismatch",
                Some("kaname.safety_number"),
                "Kaname 安全番号が公開鍵から再計算した値と一致しません",
            ));
        }
    }
    Ok(())
}

/// カード JSON を検証して読み込む。
///
/// 形式・版・必須項目を検査し、kaname 節の安全番号を公開鍵から再計算して
/// 照合する。一致しないカードは理由付きで拒否する。breeze 節は形状検証のうえ保持する。
pub fn parse_contact_card(text: &str) -> Result<ContactCard, ContactCardError> {
    if text.len() > CONTACT_CARD_MAX_BYTES {
        return Err(ContactCardError::new(
            "too-large",
            None,
            "カード JSON は 64 KiB 以下である必要があります",
        ));
    }
    if text.trim().is_empty() {
        return Err(ContactCardError::new(
            "invalid-json",
            None,
            "カード JSON が空です",
        ));
    }
    let value: Value = serde_json::from_str(text).map_err(|e| {
        ContactCardError::new("invalid-json", None, format!("JSON として読めません: {e}"))
    })?;
    validate_raw_card(&value)?;
    let card: ContactCard = serde_json::from_value(value).map_err(|e| {
        ContactCardError::new(
            "invalid-json",
            None,
            format!("カード構造へ変換できません: {e}"),
        )
    })?;
    validate_contact_card_shape(&card)?;
    verify_safety_numbers(&card)?;
    Ok(card)
}

/// カードを検証して JSON へ再書き出しする。
///
/// 未知の最上位項目・節内項目は `unknown` map に保持されているため、
/// ここで再直列化しても失われない。
pub fn serialize_contact_card(card: &ContactCard) -> Result<String, ContactCardError> {
    validate_contact_card_shape(card)?;
    verify_safety_numbers(card)?;
    let out = serde_json::to_string(card).map_err(|e| {
        ContactCardError::new(
            "invalid-json",
            None,
            format!("カードを JSON 化できません: {e}"),
        )
    })?;
    if out.len() > CONTACT_CARD_MAX_BYTES {
        return Err(ContactCardError::new(
            "too-large",
            None,
            "再書き出し後のカードが 64 KiB を超えます",
        ));
    }
    Ok(out)
}

/// Kaname のカード用安全番号を計算する。
///
/// Kaname に既存の 30 桁安全番号導出 (`compute_safety_number`) を使い、
/// 長期署名公開鍵を authenticator として渡す。アドレス双方にはカードの
/// メールアドレスを入れるため、番号は公開鍵とメールアドレスの組に拘束される。
pub fn kaname_card_safety_number(
    email: &str,
    identity_pub: &str,
) -> Result<String, ContactCardError> {
    let key = decode_identity_pub(identity_pub).ok_or_else(|| {
        invalid(
            "kaname.identity_pub",
            "公開鍵が正準形の base64 ではありません",
        )
    })?;
    Ok(crate::compute_safety_number(email, email, &key))
}

/// 現在時刻をカードの `created` 形式で返す。
pub fn contact_card_created_now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// 自分の Kaname 節を含む連絡先カードを構築する。
pub fn build_kaname_contact_card(
    email: &str,
    identity_pub: &str,
    name: Option<&str>,
    created: Option<&str>,
) -> Result<ContactCard, ContactCardError> {
    if !valid_card_email(email) {
        return Err(invalid("kaname.email", "メールアドレスの形式が不正です"));
    }
    let safety_number = kaname_card_safety_number(email, identity_pub)?;
    let card = ContactCard {
        format: CONTACT_CARD_FORMAT.to_string(),
        version: CONTACT_CARD_VERSION,
        name: match name {
            Some(n) if clean_text(n, 128) => Some(n.to_string()),
            Some(_) => {
                return Err(invalid("name", "表示名が空・過長・制御文字を含みます"));
            }
            None => None,
        },
        breeze: None,
        kaname: Some(KanameIdentitySection {
            email: email.to_string(),
            identity_pub: identity_pub.to_string(),
            safety_number,
            unknown: BTreeMap::new(),
        }),
        created: created.map_or_else(contact_card_created_now, str::to_string),
        unknown: BTreeMap::new(),
    };
    validate_contact_card_shape(&card)?;
    verify_safety_numbers(&card)?;
    Ok(card)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn pub32() -> String {
        BASE64.encode((1u8..=32).collect::<Vec<_>>())
    }

    fn breeze_pub() -> String {
        BASE64.encode(vec![9u8; 32])
    }

    fn kaname_card() -> ContactCard {
        build_kaname_contact_card(
            "alice@example.com",
            &pub32(),
            Some("Alice"),
            Some("2026-12-02T00:00:00Z"),
        )
        .unwrap()
    }

    #[test]
    fn kanameカードを書き出せる() {
        let card = kaname_card();
        assert_eq!(card.format, CONTACT_CARD_FORMAT);
        assert_eq!(card.version, 1);
        let kaname = card.kaname.as_ref().unwrap();
        assert_eq!(kaname.email, "alice@example.com");
        assert_eq!(kaname.identity_pub, pub32());
        assert!(kaname
            .safety_number
            .split(' ')
            .all(|part| part.len() == 5 && part.chars().all(|c| c.is_ascii_digit())));
    }

    #[test]
    fn serialize_parseでkanameカードが往復する() {
        let card = kaname_card();
        let json = serialize_contact_card(&card).unwrap();
        let parsed = parse_contact_card(&json).unwrap();
        assert_eq!(parsed, card);
    }

    #[test]
    fn 構築時に不正な表示名を黙って欠落させず拒否する() {
        let long_name = "A".repeat(129);
        let err = build_kaname_contact_card(
            "alice@example.com",
            &pub32(),
            Some(&long_name),
            Some("2026-12-02T00:00:00Z"),
        )
        .unwrap_err();
        assert_eq!(err.code, "invalid-field");
        assert_eq!(err.field.as_deref(), Some("name"));
    }

    #[test]
    fn 未知の最上位項目と節内項目が再書き出しで残る() {
        let mut card = kaname_card();
        card.unknown.insert(
            "futureTop".to_string(),
            serde_json::json!({"nested": ["kept"]}),
        );
        card.kaname
            .as_mut()
            .unwrap()
            .unknown
            .insert("futureSectionField".to_string(), serde_json::json!(42));
        let json = serialize_contact_card(&card).unwrap();
        let parsed = parse_contact_card(&json).unwrap();
        assert_eq!(
            parsed.unknown["futureTop"],
            serde_json::json!({"nested": ["kept"]})
        );
        assert_eq!(
            parsed.kaname.as_ref().unwrap().unknown["futureSectionField"],
            serde_json::json!(42)
        );
    }

    #[test]
    fn versionが1でないカードを拒否する() {
        let mut value = serde_json::to_value(kaname_card()).unwrap();
        value["version"] = serde_json::json!(2);
        let err = parse_contact_card(&value.to_string()).unwrap_err();
        assert_eq!(err.code, "version");
    }

    #[test]
    fn breezeとkanameの両方がないカードを拒否する() {
        let json = r#"{"format":"mi-contact-card","version":1,"created":"2026-12-02T00:00:00Z"}"#;
        let err = parse_contact_card(json).unwrap_err();
        assert_eq!(err.code, "missing-sections");
    }

    #[test]
    fn kaname安全番号不一致を理由付きで拒否する() {
        let mut card = kaname_card();
        card.kaname.as_mut().unwrap().safety_number = "00000 00000 00000 00000 00000 00000".into();
        let json = serde_json::to_string(&card).unwrap();
        let err = parse_contact_card(&json).unwrap_err();
        assert_eq!(err.code, "safety-mismatch");
        assert_eq!(err.field.as_deref(), Some("kaname.safety_number"));
        assert!(err.reason.contains("一致しません"));
    }

    #[test]
    fn breeze実装が生成する形のカードを読み込める() {
        // Breeze の固定32バイト公開鍵 (09 x 32) に対する fingerprint.js の既知値。
        let json = r#"{"format":"mi-contact-card","version":1,"name":"Breeze User","breeze":{"identity_pub":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=","safety_number":"95195 18059 21265 81893 10480 96788"},"created":"2026-12-02T00:00:00.000Z"}"#;
        let parsed = parse_contact_card(json).unwrap();
        assert_eq!(parsed.name.as_deref(), Some("Breeze User"));
        assert!(parsed.breeze.is_some());
    }

    #[test]
    fn breeze節は形状検証して保持できる() {
        let pub_key = breeze_pub();
        let json = serde_json::json!({
            "format": CONTACT_CARD_FORMAT,
            "version": 1,
            "created": "2026-12-02T00:00:00Z",
            "breeze": {"identity_pub": pub_key, "safety_number": "12345 67890 12345 67890 12345 67890"}
        })
        .to_string();
        let parsed = parse_contact_card(&json).unwrap();
        assert!(parsed.breeze.is_some());
    }

    #[test]
    fn breeze安全番号は相手側方式のため再計算せず保持する() {
        let json = serde_json::json!({
            "format": CONTACT_CARD_FORMAT,
            "version": 1,
            "created": "2026-12-02T00:00:00Z",
            "breeze": {"identity_pub": breeze_pub(), "safety_number": "00000 00000 00000 00000 00000 00000"}
        })
        .to_string();
        let parsed = parse_contact_card(&json).unwrap();
        assert_eq!(
            parsed.breeze.as_ref().unwrap().safety_number,
            "00000 00000 00000 00000 00000 00000"
        );
    }

    #[test]
    fn 不正なbase64を拒否する() {
        let json = serde_json::json!({
            "format": CONTACT_CARD_FORMAT,
            "version": 1,
            "created": "2026-12-02T00:00:00Z",
            "kaname": {"email":"alice@example.com","identity_pub":"not base64!","safety_number":"00000"}
        })
        .to_string();
        let err = parse_contact_card(&json).unwrap_err();
        assert_eq!(err.code, "invalid-field");
        assert_eq!(err.field.as_deref(), Some("kaname.identity_pub"));
    }

    #[test]
    fn 空_jsonと巨大_jsonを拒否する() {
        assert_eq!(
            parse_contact_card("not json").unwrap_err().code,
            "invalid-json"
        );
        let huge = format!(" {}", " ".repeat(CONTACT_CARD_MAX_BYTES + 1));
        assert_eq!(parse_contact_card(&huge).unwrap_err().code, "too-large");
    }

    #[test]
    fn kaname安全番号は公開鍵とメールアドレスに拘束される() {
        let a = kaname_card_safety_number("alice@example.com", &pub32()).unwrap();
        let b = kaname_card_safety_number("alice@example.com", &pub32()).unwrap();
        let other_key = kaname_card_safety_number("alice@example.com", &breeze_pub()).unwrap();
        let other_mail = kaname_card_safety_number("bob@example.com", &pub32()).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, other_key);
        assert_ne!(a, other_mail);
    }

    #[test]
    fn 未知項目の危険なプロトタイプキーを拒否する() {
        let json = r#"{"format":"mi-contact-card","version":1,"created":"2026-12-02T00:00:00Z","__proto__":{"x":1},"kaname":{"email":"alice@example.com","identity_pub":"AQID","safety_number":"x"}}"#;
        let err = parse_contact_card(json).unwrap_err();
        assert_eq!(err.code, "invalid-field");
    }
}
