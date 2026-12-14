//! Breeze / Kaname のローカル受け渡し用 `mi-chat-transcript` v1。
//! 公開鍵は連絡先を引く手掛かりであり、署名のない発言の本人確認にはならない。

use crate::contact_card::{decode_identity_pub, valid_card_email};
use chrono::{DateTime, Datelike, SecondsFormat, Utc};
use serde::de::{value::MapAccessDeserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt::{self, Write};
use std::marker::PhantomData;

pub const MAX_EML_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_MESSAGES: usize = 10_000;
const MAX_PARTICIPANTS: usize = 256;
const MAX_TEXT_CHARS: usize = 100_000;
const FORMAT: &str = "mi-chat-transcript";
pub const FILE_TOO_LARGE: &str = "会話ファイルが 32 MiB を超えています";
pub const TOO_MANY_MESSAGES: &str = "メッセージが 10,000 件を超えています";
const TOO_MANY_PARTICIPANTS: &str = "参加者が 256 人を超えています";

#[derive(Debug, Deserialize, Serialize)]
pub struct Participant {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breeze_identity_pub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Message {
    pub from: usize,
    pub at: String,
    pub text: String,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Transcript {
    pub format: String,
    pub version: u32,
    pub source_app: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(deserialize_with = "bounded_list::<_, _, MAX_PARTICIPANTS>")]
    pub participants: Vec<Participant>,
    #[serde(deserialize_with = "bounded_list::<_, _, MAX_MESSAGES>")]
    pub messages: Vec<Message>,
}

// serde の構造体は位置指定の配列も受理する。v1 の各レコードはオブジェクト限定。
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Record<T>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for Record<T> {
            type Value = Object<T>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        d.deserialize_map(Record(PhantomData))
    }
}

// 上限超過を検証層で区別できるよう、上限 + 1 件だけ保持する。
fn bounded_list<'de, D, T, const MAX: usize>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct List<T, const MAX: usize>(PhantomData<T>);
    impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for List<T, MAX> {
        type Value = Vec<T>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("JSON array")
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut items = Vec::new();
            while let Some(Object(item)) = seq.next_element()? {
                items.push(item);
                if items.len() > MAX {
                    while seq.next_element::<IgnoredAny>()?.is_some() {}
                    break;
                }
            }
            Ok(items)
        }
    }
    d.deserialize_seq(List::<T, MAX>(PhantomData))
}

/// `X-Mi-Transcript` ではなく JSON 自体を検証する。エラーに入力内容を含めない。
pub fn parse(json: &[u8]) -> Result<Transcript, &'static str> {
    if json.len() > MAX_EML_BYTES {
        return Err(FILE_TOO_LARGE);
    }
    let Object(mut transcript): Object<Transcript> = serde_json::from_slice(json)
        .map_err(|_| "transcript.json の JSON または項目の型が不正です")?;
    if transcript.format != FORMAT {
        return Err("format が mi-chat-transcript ではありません");
    }
    if transcript.version != 1 {
        return Err("未対応の version です (対応版: 1)");
    }
    if !matches!(transcript.source_app.as_str(), "breeze" | "kaname") {
        return Err("source_app が不正です");
    }
    if transcript.participants.len() > MAX_PARTICIPANTS {
        return Err(TOO_MANY_PARTICIPANTS);
    }
    if transcript.messages.len() > MAX_MESSAGES {
        return Err(TOO_MANY_MESSAGES);
    }
    for p in &transcript.participants {
        if let Some(key) = &p.breeze_identity_pub {
            if !decode_identity_pub(key).is_some_and(|bytes| matches!(bytes.len(), 32 | 65)) {
                return Err("breeze_identity_pub が第1段の公開鍵形式ではありません");
            }
        }
        if p.email
            .as_ref()
            .is_some_and(|email| !valid_card_email(email))
        {
            return Err("参加者の email が不正です");
        }
    }
    let mut dated = Vec::with_capacity(transcript.messages.len());
    for msg in transcript.messages {
        if msg.from >= transcript.participants.len() {
            return Err("from が参加者の範囲外です");
        }
        check_text(&msg.text)?;
        let at = DateTime::parse_from_rfc3339(&msg.at)
            .map_err(|_| "at が ISO 8601 日時ではありません")?;
        dated.push((at, msg));
    }
    dated.sort_by_key(|(at, _)| *at);
    transcript.messages = dated.into_iter().map(|(_, msg)| msg).collect();
    Ok(transcript)
}

fn check_text(text: &str) -> Result<(), &'static str> {
    if text.chars().count() > MAX_TEXT_CHARS {
        return Err("メッセージ本文が 100,000 文字を超えています");
    }
    Ok(())
}

/// 利用者が選んだスレッドの各メール。プレビューではなく MIME から得た本文を使う。
pub struct ThreadMail {
    pub email: String,
    pub name: Option<String>,
    pub timestamp: i64,
    pub subject: Option<String>,
    pub text: String,
}

/// kaname-ui がローカル MIME 生成器へ渡す、同一の会話から作った両パート。
pub struct TranscriptParts {
    pub subject: String,
    pub date: String,
    pub plain: String,
    pub json: Vec<u8>,
}

pub fn export_thread(mut mails: Vec<ThreadMail>) -> Result<TranscriptParts, &'static str> {
    if mails.len() > MAX_MESSAGES {
        return Err(TOO_MANY_MESSAGES);
    }
    mails.sort_by_key(|m| m.timestamp);
    let mut transcript = Transcript {
        format: FORMAT.into(),
        version: 1,
        source_app: "kaname".into(),
        title: mails.first_mut().and_then(|m| m.subject.take()),
        participants: Vec::new(),
        messages: Vec::with_capacity(mails.len()),
    };
    let mut date = Utc::now();
    let mut plain = String::new();
    for mail in mails {
        check_text(&mail.text)?;
        if !valid_card_email(&mail.email) {
            return Err("メールの差出人アドレスが不正です");
        }
        date = DateTime::from_timestamp(mail.timestamp, 0)
            .filter(|d| (0..=9999).contains(&d.year()))
            .ok_or("メールの Date が範囲外です")?;
        let at = date.to_rfc3339_opts(SecondsFormat::Secs, true);
        let people = &mut transcript.participants;
        let from = match people
            .iter()
            .position(|p| p.email.as_ref() == Some(&mail.email))
        {
            Some(index) => index,
            None => {
                if people.len() >= MAX_PARTICIPANTS {
                    return Err(TOO_MANY_PARTICIPANTS);
                }
                people.push(Participant {
                    name: mail
                        .name
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or_else(|| mail.email.clone()),
                    email: Some(mail.email),
                    // メールの From は公開鍵の証明ではない。端末の連絡先を添付しない。
                    breeze_identity_pub: None,
                });
                people.len() - 1
            }
        };
        let name = &people[from].name;
        if plain.len() + name.len() + mail.text.len() + at.len() + 7 > MAX_EML_BYTES {
            return Err(FILE_TOO_LARGE);
        }
        write!(plain, "[{at}] {name}\r\n{}\r\n", mail.text)
            .map_err(|_| "書き起こしに失敗しました")?;
        transcript.messages.push(Message {
            from,
            at,
            text: mail.text,
        });
    }
    let json = serde_json::to_vec(&transcript).map_err(|_| "会話を JSON に変換できません")?;
    if plain.len() + json.len() > MAX_EML_BYTES {
        return Err(FILE_TOO_LARGE);
    }
    Ok(TranscriptParts {
        subject: transcript.title.unwrap_or_default(),
        date: date.to_rfc2822(),
        plain,
        json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn breeze() -> Value {
        json!({
            "format": "mi-chat-transcript", "version": 1, "source_app": "breeze",
            "participants": [{"name": "A"}],
            "messages": [{"from": 0, "at": "2026-12-14T09:00:00+09:00", "text": "朝"}]
        })
    }

    fn read(value: &Value) -> Result<Transcript, &'static str> {
        parse(value.to_string().as_bytes())
    }

    #[test]
    fn compares_instants_and_preserves_order_at_equal_times() -> Result<(), &'static str> {
        let mut data = breeze();
        data["messages"] = json!([
            {"from": 0, "at": "2026-12-14T01:00:00Z", "text": "later"},
            data["messages"][0],
            {"from": 0, "at": "2026-12-14T00:00:00Z", "text": "same"}
        ]);
        let t = read(&data)?;
        assert_eq!(t.title, None);
        assert_eq!(t.messages[0].text, "朝");
        assert_eq!(t.messages[1].text, "same");
        assert_eq!(t.messages[2].text, "later");
        Ok(())
    }

    #[test]
    fn rejects_invalid_json_and_positional_records() {
        assert!(parse(b"{").is_err());
        let mut data = breeze();
        data["messages"][0] = json!([0, "2026-12-14T00:00:00Z", "wrong shape"]);
        assert!(read(&data).is_err());
        data["messages"] = Value::Null;
        assert!(read(&data).is_err());
    }

    #[test]
    fn rejects_wrong_format_or_source() {
        for field in ["format", "source_app"] {
            let mut data = breeze();
            data[field] = json!("other");
            assert!(read(&data).is_err_and(|e| e.contains(field)));
        }
    }

    #[test]
    fn refuses_newer_version() {
        let mut data = breeze();
        data["version"] = json!(2);
        assert!(read(&data).is_err_and(|e| e.contains("version")));
    }

    #[test]
    fn rejects_unknown_speaker() {
        let mut data = breeze();
        data["messages"][0]["from"] = json!(1);
        assert!(read(&data).is_err_and(|e| e.contains("from")));
    }

    #[test]
    fn rejects_invalid_instant() {
        let mut data = breeze();
        data["messages"][0]["at"] = json!("2026-02-30T12:00:00Z");
        assert!(read(&data).is_err_and(|e| e.contains("ISO 8601")));
    }

    #[test]
    fn rejects_malformed_optional_identities() {
        for field in ["email", "breeze_identity_pub"] {
            let mut data = breeze();
            data["participants"][0][field] = json!("invalid");
            assert!(read(&data).is_err_and(|e| e.contains(field)));
        }
    }

    #[test]
    fn participant_limit_is_inclusive() {
        let mut data = breeze();
        let person = data["participants"][0].clone();
        data["participants"] = Value::Array(vec![person.clone(); 256]);
        assert!(read(&data).is_ok());
        data["participants"] = Value::Array(vec![person; 257]);
        assert_eq!(read(&data).err(), Some(TOO_MANY_PARTICIPANTS));
    }

    #[test]
    fn message_limit_is_inclusive() {
        let mut data = breeze();
        let msg = data["messages"][0].clone();
        data["messages"] = Value::Array(vec![msg.clone(); 10_000]);
        assert!(read(&data).is_ok());
        data["messages"] = Value::Array(vec![msg; 10_001]);
        assert_eq!(read(&data).err(), Some(TOO_MANY_MESSAGES));
    }

    #[test]
    fn body_limit_counts_characters_not_bytes() {
        let mut data = breeze();
        data["messages"][0]["text"] = json!("漢".repeat(100_000));
        assert!(read(&data).is_ok());
        data["messages"][0]["text"] = json!("漢".repeat(100_001));
        assert!(read(&data).is_err_and(|e| e.contains("100,000")));
    }

    #[test]
    fn empty_thread_uses_export_time_and_omits_title() -> Result<(), &'static str> {
        let before = Utc::now().timestamp();
        let parts = export_thread(Vec::new())?;
        let date = DateTime::parse_from_rfc2822(&parts.date).map_err(|_| "Date")?;
        assert!((before..=Utc::now().timestamp()).contains(&date.timestamp()));
        assert!(parts.plain.is_empty());
        let t = parse(&parts.json)?;
        assert_eq!(t.title, None);
        assert!(t.messages.is_empty());
        Ok(())
    }
}
