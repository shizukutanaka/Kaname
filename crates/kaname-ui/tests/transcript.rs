//! ファイルからコマンドまで実 MIME で往復する。JMAP 接続は不要。

use kaname_ui::commands::{
    mail_import_eml, transcript_export_thread, transcript_import_eml, TranscriptImport,
};
use serde_json::json;
use std::fs;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn eml(dir: &Path, name: &str, raw: &str) -> std::io::Result<String> {
    let file = dir.join(name);
    fs::write(&file, raw)?;
    Ok(file.to_string_lossy().into_owned())
}

// Kaname の生成器とは独立した 8bit MIME。補助ヘッダーは意図的に付けない。
fn mixed(json: &str) -> String {
    format!(
        "From: A <a@example.org>\r\nSubject: Local\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"part\"\r\n\r\n\
         --part\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nplain\r\n\
         --part\r\nContent-Type: application/json; name=\"transcript.json\"\r\n\
         Content-Disposition: attachment\r\nContent-Transfer-Encoding: 8bit\r\n\r\n\
         {json}\r\n--part--\r\n"
    )
}

#[tokio::test]
async fn local_thread_round_trips_headers_text_json_and_speaker_indices() -> TestResult {
    let dir = tempfile::tempdir()?;
    let first = eml(
        dir.path(),
        "first.eml",
        "From: Alice <alice@example.org>\r\nMessage-ID: <first@example.org>\r\n\
         Date: Mon, 14 Dec 2026 09:00:00 +0900\r\nSubject: 朝の会議\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n一行目\r\n二行目",
    )?;
    let second = eml(
        dir.path(),
        "second.eml",
        "From: Bob <bob@example.org>\r\nIn-Reply-To: <first@example.org>\r\n\
         Date: Mon, 14 Dec 2026 01:00:00 +0000\r\nSubject: Re: meeting\r\n\r\nOK",
    )?;
    let last = eml(
        dir.path(),
        "last.eml",
        "From: Alice <alice@example.org>\r\nReferences: <first@example.org>\r\n\
         Date: Mon, 14 Dec 2026 02:00:00 +0000\r\nSubject: Re: meeting\r\n\r\nThanks",
    )?;
    let raw = transcript_export_thread(vec![last, second, first]).await?;
    assert!(raw.contains("X-Mi-Transcript: 1\r\n"));
    assert!(raw.contains("Content-Type: multipart/mixed;"));
    assert!(raw.contains("Content-Type: application/json; name=\"transcript.json\""));
    assert!(raw.contains("Content-Disposition: attachment; filename=\"transcript.json\""));
    assert!(raw.contains("Date: Mon, 14 Dec 2026 02:00:00 +0000\r\n"));
    let env = kaname_render::parse(raw.as_bytes())?;
    assert_eq!(env.subject.as_deref(), Some("朝の会議"));
    let text = env.text_body.ok_or("no text/plain")?;
    assert!(text.contains("2026-12-14T00:00:00Z"));
    assert!(text.contains("Alice"));
    assert!(text.contains("Bob"));
    assert!(text.find("二行目").ok_or("missing start")? < text.find("OK").ok_or("missing reply")?);
    assert!(text.find("OK").ok_or("missing reply")? < text.find("Thanks").ok_or("missing end")?);

    let path = eml(dir.path(), "transcript.eml", &raw)?;
    let result = transcript_import_eml(path).await?;
    let wire = serde_json::to_value(&result)?;
    assert_eq!(wire["kind"], "conversation");
    assert_eq!(
        wire["transcript"],
        json!({
            "format": "mi-chat-transcript", "version": 1, "source_app": "kaname", "title": "朝の会議",
            "participants": [
                {"name": "Alice", "email": "alice@example.org"},
                {"name": "Bob", "email": "bob@example.org"}
            ],
            "messages": [
                {"from": 0, "at": "2026-12-14T00:00:00Z", "text": "一行目\r\n二行目"},
                {"from": 1, "at": "2026-12-14T01:00:00Z", "text": "OK"},
                {"from": 0, "at": "2026-12-14T02:00:00Z", "text": "Thanks"}
            ]
        })
    );
    assert_eq!(wire["linked_emails"], json!([null, null]));
    Ok(())
}

#[tokio::test]
async fn breeze_json_not_header_or_plain_text_decides_conversation() -> TestResult {
    let dir = tempfile::tempdir()?;
    let json = json!({
        "format": "mi-chat-transcript", "version": 1, "source_app": "breeze",
        "participants": [{"name": "A"}],
        "messages": [{"from": 0, "at": "2026-12-14T02:00:00Z", "text": "会話"}]
    });
    let path = eml(dir.path(), "breeze.eml", &mixed(&json.to_string()))?;
    let TranscriptImport::Conversation { transcript, .. } = transcript_import_eml(path).await?
    else {
        return Err("not a conversation".into());
    };
    assert_eq!(transcript.messages[0].text, "会話");
    assert_eq!(transcript.source_app, "breeze");
    Ok(())
}

#[tokio::test]
async fn rejects_bad_json_versions_and_limits_instead_of_falling_back_to_mail() -> TestResult {
    let dir = tempfile::tempdir()?;
    let base = json!({
        "format": "mi-chat-transcript", "version": 1, "source_app": "breeze",
        "participants": [{"name": "A"}],
        "messages": [{"from": 0, "at": "2026-12-14T02:00:00Z", "text": "ok"}]
    });
    let invalid = eml(dir.path(), "broken.eml", &mixed("{"))?;
    assert!(transcript_import_eml(invalid)
        .await
        .is_err_and(|e| e.contains("JSON")));
    for (key, value, reason) in [
        ("format", json!("other"), "format"),
        ("version", json!(2), "version"),
        (
            "participants",
            json!(vec![base["participants"][0].clone(); 257]),
            "256",
        ),
        (
            "messages",
            json!(vec![base["messages"][0].clone(); 10_001]),
            "10,000",
        ),
        (
            "messages",
            json!([{"from": 0, "at": "2026-12-14T02:00:00Z", "text": "朝".repeat(100_001)}]),
            "100,000",
        ),
    ] {
        let mut data = base.clone();
        data[key] = value;
        let path = eml(dir.path(), "invalid.eml", &mixed(&data.to_string()))?;
        assert!(
            transcript_import_eml(path)
                .await
                .is_err_and(|e| e.contains(reason)),
            "{reason}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn rejects_file_over_32_mib_before_parsing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = eml(dir.path(), "large.eml", &mixed("{}"))?;
    fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(32 * 1024 * 1024 + 1)?;
    assert!(transcript_import_eml(path)
        .await
        .is_err_and(|e| e.contains("32 MiB")));
    Ok(())
}

#[tokio::test]
async fn ordinary_mail_and_unrelated_json_keep_the_original_analysis() -> TestResult {
    let dir = tempfile::tempdir()?;
    for raw in [
        "X-Mi-Transcript: 1\r\nFrom: A <a@example.org>\r\nSubject: Normal\r\n\r\nplain".into(),
        mixed("{\"other\":true}").replace("transcript.json", "data.json"),
        mixed("not JSON").replace("application/json", "application/octet-stream"),
    ] {
        let path = eml(dir.path(), "ordinary.eml", &raw)?;
        let original = mail_import_eml(path.clone()).await?;
        let TranscriptImport::Email { email } = transcript_import_eml(path).await? else {
            return Err("ordinary mail was treated as a transcript".into());
        };
        assert_eq!(
            serde_json::to_value(email)?,
            serde_json::to_value(original)?
        );
    }
    Ok(())
}

#[tokio::test]
async fn empty_export_still_has_two_parts_and_a_date() -> TestResult {
    let dir = tempfile::tempdir()?;
    let raw = transcript_export_thread(vec![]).await?;
    assert!(kaname_render::parse(raw.as_bytes())?.date.is_some());
    assert!(raw.contains("Content-Type: text/plain"));
    let path = eml(dir.path(), "empty.eml", &raw)?;
    let TranscriptImport::Conversation { transcript, .. } = transcript_import_eml(path).await?
    else {
        return Err("empty conversation was treated as mail".into());
    };
    assert!(transcript.messages.is_empty());
    assert!(transcript.participants.is_empty());
    Ok(())
}

#[test]
fn local_mime_builder_rejects_header_line_breaks() {
    let date = "Mon, 14 Dec 2026 02:00:00 +0000";
    assert!(kaname_jmap::build_transcript_eml("title\r\nExtra: x", date, "", vec![]).is_err());
    assert!(kaname_jmap::build_transcript_eml("title", "\nExtra: x", "", vec![]).is_err());
}

#[tokio::test]
async fn refuses_duplicate_or_mislabelled_transcript_attachments() -> TestResult {
    let dir = tempfile::tempdir()?;
    let raw = mixed(
        r#"{"format":"mi-chat-transcript","version":1,"source_app":"breeze","participants":[],"messages":[]}"#,
    );
    let (_, part) = raw
        .split_once("--part\r\nContent-Type: application/json")
        .ok_or("attachment")?;
    for invalid in [
        raw.replace(
            "--part--\r\n",
            &format!("--part\r\nContent-Type: application/json{part}"),
        ),
        raw.replace("Disposition: attachment", "Disposition: inline"),
        raw.replace("multipart/mixed", "multipart/alternative"),
    ] {
        let path = eml(dir.path(), "ambiguous.eml", &invalid)?;
        assert!(transcript_import_eml(path).await.is_err());
    }
    Ok(())
}
