//! 回帰テスト: 本文が空の `message/rfc822` パートを含むメールで
//! `parse()` / `scan_attachments()` がパニックしないこと。
//!
//! mail-parser 0.9.4 は空の入れ子メッセージについてパートを持たない
//! `Message` を生成し、その `contents()` は `parts[0]` を引いて
//! パニックする。`part_contents()` のガードで空として扱う。

const EMPTY_NESTED: &str = "From: a@b.example\r\nContent-Type: multipart/alternative; boundary=alt\r\n\r\n--alt\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20261210T010000Z\r\nSUMMARY:会議\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n--alt\r\nContent-Type: message/rfc822\r\n\r\n";

#[test]
fn parse_empty_nested_rfc822_part_does_not_panic() {
    let env = kaname_render::parse(EMPTY_NESTED.as_bytes());
    assert!(env.is_ok(), "空の入れ子パートはエラーではなく空として扱う");
}

#[test]
fn scan_attachments_empty_nested_rfc822_part_does_not_panic() {
    let _ = kaname_render::scan_attachments(EMPTY_NESTED.as_bytes());
}

#[test]
fn parse_headers_only_nested_rfc822_part_does_not_panic() {
    // 入れ子本文がヘッダだけで本文が無いケース
    let msg = "From: a@b.example\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nContent-Type: message/rfc822\r\n\r\nFrom: inner@x.example\r\nSubject: hi\r\n\r\n--m--\r\n";
    let env = kaname_render::parse(msg.as_bytes());
    assert!(env.is_ok());
}

#[test]
fn parse_normal_nested_rfc822_part_still_works() {
    // 正常な入れ子 (転送メール) は従来どおり処理できる
    let msg = "From: a@b.example\r\nContent-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\nContent-Type: message/rfc822\r\n\r\nFrom: inner@x.example\r\nSubject: forwarded\r\n\r\ninner body\r\n--m--\r\n";
    let env = kaname_render::parse(msg.as_bytes());
    assert!(env.is_ok());
}
