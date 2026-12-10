//! 回帰テスト: 非 ASCII ホストを含む URL の評判評価でパニックしないこと。
//!
//! 修正前は `is_numeric_ip_host` がラベルを `&str` のまま `l[..2]` /
//! `l[2..]` とスライスしており、3 バイト以上の文字で始まるラベル
//! (例: "あ.jp") で文字境界パニックを起こしていた。非 ASCII チェック
//! (Suspicious へ倒す段) より前に呼ばれるため、日本語ドメインの
//! リンクを含むメールで到達可能だった。

use kaname_render::quishing::{QuishingDefense, UrlReputation};

#[test]
fn non_ascii_host_urls_do_not_panic() {
    let def = QuishingDefense::new();
    for url in [
        "http://あ.jp/",
        "http://例え.テスト/path",
        "https://🦀.example/",
        "http://あa.example/",
        "http://é.example/",
    ] {
        // 非 ASCII ホストは IDN/ホモグラフ経路として Suspicious に倒れる
        assert_eq!(
            def.evaluate_url(url),
            UrlReputation::Suspicious,
            "url: {url}"
        );
    }
}

#[test]
fn numeric_ip_hosts_still_detected() {
    let def = QuishingDefense::new();
    // 修正後も非正規形 IP リテラルの検出 (D1323) は従来どおり働く
    assert_eq!(
        def.evaluate_url("http://192.0.2.1/"),
        UrlReputation::Suspicious
    );
    assert_eq!(
        def.evaluate_url("http://0x7f000001/"),
        UrlReputation::Suspicious
    );
    assert_eq!(
        def.evaluate_url("http://2130706433/"),
        UrlReputation::Suspicious
    );
}
