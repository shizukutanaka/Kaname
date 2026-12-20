//! SSRF 防止 — DNS 解決後 IP ブロック (Qiita kawabe0201 / Zenn k41531 由来)。
//!
//! ホスト名のみのブロックでは DNS リバインディングで突破されるため、
//! DNS 解決後の IP アドレスを直接検証する。

use std::net::IpAddr;
use thiserror::Error;

/// リダイレクト最大ホップ数。
pub const MAX_REDIRECT_HOPS: usize = 3;

/// SSRF ガードエラー。
#[derive(Debug, Error)]
pub enum SsrfError {
    /// URL の解析に失敗した。
    #[error("URL パース失敗: {0}")]
    InvalidUrl(String),

    /// ホスト名の DNS 解決に失敗した。
    #[error("DNS 解決失敗: {0}")]
    DnsResolutionFailed(String),

    /// 解決された IP がプライベート/ループバック/リンクローカルアドレス。
    #[error("SSRF ブロック: {url} → {ip} はプライベートアドレス")]
    PrivateAddress {
        /// 検査対象 URL。
        url: String,
        /// 解決された IP アドレス。
        ip: String,
    },

    /// HTTPS 以外のスキームは禁止。
    #[error("SSRF ブロック: HTTPS 以外のスキーム: {scheme}")]
    NonHttpsScheme {
        /// 使用されたスキーム。
        scheme: String,
    },
}

/// URL が SSRF のリスクを持つかを検証する。
///
/// # 検証手順
///
/// 1. `https://` スキームのみ許可
/// 2. userinfo (`user:pass@`) 付き URL を拒否
/// 3. 実接続先ホスト名を DNS 解決 (複数 IP がある場合は全て検査)
/// 4. ループバック (`127.x.x.x`, `::1`) を拒否
/// 5. リンクローカル (`169.254.x.x`, `fe80::`) を拒否
/// 6. プライベートアドレス (`10.x`, `172.16-31.x`, `192.168.x`) と共有アドレス空間 (`100.64-127.x`) を拒否
/// 7. IPv6 ユニークローカル (`fc00::/7`) を拒否
///
/// # 注意
///
/// DNS リバインディング (TOCTOU) 対策として、解決後のアドレスを検証するが、
/// 実際の接続は reqwest が行うため、解決と接続の間にタイムウィンドウが存在する。
/// 完全な防御には connect socket hook (OS レベル) が必要。
pub async fn check_url_for_ssrf(url: &str) -> Result<(), SsrfError> {
    // スキームチェック
    if !url.starts_with("https://") {
        let scheme = url.split("://").next().unwrap_or("unknown");
        return Err(SsrfError::NonHttpsScheme {
            scheme: scheme.to_string(),
        });
    }

    let parsed = parse_https_url(url).ok_or_else(|| SsrfError::InvalidUrl(url.to_string()))?;
    let host = host_from_url(&parsed).ok_or_else(|| SsrfError::InvalidUrl(url.to_string()))?;
    let has_userinfo = url_has_userinfo(url, &parsed);

    // 難読化 IP 表記を拒否 (16進/8進/10進 integer 表記)
    // 例: 0x7f000001, 2130706433, 0177.0.0.1
    // Rust の標準パーサーは通常形式のみ受け付けるが、明示的に拒否しておく。
    if is_obfuscated_ip(&host) {
        return Err(SsrfError::InvalidUrl(format!("難読化 IP 表記: {host}")));
    }

    // 数値 IP が直接指定された場合は DNS 解決なしで検査できる。
    // userinfo で隠されていても host_from_url は実接続先を返すため、
    // プライベート IP への迂回はここで確実に止める。
    if let Ok(ip) = host.parse::<IpAddr>() {
        check_ip(&ip, url)?;
        if has_userinfo {
            return Err(SsrfError::InvalidUrl(
                "userinfo を含む URL は拒否".to_string(),
            ));
        }
        return Ok(());
    }

    // ホスト名の場合も userinfo 付き URL は受け付けない
    // (DNS 解決前に拒否し、認証情報入りの接続設定を残さない)。
    if has_userinfo {
        return Err(SsrfError::InvalidUrl(
            "userinfo を含む URL は拒否".to_string(),
        ));
    }

    // DNS 解決
    let addr_str = format!("{host}:443");
    let addrs: Vec<IpAddr> = tokio::net::lookup_host(&addr_str)
        .await
        .map_err(|e| SsrfError::DnsResolutionFailed(e.to_string()))?
        .map(|a| a.ip())
        .collect();

    if addrs.is_empty() {
        return Err(SsrfError::DnsResolutionFailed(format!(
            "{host} → アドレスなし"
        )));
    }

    for ip in &addrs {
        check_ip(ip, url)?;
    }

    Ok(())
}

/// 解決された IP が安全かを確認する。
fn check_ip(ip: &IpAddr, url: &str) -> Result<(), SsrfError> {
    if is_private_ip(ip) {
        return Err(SsrfError::PrivateAddress {
            url: url.to_string(),
            ip: ip.to_string(),
        });
    }
    Ok(())
}

/// IP がプライベート/ループバック/リンクローカル/ユニークローカルかを判定する。
fn is_private_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // ループバック: 127.0.0.0/8
            if octets[0] == 127 {
                return true;
            }
            // リンクローカル: 169.254.0.0/16
            if octets[0] == 169 && octets[1] == 254 {
                return true;
            }
            // プライベート: 10.0.0.0/8
            if octets[0] == 10 {
                return true;
            }
            // 共有アドレス空間: 100.64.0.0/10 (RFC 6598、通信事業者の CGNAT)
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return true;
            }
            // プライベート: 172.16.0.0/12
            if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                return true;
            }
            // プライベート: 192.168.0.0/16
            if octets[0] == 192 && octets[1] == 168 {
                return true;
            }
            // IANA 予約: 0.0.0.0/8
            if octets[0] == 0 {
                return true;
            }
            // ブロードキャスト: 255.255.255.255
            if *v4 == std::net::Ipv4Addr::BROADCAST {
                return true;
            }
            // マルチキャスト: 224.0.0.0/4
            if octets[0] >= 224 && octets[0] <= 239 {
                return true;
            }
            // 予約済み: 240.0.0.0/4 (RFC 1112)
            if octets[0] >= 240 {
                return true;
            }
            // ドキュメント用 TEST-NET: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
            if (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
            {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            // ループバック: ::1
            if v6.is_loopback() {
                return true;
            }
            // ユニークローカル: fc00::/7 (fc00:: と fd00::)
            let segments = v6.segments();
            if segments[0] & 0xfe00 == 0xfc00 {
                return true;
            }
            // リンクローカル: fe80::/10
            if segments[0] & 0xffc0 == 0xfe80 {
                return true;
            }
            // 未指定アドレス: :: (0.0.0.0 に相当)
            if v6.is_unspecified() {
                return true;
            }
            // IPv4-mapped: ::ffff:10.x.x.x 等 (IPv4 プライベートを IPv6 経由で迂回)
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_ip(&IpAddr::V4(v4));
            }
            // IPv4-compatible (レガシー形式): ::127.0.0.1, ::169.254.169.254 等
            // `to_ipv4_mapped()` は `::ffff:0:0/96` のみを認識し、
            // 古い `::/96` 形式 (先頭 96 ビットが全ゼロ) の IPv4-compatible アドレスは
            // 見逃していた。`to_ipv4()` は両方の形式を含むため、これで両方を検証する。
            if let Some(v4) = v6.to_ipv4() {
                return is_private_ip(&IpAddr::V4(v4));
            }
            // IPv6 マルチキャスト: ff00::/8
            if segments[0] & 0xff00 == 0xff00 {
                return true;
            }
            // NAT64: 64:ff9b::/96 (RFC 6052) — IPv4 プライベートへのトンネル
            if segments[0] == 0x0064
                && segments[1] == 0xff9b
                && segments[2] == 0
                && segments[3] == 0
                && segments[4] == 0
                && segments[5] == 0
                && is_private_ip(&IpAddr::V4(v4_from_segments(segments[6], segments[7])))
            {
                return true;
            }
            // translated / 6to4 / Teredo / ISATAP に埋め込まれた IPv4 も検査する。
            // これらはトンネル経由で IPv4 側の内部アドレスへ到達し得るため、
            // IPv6 アドレス自体がグローバルでも素通ししない。fc00::/7 等の
            // 台帳判定より後に置き、埋め込み IPv4 が公開な場合は従来どおり許可する
            // (拒否方向にのみ効かせる)。
            if transition_embeds_private_ipv4(segments) {
                return true;
            }
            false
        }
    }
}

fn v4_from_segments(hi: u16, lo: u16) -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn transition_embeds_private_ipv4(segments: [u16; 8]) -> bool {
    let embeds_private = |v4| is_private_ip(&IpAddr::V4(v4));

    // IPv4-translated: ::ffff:0:0/96 (IPv4 は最終 32 bit)。
    if segments[0..4] == [0, 0, 0, 0]
        && segments[4] == 0xffff
        && segments[5] == 0
        && embeds_private(v4_from_segments(segments[6], segments[7]))
    {
        return true;
    }

    // 6to4: 2002:<IPv4>::/48 (IPv4 は bit 16..48)。
    if segments[0] == 0x2002 && embeds_private(v4_from_segments(segments[1], segments[2])) {
        return true;
    }

    // Teredo: 2001:0000::/32。client IPv4 は最終 32 bit の bit-complement。
    if segments[0] == 0x2001 && segments[1] == 0 {
        let encoded = (u32::from(segments[6]) << 16) | u32::from(segments[7]);
        if embeds_private(std::net::Ipv4Addr::from(!encoded)) {
            return true;
        }
    }

    // ISATAP: interface identifier 0000:5efe:<IPv4>。
    segments[4] == 0
        && segments[5] == 0x5efe
        && embeds_private(v4_from_segments(segments[6], segments[7]))
}

/// SSRF-safe な reqwest リダイレクトポリシーを返す。
///
/// 各リダイレクト先の IP アドレスを検証し、プライベートアドレスへの誘導を防ぐ。
/// ホップ数は [`MAX_REDIRECT_HOPS`] に制限。
///
/// # 使い方
///
/// ```no_run
/// let client = reqwest::Client::builder()
///     .redirect(kaname_jmap::ssrf_guard::safe_redirect_policy())
///     .build()
///     .unwrap();
/// ```
#[must_use]
pub fn safe_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        // ホップ数制限
        if attempt.previous().len() >= MAX_REDIRECT_HOPS {
            return attempt.stop();
        }

        let url = attempt.url();

        // HTTPS のみ許可
        if url.scheme() != "https" {
            return attempt.stop();
        }

        // IP リテラルの場合は即時検証
        let Some(host) = url.host_str() else {
            // ホスト名がない URL は不正
            return attempt.stop();
        };

        // 難読化 IP を拒否
        if is_obfuscated_ip(host) {
            return attempt.stop();
        }

        if let Ok(ip) = host.parse::<IpAddr>() {
            if is_private_ip(&ip) {
                return attempt.stop();
            }
            return attempt.follow();
        }

        // ホスト名リダイレクト: DNS リバインディング対策として、この場での
        // 同期 DNS 解決で全 IP を検証する。`reqwest::redirect::Policy::custom`
        // のクロージャは同期関数のため非同期 lookup は使えないが、
        // `std::net::ToSocketAddrs` はブロッキング解決を提供するため
        // ここで直接検証できる (最大 3 ホップなので許容範囲の遅延)。
        //
        // 修正前は "コネクター層が最終検証する" とコメントされていたが、
        // その検証は実装されておらず、ホスト名リダイレクトが SSRF ガードを
        // 素通りしていた (DNS リバインディングでプライベート IP へ誘導可能)。
        use std::net::ToSocketAddrs;
        let port = url.port_or_known_default().unwrap_or(443);
        match (host, port).to_socket_addrs() {
            Ok(addrs) => {
                for addr in addrs {
                    if is_private_ip(&addr.ip()) {
                        return attempt.stop();
                    }
                }
                attempt.follow()
            }
            // DNS 解決失敗時は安全側に倒してリダイレクトを停止する
            Err(_) => attempt.stop(),
        }
    })
}

/// 難読化 IP 表記かどうかを検出する。
///
/// 以下の形式を検出:
/// - 16進整数: `0x7f000001`
/// - 10進整数: `2130706433` (127.0.0.1 の 32bit 表現)
/// - 8進オクテット: `0177.0.0.1`
fn is_obfuscated_ip(host: &str) -> bool {
    // 16進表記: 0x で始まる
    if host.to_ascii_lowercase().starts_with("0x") {
        return true;
    }
    // オクテット表記で先頭が 0 (8進): "0177.0.0.1"
    // 修正: 従来は `starts_with('0') && contains('.')` のみで判定しており、
    // "0.mycdn.com" のような正規ホスト名 (数字始まりのサブドメイン) を
    // 誤って IP 難読化とみなし InvalidUrl でブロックしていた (over-blocking)。
    // 全セグメントが数字のみで構成される場合のみ IP らしいと判定する。
    if host.starts_with('0') && host.contains('.') {
        let segments: Vec<&str> = host.split('.').collect();
        if (2..=4).contains(&segments.len())
            && segments
                .iter()
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    // 純粋な 10 進整数 (ドットなし、数字のみ) — IPv4 の 32bit 表現
    if host.bytes().all(|b| b.is_ascii_digit()) && !host.is_empty() {
        return true;
    }
    false
}

/// URL に userinfo が含まれるかを判定する。
///
/// `Url::username()`/`password()` で通常の userinfo を検出する。加えて、
/// 空の userinfo (`https://@host/`) は url クレートが正規化時に消してしまう
/// ため、認証局部分の `@` も拒否対象に含める。ホスト解釈には使わず、
/// userinfo の有無を厳密に拒否するためだけの補助判定。
pub(crate) fn url_has_userinfo(raw_url: &str, parsed: &url::Url) -> bool {
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return true;
    }
    let Some((_, after_scheme)) = raw_url.split_once("://") else {
        return false;
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    after_scheme[..authority_end].contains('@')
}

fn parse_https_url(url: &str) -> Option<url::Url> {
    let parsed = url::Url::parse(url).ok()?;
    (parsed.scheme() == "https").then_some(parsed)
}

/// パース済み URL から実際の接続先ホスト名を返す。
///
/// 手書きの文字列分割では `https://example.com:443@127.0.0.1/` の
/// userinfo 部分 (`example.com:443`) をホストと誤認し、実際の接続先
/// `127.0.0.1` を見逃す。reqwest と同じ WHATWG URL パーサーで解釈し、
/// `host_str()` が返す真のホストを検査対象にする。
fn host_from_url(parsed: &url::Url) -> Option<String> {
    // url クレートの host_str() は IPv6 リテラルを "[::1]" のように
    // 角括弧付きで返す。`IpAddr::parse` は角括弧を受け付けないため、
    // 検査前にリテラル表記の外側だけを外す (ホスト名の解釈自体は
    // host_str() に委ねる)。
    parsed.host_str().map(|host| {
        host.strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_owned()
    })
}

/// テスト用に raw URL から実接続先ホスト名を抽出する。
#[cfg(test)]
fn extract_host(url: &str) -> Option<String> {
    host_from_url(&parse_https_url(url)?)
}

// ============================================================================
// テスト
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn loopback_v4_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn link_local_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn private_10_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn shared_100_64_blocked() {
        // 100.64.0.0/10 (RFC 6598) の下端
        let ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn shared_100_127_blocked() {
        // 100.64.0.0/10 の上端
        let ip = IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn shared_100_63_is_public() {
        // 100.63.x.x は /10 範囲外なので公開アドレス
        let ip = IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255));
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn shared_100_128_is_public() {
        // 100.128.x.x は /10 範囲外なので公開アドレス
        let ip = IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1));
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn private_172_16_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn private_172_31_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(172, 31, 255, 255));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn private_172_15_is_public() {
        // 172.15.x.x は /12 範囲外なので公開アドレス
        let ip = IpAddr::V4(Ipv4Addr::new(172, 15, 0, 1));
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn private_192_168_blocked() {
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn public_ip_is_allowed() {
        let ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn ipv6_loopback_blocked() {
        let ip = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn ipv6_unique_local_blocked() {
        // fd00::/8 はユニークローカル
        let ip = IpAddr::V6("fd00::1".parse().unwrap());
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn ipv6_link_local_blocked() {
        let ip = IpAddr::V6("fe80::1".parse().unwrap());
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn http_scheme_rejected() {
        // extract_host は https:// のみ対応するため http:// は None
        assert!(extract_host("http://example.com").is_none());
    }

    #[test]
    fn host_extraction() {
        assert_eq!(
            extract_host("https://example.com/path").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            extract_host("https://example.com:8443/path").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            extract_host("https://example.com").as_deref(),
            Some("example.com")
        );
        assert_eq!(extract_host("http://example.com"), None);
    }

    #[test]
    fn host_extraction_userinfoは接続先ホストを返す() {
        // 修正前は先頭の ':' で切ったため "example.com" を返し、
        // 実際の接続先 127.0.0.1 を検査しなかった。
        assert_eq!(
            extract_host("https://example.com:443@127.0.0.1/").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(
            extract_host("https://user:pw@example.com:8443/path").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            extract_host("https://user:pw@[::1]:8443/path").as_deref(),
            Some("::1")
        );
    }

    #[tokio::test]
    async fn userinfo付きurlは実接続先のプライベートipで拒否される() {
        let err = check_url_for_ssrf("https://example.com:443@127.0.0.1/")
            .await
            .unwrap_err();
        assert!(
            matches!(err, SsrfError::PrivateAddress { .. }),
            "userinfo で実ホストを隠した URL は PrivateAddress で拒否: {err}"
        );

        let err = check_url_for_ssrf("https://user:pw@[::1]:8443/path")
            .await
            .unwrap_err();
        assert!(
            matches!(err, SsrfError::PrivateAddress { .. }),
            "IPv6 リテラル併用でも実接続先 ::1 を検査する: {err}"
        );
    }

    #[tokio::test]
    async fn userinfo付きurlは実接続先が公開アドレスでも拒否される() {
        for url in [
            "https://user:pw@8.8.8.8:8443/path",
            "https://user@example.com:8443/path",
            "https://@8.8.8.8:8443/path",
        ] {
            let err = check_url_for_ssrf(url).await.unwrap_err();
            assert!(
                matches!(err, SsrfError::InvalidUrl(_)),
                "{url} は userinfo として拒否: {err}"
            );
        }
    }

    #[tokio::test]
    async fn 通常のポートパス付きurlは従来どおり通る() {
        // 直接指定した公開 IP は DNS 解決を伴わないため、外部ネットワークなしで
        // 「ポート・パス付きの正常 URL を誤って拒否しない」ことを固定できる。
        assert!(check_url_for_ssrf("https://8.8.8.8:8443/path")
            .await
            .is_ok());
        assert!(
            check_url_for_ssrf("https://[2606:4700:4700::1111]:8443/path")
                .await
                .is_ok()
        );
    }

    #[test]
    fn ipv6_mapped_v4_shared_blocked() {
        // ::ffff:100.64.0.1 は IPv4-mapped で 100.64.x.x → ブロック
        let ip = IpAddr::V6("::ffff:100.64.0.1".parse().unwrap());
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn ipv6_mapped_v4_private_blocked() {
        // ::ffff:10.0.0.1 は IPv4-mapped で 10.x.x.x → ブロック
        let ip = IpAddr::V6("::ffff:10.0.0.1".parse().unwrap());
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn ipv6_compatible_legacy_loopback_blocked() {
        // ::127.0.0.1 は IPv4-compatible (レガシー形式、`::/96` プレフィックス)。
        // 修正前は to_ipv4_mapped() のみを使っており `::ffff:0:0/96` しか
        // 認識しないため、この形式は素通りしていた。
        let ip = IpAddr::V6("::127.0.0.1".parse().unwrap());
        assert!(
            is_private_ip(&ip),
            "::127.0.0.1 (IPv4-compatible) はブロックされるべき"
        );
    }

    #[test]
    fn ipv6_compatible_legacy_link_local_blocked() {
        // ::169.254.169.254 — クラウドメタデータエンドポイントの IPv4-compatible 表現
        let ip = IpAddr::V6("::169.254.169.254".parse().unwrap());
        assert!(
            is_private_ip(&ip),
            "::169.254.169.254 (IMDS) はブロックされるべき"
        );
    }

    #[test]
    fn aws_imds_ecs_ip_blocked() {
        // 169.254.170.2 — ECS タスクメタデータエンドポイント
        let ip: IpAddr = "169.254.170.2".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn ipv6_unspecified_blocked() {
        // :: は未指定アドレス → ブロック
        let ip = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn nat64_private_blocked() {
        // 64:ff9b::10.0.0.1 (NAT64) → 10.0.0.1 → ブロック
        let ip: IpAddr = "64:ff9b::a00:1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn nat64_loopback_blocked() {
        // 64:ff9b::127.0.0.1 (NAT64) → ループバック → ブロック
        let ip: IpAddr = "64:ff9b::7f00:1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn nat64_public_allowed() {
        // 64:ff9b::8.8.8.8 (NAT64 → 8.8.8.8) は公開 → 許可
        let ip: IpAddr = "64:ff9b::808:808".parse().unwrap();
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn v4_translated_private_blocked() {
        // ::ffff:0:10.0.0.1 (IPv4-translated, RFC 6052) は
        // IPv4-mapped と segment 配置が異なり、to_ipv4()/to_ipv4_mapped() では拾えない。
        let ip: IpAddr = "::ffff:0:a00:1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn v4_translated_public_allowed() {
        let ip: IpAddr = "::ffff:0:808:808".parse().unwrap();
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn six_to_four_private_blocked() {
        // 2002:0a00:0001:: は 6to4 の 10.0.0.1。
        let ip: IpAddr = "2002:a00:1::".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn six_to_four_public_allowed() {
        // 2002:0808:0808:: は 6to4 の 8.8.8.8。公開 IPv4 への到達性は残す。
        let ip: IpAddr = "2002:808:808::".parse().unwrap();
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn teredo_private_blocked() {
        // Teredo (2001:0000::/32) の client IPv4 は最終 32 bit の bit-complement。
        // 0xf5fffffe = !10.0.0.1。
        let ip: IpAddr = "2001:0::f5ff:fffe".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn teredo_public_allowed() {
        // 0xf7f7f7f7 = !8.8.8.8。
        let ip: IpAddr = "2001:0::f7f7:f7f7".parse().unwrap();
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn isatap_private_blocked() {
        // ISATAP interface identifier 0000:5efe:0a00:0001 は 10.0.0.1 を埋め込む。
        let ip: IpAddr = "2001:db8::5efe:a00:1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn isatap_public_allowed() {
        // 同じく 8.8.8.8 を埋め込む公開側は、既存の公開 IPv4 と同じく許可。
        let ip: IpAddr = "2001:4860::5efe:808:808".parse().unwrap();
        assert!(!is_private_ip(&ip));
    }

    #[test]
    fn isatap_marker_inside_unique_local_stays_blocked() {
        // fc00::/7 の台帳判定を ISATAP 判定で上書きしない。
        // 埋め込みが公開 8.8.8.8 でも、外側が一意ローカルなら拒否のまま。
        let ip: IpAddr = "fc00::5efe:808:808".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn obfuscated_hex_ip_rejected() {
        assert!(is_obfuscated_ip("0x7f000001"));
    }

    #[test]
    fn obfuscated_decimal_integer_ip_rejected() {
        // 2130706433 = 0x7F000001 = 127.0.0.1
        assert!(is_obfuscated_ip("2130706433"));
    }

    #[test]
    fn obfuscated_octal_ip_rejected() {
        // 0177.0.0.1 = 127.0.0.1 in octal first octet
        assert!(is_obfuscated_ip("0177.0.0.1"));
    }

    #[test]
    fn normal_ip_not_obfuscated() {
        assert!(!is_obfuscated_ip("127.0.0.1"));
        assert!(!is_obfuscated_ip("192.168.1.1"));
        assert!(!is_obfuscated_ip("8.8.8.8"));
    }

    #[test]
    fn hostname_not_obfuscated() {
        assert!(!is_obfuscated_ip("example.com"));
        assert!(!is_obfuscated_ip("localhost"));
    }

    #[test]
    fn hostname_starting_with_zero_not_obfuscated() {
        // 修正前は "0" で始まりドットを含むだけで誤って IP 難読化とみなし
        // InvalidUrl でブロックしていた (over-blocking バグ)。
        // 数字始まりの正規サブドメインは許可されるべき。
        assert!(
            !is_obfuscated_ip("0.mycdn.com"),
            "0.mycdn.com は正規ホスト名"
        );
        assert!(
            !is_obfuscated_ip("007.example.org"),
            "007.example.org は正規ホスト名"
        );
        assert!(
            !is_obfuscated_ip("0-tier.cdn.net"),
            "0-tier.cdn.net は正規ホスト名"
        );
    }

    #[test]
    fn all_numeric_dotted_octal_still_obfuscated() {
        // 全セグメントが数字のみ → IP らしいので引き続きブロック
        assert!(is_obfuscated_ip("0177.0.0.1"));
        assert!(is_obfuscated_ip("0.0.0.1"));
    }

    #[test]
    fn hex_uppercase_obfuscated() {
        assert!(is_obfuscated_ip("0X7F000001"));
    }

    #[test]
    fn multicast_ipv4_blocked() {
        // 224.0.0.0/4 — マルチキャスト
        let ip: IpAddr = "224.0.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));
        let ip: IpAddr = "239.255.255.255".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn reserved_ipv4_blocked() {
        // 240.0.0.0/4 — 予約済み (RFC 1112)
        let ip: IpAddr = "240.0.0.1".parse().unwrap();
        assert!(is_private_ip(&ip));
        let ip: IpAddr = "255.255.255.254".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn test_net_ipv4_blocked() {
        // ドキュメント用 TEST-NET (RFC 5737)
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(is_private_ip(&ip));
        let ip: IpAddr = "198.51.100.42".parse().unwrap();
        assert!(is_private_ip(&ip));
        let ip: IpAddr = "203.0.113.99".parse().unwrap();
        assert!(is_private_ip(&ip));
    }

    #[test]
    fn multicast_ipv6_blocked() {
        // ff02::1 — リンクローカルマルチキャスト
        let ip: IpAddr = "ff02::1".parse().unwrap();
        assert!(is_private_ip(&ip));
    }
}
