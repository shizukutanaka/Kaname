//! SPF の独立検証 (RFC 7208 の実装 subset)。
//!
//! # 背景
//!
//! 従来の SPF 判定は接続先サーバが付けた `Authentication-Results` の
//! 申告に依存していた (D18)。本モジュールは最上位 `Received:` ヘッダが
//! 記録した接続元 IP と `Return-Path:` の envelope sender ドメインから、
//! 受信側自身が DNS TXT を辿って SPF を評価する。
//!
//! # 対応範囲
//!
//! 新規依存を増やさず標準ライブラリのみで実装するため、対応する mechanism は
//! `ip4` / `ip6` / `include` / `all` / `redirect` に限る。`a` / `mx` /
//! `ptr` / `exists` やマクロ (`%{...}`) を含むレコードは、それらが判定を
//! 左右し得る場合に限り `Neutral` を返す。すなわち「分からないものを
//! pass/fail と偽らない」ことを優先し、決定的に分かる場合だけシグナル化する。
//!
//! DNS 参照は DKIM と同じ [`crate::dkim_verify::DkimKeyResolver`] を使う。

use crate::dkim_verify::DkimKeyResolver;
use std::net::IpAddr;

/// SPF 評価の DNS lookup 上限 (RFC 7208 §4.6.4 の 10 回制限)。
const MAX_DNS_LOOKUPS: usize = 10;
/// include / redirect の再帰上限。
const MAX_DEPTH: usize = 10;

/// SPF 独立検証の結末。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfVerificationStatus {
    /// SPF レコードが接続元 IP を明示的に許可した。
    Pass,
    /// SPF レコードが接続元 IP を明示的に拒否した (`-all` 等)。
    Fail,
    /// SPF レコードが soft fail を返した (`~all` 等)。
    SoftFail,
    /// 判定不能・中立 (未対応 mechanism、DNS 失敗、`?all` 等)。
    Neutral,
    /// envelope sender ドメインに SPF レコードが存在しない。
    None,
}

/// SPF 独立検証の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpfVerification {
    /// 結末。
    pub status: SpfVerificationStatus,
    /// 評価した envelope sender ドメイン。
    pub sender_domain: String,
    /// 最上位 `Received:` から抽出した接続元 IP。
    pub source_ip: IpAddr,
    /// 人間可読な理由・要約。
    pub detail: String,
}

/// 生メッセージについて SPF を独立評価する。
///
/// `fallback_return_path` は生メッセージに `Return-Path:` が無い場合にのみ
/// 使う envelope sender 候補である。接続元 IP または sender ドメインを
/// 決められない場合は `None` を返し、判定不能として扱う。
#[must_use]
pub fn verify_message(
    resolver: &dyn DkimKeyResolver,
    raw_message: &[u8],
    fallback_return_path: Option<&str>,
) -> Option<SpfVerification> {
    let raw = String::from_utf8_lossy(raw_message);
    let received = header_values(&raw, "received").into_iter().next()?;
    let source_ip = extract_source_ip(&received)?;
    let sender_domain = header_values(&raw, "return-path")
        .into_iter()
        .find_map(|v| crate::extract_domain(&v).map(str::to_string))
        .or_else(|| {
            fallback_return_path.and_then(|v| crate::extract_domain(v).map(str::to_string))
        })?;
    let sender_domain = normalize_domain(&sender_domain);
    if sender_domain.is_empty() {
        return None;
    }
    let mut lookups = 0usize;
    let mut visited = Vec::new();
    let (status, detail) = evaluate_domain(
        resolver,
        source_ip,
        &sender_domain,
        0,
        &mut lookups,
        &mut visited,
    );
    Some(SpfVerification {
        status,
        sender_domain,
        source_ip,
        detail,
    })
}

// ============================================================================
// 生ヘッダ抽出
// ============================================================================

/// ヘッダブロックから `name` の値を出現順に返す。継続行は空白1個で連結する。
fn header_values(raw: &str, name: &str) -> Vec<String> {
    let head = if let Some(pos) = raw.find("\r\n\r\n") {
        &raw[..pos]
    } else if let Some(pos) = raw.find("\n\n") {
        &raw[..pos]
    } else {
        raw
    };
    let wanted = name.to_ascii_lowercase();
    let mut values = Vec::new();
    let mut current: Option<String> = None;
    let mut current_matches = false;
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if current_matches {
                if let Some(value) = current.as_mut() {
                    value.push(' ');
                    value.push_str(line.trim());
                }
            }
            continue;
        }
        if current_matches {
            if let Some(value) = current.take() {
                values.push(value);
            }
        }
        current_matches = false;
        current = None;
        if let Some((n, v)) = line.split_once(':') {
            current_matches = n.trim().eq_ignore_ascii_case(&wanted);
            current = Some(v.trim().to_string());
        }
    }
    if current_matches {
        if let Some(value) = current {
            values.push(value);
        }
    }
    values
}

/// 最上位 `Received:` の `from ... by ...` 部から接続元 IP を抽出する。
fn extract_source_ip(received: &str) -> Option<IpAddr> {
    let lower = received.to_ascii_lowercase();
    let from_len = lower.find(" by ").unwrap_or(received.len());
    let from_part = &received[..from_len];

    // 一般的な形式: `from mail.example.com (mail.example.com [192.0.2.10]) by ...`
    let mut rest = from_part;
    while let Some(open) = rest.find('[') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(']') else {
            break;
        };
        if let Some(ip) = parse_ip_token(&after_open[..close]) {
            return Some(ip);
        }
        rest = &after_open[close + 1..];
    }

    // ブラケットなしの括弧形式: `from host.example (192.0.2.10) by ...`
    // `from` 直後のホスト名/HELO 名は送信者制御のため、括弧内だけを見る。
    let mut rest = from_part;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(')') else {
            break;
        };
        for token in after_open[..close].split_whitespace() {
            if let Some(ip) = parse_ip_token(token) {
                return Some(ip);
            }
        }
        rest = &after_open[close + 1..];
    }
    None
}

fn parse_ip_token(token: &str) -> Option<IpAddr> {
    let cleaned = token.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';'));
    let cleaned = cleaned
        .strip_prefix("ipv6:")
        .or_else(|| cleaned.strip_prefix("IPv6:"))
        .unwrap_or(cleaned);
    cleaned.parse::<IpAddr>().ok()
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

// ============================================================================
// SPF 評価
// ============================================================================

fn evaluate_domain(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    depth: usize,
    lookups: &mut usize,
    visited: &mut Vec<String>,
) -> (SpfVerificationStatus, String) {
    if depth > MAX_DEPTH {
        return (
            SpfVerificationStatus::Neutral,
            "SPF include/redirect の深さ上限を超えました".to_string(),
        );
    }
    if *lookups >= MAX_DNS_LOOKUPS {
        return (
            SpfVerificationStatus::Neutral,
            "SPF DNS lookup 上限 (10) を超えました".to_string(),
        );
    }
    let domain = normalize_domain(domain);
    if domain.is_empty() || visited.iter().any(|d| d == &domain) {
        return (
            SpfVerificationStatus::Neutral,
            "SPF include/redirect が循環しています".to_string(),
        );
    }
    visited.push(domain.clone());
    *lookups += 1;

    let records = match resolver.lookup_txt(&domain) {
        Ok(records) => records,
        Err(crate::dkim_verify::DkimResolveError::NotFound) => {
            visited.pop();
            return (
                SpfVerificationStatus::None,
                format!("{domain} に TXT レコードがありません"),
            );
        }
        Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
            visited.pop();
            return (
                SpfVerificationStatus::Neutral,
                format!("{domain} の DNS 参照に失敗しました: {detail}"),
            );
        }
    };
    let spf_records: Vec<&str> = records
        .iter()
        .map(String::as_str)
        .filter(|r| r.trim_start().len() >= 6 && r.trim_start()[..6].eq_ignore_ascii_case("v=spf1"))
        .collect();
    let result = match spf_records.as_slice() {
        [] => (
            SpfVerificationStatus::None,
            format!("{domain} に SPF レコードがありません"),
        ),
        [record] => evaluate_record(
            resolver,
            ip,
            &domain,
            record,
            depth,
            lookups,
            visited,
        ),
        _ => (
            SpfVerificationStatus::Neutral,
            format!("{domain} に複数の SPF レコードがあります"),
        ),
    };
    visited.pop();
    result
}

fn evaluate_record(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    record: &str,
    depth: usize,
    lookups: &mut usize,
    visited: &mut Vec<String>,
) -> (SpfVerificationStatus, String) {
    let mut redirect: Option<String> = None;
    for term in record.split_whitespace() {
        if term.eq_ignore_ascii_case("v=spf1") {
            continue;
        }
        let lower = term.to_ascii_lowercase();
        if let Some(target) = lower.strip_prefix("redirect=") {
            redirect = Some(target.to_string());
            continue;
        }
        // exp= などの未使用 modifier は評価結果を変えない。
        if lower.contains('=') && !lower.starts_with(['+', '-', '~', '?']) {
            continue;
        }

        let (qualifier, mechanism) = split_qualifier(&lower);
        if mechanism == "all" {
            return (
                status_for_qualifier(qualifier),
                format!("{domain} の `{term}` に一致しました"),
            );
        }

        if let Some(network) = mechanism.strip_prefix("ip4:") {
            match ip4_matches(ip, network) {
                Some(true) => {
                    return (
                        status_for_qualifier(qualifier),
                        format!("{domain} の `{term}` に一致しました"),
                    );
                }
                Some(false) => continue,
                None => {
                    return (
                        SpfVerificationStatus::Neutral,
                        format!("{domain} の SPF ip6 mechanism `{term}` が不正です"),
                    );
                }
            }
        }
        if let Some(network) = mechanism.strip_prefix("ip6:") {
            match ip6_matches(ip, network) {
                Some(true) => {
                    return (
                        status_for_qualifier(qualifier),
                        format!("{domain} の `{term}` に一致しました"),
                    );
                }
                Some(false) => continue,
                None => {
                    return (
                        SpfVerificationStatus::Neutral,
                        format!("{domain} の SPF ip4 mechanism `{term}` が不正です"),
                    );
                }
            }
        }
        if let Some(target) = mechanism.strip_prefix("include:") {
            if target.is_empty() || target.contains("%{") {
                return (
                    SpfVerificationStatus::Neutral,
                    format!("{domain} の include target `{target}` は未対応形式です"),
                );
            }
            let (child, _) = evaluate_domain(
                resolver,
                ip,
                target,
                depth + 1,
                lookups,
                visited,
            );
            // RFC 7208: include は子ドメインの Pass だけを親側の一致として扱う。
            // 子が Fail/Neutral/None でも親レコードの次 mechanism へ進む。
            if child == SpfVerificationStatus::Pass {
                return (
                    status_for_qualifier(qualifier),
                    format!("{domain} の `{term}` が pass を返しました"),
                );
            }
            // 子の Neutral は「中立結果」と「未対応・循環・DNS 失敗による
            // 不明」を区別できない。後者では子が実は pass だった可能性を
            // 排除できないため、後続の -all で確定 fail にせず中立で止める。
            if child == SpfVerificationStatus::Neutral {
                return (
                    SpfVerificationStatus::Neutral,
                    format!("{domain} の `{term}` の評価が不明なため判定できません"),
                );
            }
            continue;
        }

        // a/mx/ptr/exists は A/MX 等の TXT 以外の参照や追加仕様が必要。
        // マクロも未対応。未対応 mechanism は一致するかもしれず、一致すれば
        // 後続 mechanism は評価されない。したがって後続の -all を確定結果に
        // 使わず、この時点で中立に倒す (先に確定した supported match は有効)。
        return (
            SpfVerificationStatus::Neutral,
            format!("{domain} の SPF レコードに未対応 mechanism `{term}` を含みます"),
        );
    }

    if let Some(target) = redirect {
        if target.is_empty() || target.contains("%{") {
            return (
                SpfVerificationStatus::Neutral,
                format!("{domain} の redirect が未対応形式です"),
            );
        }
        return evaluate_domain(resolver, ip, &target, depth + 1, lookups, visited);
    }
    (
        SpfVerificationStatus::Neutral,
        format!("{domain} の SPF レコードは明示的な判定を返しませんでした"),
    )
}

fn split_qualifier(mechanism: &str) -> (char, &str) {
    let Some(first) = mechanism.chars().next() else {
        return ('+', mechanism);
    };
    if matches!(first, '+' | '-' | '~' | '?') {
        (first, &mechanism[first.len_utf8()..])
    } else {
        ('+', mechanism)
    }
}

fn status_for_qualifier(qualifier: char) -> SpfVerificationStatus {
    match qualifier {
        '-' => SpfVerificationStatus::Fail,
        '~' => SpfVerificationStatus::SoftFail,
        '?' => SpfVerificationStatus::Neutral,
        _ => SpfVerificationStatus::Pass,
    }
}

fn ip4_matches(ip: IpAddr, network: &str) -> Option<bool> {
    let (addr, prefix) = parse_network(network, 32)?;
    let network: std::net::Ipv4Addr = addr.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let IpAddr::V4(ip) = ip else {
        return Some(false);
    };
    let shift = 32 - prefix;
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX.checked_shl(shift).unwrap_or(0)
    };
    Some((u32::from(ip) & mask) == (u32::from(network) & mask))
}

fn ip6_matches(ip: IpAddr, network: &str) -> Option<bool> {
    let (addr, prefix) = parse_network(network, 128)?;
    let network: std::net::Ipv6Addr = addr.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let IpAddr::V6(ip) = ip else {
        return Some(false);
    };
    let shift = 128 - prefix;
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX.checked_shl(shift).unwrap_or(0)
    };
    Some((u128::from(ip) & mask) == (u128::from(network) & mask))
}

fn parse_network(network: &str, default_prefix: u8) -> Option<(&str, String)> {
    if let Some((addr, prefix)) = network.split_once('/') {
        Some((addr, prefix.to_string()))
    } else {
        Some((network, default_prefix.to_string()))
    }
}

// ============================================================================
// テスト
// ============================================================================

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::dkim_verify::DkimResolveError;
    use std::collections::HashMap;

    struct MockResolver {
        txt: HashMap<String, Vec<String>>,
    }

    impl DkimKeyResolver for MockResolver {
        fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            self.txt
                .get(&normalize_domain(name))
                .cloned()
                .ok_or(DkimResolveError::NotFound)
        }
    }

    fn resolver(records: &[(&str, &str)]) -> MockResolver {
        MockResolver {
            txt: records
                .iter()
                .map(|(name, value)| {
                    (normalize_domain(name), vec![(*value).to_string()])
                })
                .collect(),
        }
    }

    fn message(ip: &str, return_path: &str) -> String {
        format!(
            "Return-Path: <{return_path}>\r\nReceived: from mail.sender.example (mail.sender.example [{ip}]) by mx.recipient.example\r\nFrom: Sender <sender@sender.example>\r\n\r\nbody\r\n"
        )
    }

    #[test]
    fn direct_ip4_pass() {
        let r = resolver(&[("sender.example", "v=spf1 ip4:192.0.2.0/24 -all")]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn direct_ip4_fail() {
        let r = resolver(&[("sender.example", "v=spf1 ip4:192.0.2.0/24 -all")]);
        let raw = message("198.51.100.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn include_passes_recursively() {
        let r = resolver(&[
            ("sender.example", "v=spf1 include:_spf.sender.example -all"),
            ("_spf.sender.example", "v=spf1 ip4:192.0.2.0/24 -all"),
        ]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn unsupported_mechanism_prevents_false_fail() {
        // `a` が一致するかもしれないため、未対応だからといって後続の -all で
        // 確定 fail にしてはいけない。
        let r = resolver(&[("sender.example", "v=spf1 a -all")]);
        let raw = message("198.51.100.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Neutral);
    }

    #[test]
    fn supported_pass_is_decisive_even_with_later_unsupported_mechanism() {
        let r = resolver(&[("sender.example", "v=spf1 ip4:192.0.2.10 a -all")]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn redirect_is_followed_after_no_mechanism_match() {
        let r = resolver(&[
            ("sender.example", "v=spf1 redirect=_spf.example.net"),
            ("_spf.example.net", "v=spf1 ip4:192.0.2.0/24 -all"),
        ]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn softfail_is_distinct_from_fail() {
        let r = resolver(&[("sender.example", "v=spf1 ~all")]);
        let raw = message("198.51.100.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::SoftFail);
    }

    #[test]
    fn missing_spf_record_is_none() {
        let r = resolver(&[]);
        let raw = message("198.51.100.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::None);
    }

    #[test]
    fn lookup_loop_is_neutral() {
        let r = resolver(&[
            ("a.example", "v=spf1 include:b.example -all"),
            ("b.example", "v=spf1 include:a.example -all"),
        ]);
        let raw = message("198.51.100.10", "bounce@a.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Neutral);
    }

    #[test]
    fn received_parser_extracts_bracketed_ip() {
        let ip = extract_source_ip(
            "from mail.example.com (mail.example.com [192.0.2.44]) by mx.example.net with ESMTPS",
        );
        assert_eq!(ip, Some("192.0.2.44".parse().expect("ip")));
    }
}
