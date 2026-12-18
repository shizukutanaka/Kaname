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
//! `ip4` / `ip6` / `a` / `mx` / `exists` / `ptr` / `include` / `all` / `redirect` と、
//! 基本マクロ・transformer の展開に限る。
//! `exp` 専用マクロなど未対応形式 (`%{...}`) を含むレコードは、それらが判定を
//! 左右し得る場合に限り `Neutral` を返す。すなわち「分からないものを
//! pass/fail と偽らない」ことを優先し、決定的に分かる場合だけシグナル化する。
//!
//! DNS 参照は DKIM と同じ [`crate::dkim_verify::DkimKeyResolver`] を使う。

use crate::dkim_verify::DkimKeyResolver;
use std::net::IpAddr;

/// SPF 評価で DNS lookup を起こす mechanism/modifier の上限 (RFC 7208 §4.6.4 の 10 回制限)。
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

struct MacroContext {
    sender: String,
    sender_local: String,
    sender_domain: String,
    ip: IpAddr,
    helo: Option<String>,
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
    let helo = extract_helo_domain(&received);
    let return_path_values = header_values(&raw, "return-path");
    let null_return_path = return_path_values
        .first()
        .is_some_and(|value| value.trim() == "<>");
    let return_path_missing = return_path_values.is_empty();
    let sender = return_path_values
        .into_iter()
        .find_map(|v| extract_mailbox(&v))
        .or_else(|| return_path_missing.then(|| fallback_return_path.and_then(extract_mailbox))?)
        .or_else(|| {
            if null_return_path {
                helo.as_ref().map(|domain| format!("postmaster@{domain}"))
            } else {
                None
            }
        })?;
    let (sender_local, sender_domain) = sender.split_once('@')?;
    let sender_local = sender_local.to_ascii_lowercase();
    let sender_domain = normalize_domain(sender_domain);
    if sender_local.is_empty() || sender_domain.is_empty() {
        return None;
    }
    let macro_context = MacroContext {
        sender,
        sender_local,
        sender_domain: sender_domain.clone(),
        ip: source_ip,
        helo,
    };
    let mut lookups = 0usize;
    let mut visited = Vec::new();
    let (status, detail) = evaluate_domain(
        resolver,
        source_ip,
        &sender_domain,
        &macro_context,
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
///
/// 送信者が制御できるのは EHLO/HELO で名乗った名前 (アドレスリテラルを
/// 含む) だけであり、接続元 IP は受信サーバが記録した部分からだけ拾う。
/// 優先順位:
///
/// 1. 括弧コメント内 (Postfix / Sendmail / Exchange / qmail が接続情報を
///    書く場所)。`helo=[...]` の値は EHLO の申告そのものなので除く。
///    例: `from [203.0.113.99] (unknown [198.51.100.7])` の接続元は後者。
/// 2. ホスト名の後に続くブラケット (Exim の rcvhost 形式
///    `from name [192.0.2.10]`)。受信サーバが記録した実接続元。
/// 3. `from` 直後のアドレスリテラルは EHLO の申告 (RFC 5321 の
///    Extended-Domain) であり接続元の記録ではない。ただし helo コメントを
///    併記する形式 (Exim / CommuniGate の `from [192.0.2.10] (helo=name)`)
///    ではサーバ側の接続記録なので、その場合に限り拾う。それ以外しか
///    記録が無い場合は、申告 IP で評価して偽の pass を作らないよう
///    判定不能として `None` を返す。
fn extract_source_ip(received: &str) -> Option<IpAddr> {
    let lower = received.to_ascii_lowercase();
    let from_len = lower.find(" by ").unwrap_or(received.len());
    let from_part = &received[..from_len];

    // 1. 括弧コメント内: `from host (host [192.0.2.10])` /
    //    `from host (192.0.2.10)`。コメント外の名前は送信者制御のため見ない。
    let mut rest = from_part;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(')') else {
            break;
        };
        let group = &after_open[..close];
        if let Some(ip) = bracket_ip_in(group) {
            return Some(ip);
        }
        let mut prev_token: Option<String> = None;
        for token in group.split_whitespace() {
            // `helo= [..]` と離れて書かれた申告値も拾わない。
            if prev_token.as_deref() != Some("helo=") {
                if let Some(ip) = parse_ip_token(token) {
                    return Some(ip);
                }
            }
            prev_token = Some(token.to_ascii_lowercase());
        }
        rest = &after_open[close + 1..];
    }

    // 2./3. コメント外のブラケット。
    let helo_comment = has_helo_comment(from_part);
    for (open, close) in bracket_spans_outside_parens(from_part) {
        let Some(ip) = parse_ip_token(&from_part[open + 1..close]) else {
            continue;
        };
        if is_helo_literal_position(from_part, open) && !helo_comment {
            continue;
        }
        return Some(ip);
    }
    None
}

/// 括弧グループ内のブラケット IP を探す。`helo=[...]` の申告値は除く。
fn bracket_ip_in(group: &str) -> Option<IpAddr> {
    let mut rest = group;
    while let Some(open) = rest.find('[') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(']') else {
            break;
        };
        let before = rest[..open].trim_end().to_ascii_lowercase();
        if !before.ends_with("helo=") {
            if let Some(ip) = parse_ip_token(&after_open[..close]) {
                return Some(ip);
            }
        }
        rest = &after_open[close + 1..];
    }
    None
}

/// 括弧の外にある `[...]` の (開始, 終了) バイト位置を出現順に返す。
fn bracket_spans_outside_parens(s: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut depth = 0usize;
    let mut open: Option<usize> = None;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '[' if depth == 0 => {
                if open.is_none() {
                    open = Some(idx);
                }
            }
            ']' if depth == 0 => {
                if let Some(start) = open.take() {
                    spans.push((start, idx));
                }
            }
            _ => {}
        }
    }
    spans
}

/// `from` 直後の最初のトークンが、バイト位置 `open` のアドレスリテラルか。
fn is_helo_literal_position(from_part: &str, open: usize) -> bool {
    let trimmed = from_part.trim_start();
    let Some(after_from) = trimmed
        .get(..4)
        .filter(|head| head.eq_ignore_ascii_case("from"))
        .and_then(|_| trimmed.get(4..))
    else {
        return false;
    };
    if !after_from.starts_with([' ', '\t']) {
        return false;
    }
    let base = from_part.len() - trimmed.len();
    base + 4 + (after_from.len() - after_from.trim_start().len()) == open
}

/// `(helo=...)` / `(HELO ...)` のように HELO 申告を併記するコメントがあるか。
fn has_helo_comment(from_part: &str) -> bool {
    let mut rest = from_part;
    while let Some(open) = rest.find('(') {
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find(')') else {
            break;
        };
        let group = after_open[..close].trim_start().to_ascii_lowercase();
        if group.starts_with("helo") {
            return true;
        }
        rest = &after_open[close + 1..];
    }
    false
}

fn parse_ip_token(token: &str) -> Option<IpAddr> {
    let cleaned =
        token.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';'));
    let cleaned = cleaned
        .strip_prefix("ipv6:")
        .or_else(|| cleaned.strip_prefix("IPv6:"))
        .unwrap_or(cleaned);
    cleaned.parse::<IpAddr>().ok()
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// ヘッダ値または envelope 文字列から mailbox 本体を取り出す。
fn extract_mailbox(value: &str) -> Option<String> {
    let value = value.trim();
    let inner = if let (Some(open), Some(close)) = (value.find('<'), value.rfind('>')) {
        if close > open {
            &value[open + 1..close]
        } else {
            value
        }
    } else {
        value
    };
    let token = inner
        .split_whitespace()
        .last()
        .unwrap_or(inner)
        .trim_matches(|c| matches!(c, '<' | '>' | ',' | ';' | '(' | ')'));
    let (local, domain) = token.split_once('@')?;
    if local.is_empty() || domain.is_empty() {
        return None;
    }
    Some(format!("{}@{}", local, domain).to_ascii_lowercase())
}

/// 最上位 Received の `from` 直後にある HELO/EHLO 名を取り出す。
fn extract_helo_domain(received: &str) -> Option<String> {
    let lower = received.to_ascii_lowercase();
    let start = lower.find("from ")? + 5;
    let token = received[start..].split_whitespace().next()?;
    let token = token.trim_matches(|c| matches!(c, '(' | ')' | '[' | ']' | ',' | ';'));
    if token.is_empty() || token.contains(['/', '@']) || token.parse::<IpAddr>().is_ok() {
        return None;
    }
    let domain = normalize_domain(token);
    (!domain.is_empty()).then_some(domain)
}

/// term を mechanism 名照合用に小文字化する。ただし `%{...}` のマクロ文字
/// だけは元のケースを保持する: RFC 7208 §7.3 では大文字マクロは「小文字と
/// 同じ展開の後に URL エスケープ」する意味を持ち、term 全体を小文字化すると
/// その区別が消えてエスケープ経路に到達できなくなる。それ以外の部分
/// (mechanism 名・ドメインリテラル・transformer の `R` 等) は従来どおり
/// 小文字化する。`%%` はリテラルの `%` であり、マクロ開始とはみなさない。
fn lowercase_term_preserving_macro_letters(term: &str) -> String {
    let bytes = term.as_bytes();
    let mut out = String::with_capacity(term.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'%' && bytes.get(pos + 1) == Some(&b'%') {
            out.push_str("%%");
            pos += 2;
            continue;
        }
        if bytes[pos] == b'%' && bytes.get(pos + 1) == Some(&b'{') {
            out.push_str("%{");
            pos += 2;
            if pos < bytes.len() {
                let ch_len = term[pos..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&term[pos..pos + ch_len]);
                pos += ch_len;
            }
            continue;
        }
        let ch_len = term[pos..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&term[pos..pos + ch_len].to_ascii_lowercase());
        pos += ch_len;
    }
    out
}

/// SPF マクロ (`%{...}`) を RFC 7208 §7.2/§7.3 に従って展開する。
/// `%{p}` は forward-confirmed な逆引き名のみに展開し、
/// `exp` 専用の c/r/t は未対応として呼び出し側で中立に倒す。
/// 展開結果はすべて domain-spec として DNS 照会に使われるため、末尾で
/// §7.3 の253文字切り詰めを適用する。
fn expand_macros(
    input: &str,
    context: &MacroContext,
    current_domain: &str,
    resolver: &dyn DkimKeyResolver,
) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] != b'%' {
            let next = input[pos..].find('%').map_or(input.len(), |i| pos + i);
            out.push_str(&input[pos..next]);
            pos = next;
            continue;
        }
        if bytes.get(pos + 1) == Some(&b'%') {
            out.push('%');
            pos += 2;
            continue;
        }
        if bytes.get(pos + 1) == Some(&b'_') {
            out.push(' ');
            pos += 2;
            continue;
        }
        if bytes.get(pos + 1) == Some(&b'-') {
            out.push_str("%20");
            pos += 2;
            continue;
        }
        if bytes.get(pos + 1) != Some(&b'{') {
            return Err(());
        }
        let Some(end_offset) = input[pos + 2..].find('}') else {
            return Err(());
        };
        let end = pos + 2 + end_offset;
        let spec = &input[pos + 2..end];
        let replacement = expand_macro_spec(spec, context, current_domain, resolver)?;
        out.push_str(&replacement);
        pos = end + 1;
    }
    Ok(truncate_expanded_domain(out))
}

/// RFC 7208 §7.3: マクロ展開の結果をドメイン名の照会に使う場合、展開後の
/// ドメイン名が253文字を超えたら、総長が253文字以下になるまで左側の
/// ラベルを (後続のドットごと) 順に取り除く。ラベルの途中では切らない。
/// 長さはバイト数で数える (ASCII のドメイン名では文字数と一致し、
/// DNS のオクテット上限に対しても安全側に倒れる)。ドットが無い単一
/// ラベルは §7.3 の手順では取り除けないため、そのまま返す。
fn truncate_expanded_domain(name: String) -> String {
    let mut name = name;
    while name.len() > 253 {
        let Some(dot) = name.find('.') else {
            break;
        };
        name.drain(..=dot);
    }
    name
}

fn expand_macro_spec(
    spec: &str,
    context: &MacroContext,
    current_domain: &str,
    resolver: &dyn DkimKeyResolver,
) -> Result<String, ()> {
    let Some(letter) = spec.as_bytes().first().copied() else {
        return Err(());
    };
    if !letter.is_ascii_alphabetic() {
        return Err(());
    }
    let uppercase = letter.is_ascii_uppercase();
    let lower = letter.to_ascii_lowercase();
    if matches!(lower, b'c' | b'r' | b't') {
        return Err(());
    }
    let raw = match lower {
        b's' => context.sender.clone(),
        b'l' => context.sender_local.clone(),
        b'o' => context.sender_domain.clone(),
        b'd' => current_domain.to_string(),
        b'i' => match context.ip {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => ipv6_spf_dot_format(ip),
        },
        b'v' => match context.ip {
            IpAddr::V4(_) => "in-addr".to_string(),
            IpAddr::V6(_) => "ip6".to_string(),
        },
        b'h' => context.helo.clone().ok_or(())?,
        b'p' => first_validated_ptr_domain(resolver, context.ip).ok_or(())?,
        _ => return Err(()),
    };

    let mut idx = 1usize;
    let digit_start = idx;
    while spec.as_bytes().get(idx).is_some_and(u8::is_ascii_digit) {
        idx += 1;
    }
    let digits = if digit_start == idx {
        None
    } else {
        // 桁指定は *DIGIT (RFC 7208 §7.1) で長さの上限が無い。usize に
        // 収まらない巨大な値はパート数以上であることが確実で、「全
        // パートを使う」と等価 (切り詰めはパート数で頭打ちになる)
        // ため、飽和させて読み、parse 失敗でマクロ全体をエラーには
        // しない。
        // 値 0 はエラーとする。RFC 7208 §7.3 は「DIGIT が指定された
        // 場合、その値は nonzero でなければならない (MUST)」と定め、
        // 全パートを使うのは桁指定が無い場合と指定がパート数を超える
        // 場合だけで、0 の展開は仕様に存在しない。参照実装でも
        // libspf2 はコンパイルエラー (SPF_E_BIG_SUBDOM)、James jspf は
        // PermError ("Digit transformer must be non-zero") と、意図的
        // にエラーを選んでいる。pyspf は検査を持たず、スライス式の
        // 副産物で先頭ドット付きの壊れた名前を返すだけなので倣わない
        // (詳細は zero_digit_transformer_is_an_error テスト)。
        let mut value: usize = 0;
        for byte in spec[digit_start..idx].bytes() {
            value = value
                .saturating_mul(10)
                .saturating_add(usize::from(byte - b'0'));
        }
        if value == 0 {
            return Err(());
        }
        Some(value)
    };
    let reverse = if spec.as_bytes().get(idx) == Some(&b'r') {
        idx += 1;
        true
    } else {
        false
    };
    let delimiters = if idx == spec.len() { "." } else { &spec[idx..] };
    if delimiters
        .bytes()
        .any(|b| !matches!(b, b'.' | b'-' | b'+' | b',' | b'/' | b'_' | b'='))
    {
        return Err(());
    }

    let mut parts: Vec<&str> = raw.split(|c| delimiters.contains(c)).collect();
    if reverse {
        parts.reverse();
    }
    if let Some(digits) = digits {
        if digits < parts.len() {
            parts = parts.split_off(parts.len() - digits);
        }
    }
    let expanded = parts.join(".");
    if uppercase {
        Ok(url_escape_macro(&expanded))
    } else {
        Ok(expanded)
    }
}

/// IPv6 の `%{i}` 用に 32 個のニブルをドット区切りで並べる。
fn ipv6_spf_dot_format(ip: std::net::Ipv6Addr) -> String {
    ip.octets()
        .iter()
        .flat_map(|octet| [octet >> 4, octet & 0x0f])
        .map(|nibble| {
            char::from_digit(u32::from(nibble), 16)
                .unwrap_or('0')
                .to_string()
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn url_escape_macro(value: &str) -> String {
    let mut escaped = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            escaped.push(char::from(byte));
        } else {
            escaped.push_str(&format!("%{byte:02X}"));
        }
    }
    escaped
}

// ============================================================================
// SPF 評価
// ============================================================================

fn evaluate_domain(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    macro_context: &MacroContext,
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
    if depth > 0 && !consume_lookup(lookups) {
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
        .filter(|r| {
            r.trim_start()
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("v=spf1"))
        })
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
            macro_context,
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

/// term が modifier (name "=" value) かどうかを RFC 7208 の文法で判定する。
///
/// modifier の name は ALPHA で始まり、ALPHA / DIGIT / "-" / "_" / "." の
/// みで構成される (§5 の redirection / explanation、§6 の
/// unknown-modifier)。mechanism term で '=' が現れるのは domain-spec 内の
/// マクロの区切り文字としてのみで、その場合は ':' や "%{" が先行する
/// ため、最初の '=' より前が name の形になることはない。qualifier 付きの
/// term は directive であり modifier ではない。
fn is_modifier_term(term: &str) -> bool {
    if term.starts_with(['+', '-', '~', '?']) {
        return false;
    }
    let Some(eq) = term.find('=') else {
        return false;
    };
    let name = &term[..eq];
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[allow(clippy::too_many_arguments)]
fn evaluate_record(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    macro_context: &MacroContext,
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
        // マクロ文字のケース (RFC 7208 §7.3 の URL エスケープ指定) を
        // 消さない形で小文字化する。通常の to_ascii_lowercase では
        // `%{S}` が `%{s}` になり、大文字マクロの展開ができなくなる。
        let lower = lowercase_term_preserving_macro_letters(term);
        if let Some(target) = lower.strip_prefix("redirect=") {
            redirect = Some(target.to_string());
            continue;
        }
        // exp= や未知の modifier は評価結果を変えないため読み飛ばす。
        // ただし '=' を含む term が全て modifier ではない。mechanism の
        // domain-spec 内では '=' は正規のマクロ区切り文字 (RFC 7208
        // §7.1) であり、`exists:%{l=}...` のような term を modifier と
        // 誤判定して読み飛ばすと、一致するはずの mechanism が評価され
        // ずに後続の -all で誤 fail になる。modifier は文法上
        // name "=" value の形で、'=' は name の直後にだけ来る。
        if is_modifier_term(&lower) {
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
            if target.is_empty() {
                return (
                    SpfVerificationStatus::Neutral,
                    format!("{domain} の include target が空です"),
                );
            }
            let Ok(expanded_target) = expand_macros(target, macro_context, domain, resolver) else {
                return (
                    SpfVerificationStatus::Neutral,
                    format!("{domain} の include target `{target}` は未対応のマクロ形式です"),
                );
            };
            let (child, _) = evaluate_domain(
                resolver,
                ip,
                &expanded_target,
                macro_context,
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

        if mechanism == "a" || mechanism.starts_with("a:") || mechanism.starts_with("a/") {
            match evaluate_a_mechanism(resolver, ip, domain, macro_context, mechanism, lookups) {
                MechanismOutcome::Match => {
                    return (
                        status_for_qualifier(qualifier),
                        format!("{domain} の `{term}` に一致しました"),
                    );
                }
                MechanismOutcome::NoMatch => continue,
                MechanismOutcome::Unknown(detail) => {
                    return (SpfVerificationStatus::Neutral, detail);
                }
            }
        }
        if mechanism == "mx" || mechanism.starts_with("mx:") || mechanism.starts_with("mx/") {
            match evaluate_mx_mechanism(resolver, ip, domain, macro_context, mechanism, lookups) {
                MechanismOutcome::Match => {
                    return (
                        status_for_qualifier(qualifier),
                        format!("{domain} の `{term}` に一致しました"),
                    );
                }
                MechanismOutcome::NoMatch => continue,
                MechanismOutcome::Unknown(detail) => {
                    return (SpfVerificationStatus::Neutral, detail);
                }
            }
        }

        if let Some(target) = mechanism.strip_prefix("exists:") {
            match evaluate_exists_mechanism(resolver, domain, macro_context, target, lookups) {
                MechanismOutcome::Match => {
                    return (
                        status_for_qualifier(qualifier),
                        format!("{domain} の `{term}` に一致しました"),
                    );
                }
                MechanismOutcome::NoMatch => continue,
                MechanismOutcome::Unknown(detail) => {
                    return (SpfVerificationStatus::Neutral, detail);
                }
            }
        }

        if mechanism == "ptr" || mechanism.starts_with("ptr:") {
            match evaluate_ptr_mechanism(resolver, ip, domain, macro_context, mechanism, lookups) {
                MechanismOutcome::Match => {
                    return (
                        status_for_qualifier(qualifier),
                        format!("{domain} の `{term}` に一致しました"),
                    );
                }
                MechanismOutcome::NoMatch => continue,
                MechanismOutcome::Unknown(detail) => {
                    return (SpfVerificationStatus::Neutral, detail);
                }
            }
        }

        // 未対応形式のマクロや未知 mechanism は一致するかもしれず、一致すれば
        // 後続 mechanism は評価されない。したがって後続の -all を確定結果に
        // 使わず、この時点で中立に倒す (先に確定した supported match は有効)。
        return (
            SpfVerificationStatus::Neutral,
            format!("{domain} の SPF レコードに未対応 mechanism `{term}` を含みます"),
        );
    }

    if let Some(target) = redirect {
        if target.is_empty() {
            return (
                SpfVerificationStatus::Neutral,
                format!("{domain} の redirect が空です"),
            );
        }
        let Ok(expanded_target) = expand_macros(&target, macro_context, domain, resolver) else {
            return (
                SpfVerificationStatus::Neutral,
                format!("{domain} の redirect が未対応のマクロ形式です"),
            );
        };
        return evaluate_domain(
            resolver,
            ip,
            &expanded_target,
            macro_context,
            depth + 1,
            lookups,
            visited,
        );
    }
    (
        SpfVerificationStatus::Neutral,
        format!("{domain} の SPF レコードは明示的な判定を返しませんでした"),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MechanismOutcome {
    Match,
    NoMatch,
    Unknown(String),
}

/// SPF の `a` mechanism を評価する。対象ホストの A/AAAA のいずれかが
/// 接続元 IP と一致すれば一致。CIDR があれば network 側として比較する。
fn evaluate_a_mechanism(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    macro_context: &MacroContext,
    mechanism: &str,
    lookups: &mut usize,
) -> MechanismOutcome {
    let Some((target, v4_prefix, v6_prefix)) = parse_host_mechanism(mechanism, "a", domain) else {
        return MechanismOutcome::Unknown(format!(
            "{domain} の SPF a mechanism `{mechanism}` が不正です"
        ));
    };
    let Ok(target) = expand_macros(&target, macro_context, domain, resolver) else {
        return MechanismOutcome::Unknown(format!(
            "{domain} の SPF a mechanism `{mechanism}` は未対応のマクロ形式です"
        ));
    };
    if !consume_lookup(lookups) {
        return MechanismOutcome::Unknown("SPF DNS lookup 上限 (10) を超えました".to_string());
    }
    lookup_address_match(resolver, ip, domain, &target, v4_prefix, v6_prefix)
}

/// SPF の `mx` mechanism を評価する。MX exchange の A/AAAA を辿り、
/// 接続元 IP と一致するものがあれば一致。exchange は最大 10 件まで見る。
fn evaluate_mx_mechanism(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    macro_context: &MacroContext,
    mechanism: &str,
    lookups: &mut usize,
) -> MechanismOutcome {
    let Some((target, v4_prefix, v6_prefix)) = parse_host_mechanism(mechanism, "mx", domain) else {
        return MechanismOutcome::Unknown(format!(
            "{domain} の SPF mx mechanism `{mechanism}` が不正です"
        ));
    };
    let Ok(target) = expand_macros(&target, macro_context, domain, resolver) else {
        return MechanismOutcome::Unknown(format!(
            "{domain} の SPF mx mechanism `{mechanism}` は未対応のマクロ形式です"
        ));
    };
    if !consume_lookup(lookups) {
        return MechanismOutcome::Unknown("SPF DNS lookup 上限 (10) を超えました".to_string());
    }
    let exchanges = match resolver.lookup_mx(&target) {
        Ok(exchanges) => exchanges,
        Err(crate::dkim_verify::DkimResolveError::NotFound) => return MechanismOutcome::NoMatch,
        Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
            return MechanismOutcome::Unknown(format!(
                "{domain} の MX 参照に失敗しました: {detail}"
            ));
        }
    };
    let mut unknown = None;
    for exchange in exchanges.iter().take(10) {
        let exchange = normalize_domain(exchange);
        if exchange.is_empty() {
            continue;
        }
        match lookup_address_match(resolver, ip, domain, &exchange, v4_prefix, v6_prefix) {
            MechanismOutcome::Match => return MechanismOutcome::Match,
            MechanismOutcome::NoMatch => {}
            MechanismOutcome::Unknown(detail) => unknown = Some(detail),
        }
    }
    unknown.map_or(MechanismOutcome::NoMatch, MechanismOutcome::Unknown)
}

/// SPF の `exists` mechanism を評価する。展開後の名前に A レコードが
/// 1 件でもあれば一致し、内容は比較しない。
fn evaluate_exists_mechanism(
    resolver: &dyn DkimKeyResolver,
    domain: &str,
    macro_context: &MacroContext,
    target: &str,
    lookups: &mut usize,
) -> MechanismOutcome {
    if target.is_empty() {
        return MechanismOutcome::Unknown(format!("{domain} の SPF exists mechanism が空です"));
    }
    let Ok(target) = expand_macros(target, macro_context, domain, resolver) else {
        return MechanismOutcome::Unknown(format!(
            "{domain} の SPF exists mechanism `{target}` は未対応のマクロ形式です"
        ));
    };
    if !consume_lookup(lookups) {
        return MechanismOutcome::Unknown("SPF DNS lookup 上限 (10) を超えました".to_string());
    }
    match resolver.lookup_a(&normalize_domain(&target)) {
        Ok(addresses) if !addresses.is_empty() => MechanismOutcome::Match,
        Ok(_) | Err(crate::dkim_verify::DkimResolveError::NotFound) => MechanismOutcome::NoMatch,
        Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
            MechanismOutcome::Unknown(format!("{domain} の exists 参照に失敗しました: {detail}"))
        }
    }
}

/// `%{p}` 用に、forward-confirmed な逆引き名を1つ返す。
fn first_validated_ptr_domain(resolver: &dyn DkimKeyResolver, ip: IpAddr) -> Option<String> {
    let names = resolver.lookup_ptr(&reverse_dns_name(ip)).ok()?;
    for name in names.iter().take(10) {
        let name = normalize_domain(name);
        if name.is_empty() {
            continue;
        }
        let confirmed = match ip {
            IpAddr::V4(connecting) => resolver
                .lookup_a(&name)
                .map(|addresses| addresses.contains(&connecting))
                .unwrap_or(false),
            IpAddr::V6(connecting) => resolver
                .lookup_aaaa(&name)
                .map(|addresses| addresses.contains(&connecting))
                .unwrap_or(false),
        };
        if confirmed {
            return Some(name);
        }
    }
    None
}

/// SPF の `ptr` mechanism を評価する。逆引き名そのものではなく、
/// forward-confirmed (PTR → A/AAAA が接続元 IP に戻る) 名前だけを使う。
fn evaluate_ptr_mechanism(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    macro_context: &MacroContext,
    mechanism: &str,
    lookups: &mut usize,
) -> MechanismOutcome {
    let target = if mechanism == "ptr" {
        domain.to_string()
    } else {
        mechanism
            .strip_prefix("ptr:")
            .map(str::to_string)
            .unwrap_or_default()
    };
    if target.is_empty() {
        return MechanismOutcome::Unknown(format!("{domain} の SPF ptr mechanism が不正です"));
    }
    let Ok(target) = expand_macros(&target, macro_context, domain, resolver) else {
        return MechanismOutcome::Unknown(format!(
            "{domain} の SPF ptr mechanism `{mechanism}` は未対応のマクロ形式です"
        ));
    };
    let target = normalize_domain(&target);
    if target.is_empty() {
        return MechanismOutcome::Unknown(format!("{domain} の SPF ptr target が空です"));
    }
    if !consume_lookup(lookups) {
        return MechanismOutcome::Unknown("SPF DNS lookup 上限 (10) を超えました".to_string());
    }
    let reverse_name = reverse_dns_name(ip);
    let ptr_names = match resolver.lookup_ptr(&reverse_name) {
        Ok(names) => names,
        Err(crate::dkim_verify::DkimResolveError::NotFound) => return MechanismOutcome::NoMatch,
        Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
            return MechanismOutcome::Unknown(format!(
                "{domain} の PTR 参照に失敗しました: {detail}"
            ));
        }
    };

    let mut resolution_error = None;
    for ptr_name in ptr_names.iter().take(10) {
        let ptr_name = normalize_domain(ptr_name);
        if ptr_name.is_empty() {
            continue;
        }
        let forward_matches = match ip {
            IpAddr::V4(connecting) => match resolver.lookup_a(&ptr_name) {
                Ok(addresses) => addresses.contains(&connecting),
                Err(crate::dkim_verify::DkimResolveError::NotFound) => false,
                Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
                    resolution_error = Some(detail);
                    continue;
                }
            },
            IpAddr::V6(connecting) => match resolver.lookup_aaaa(&ptr_name) {
                Ok(addresses) => addresses.contains(&connecting),
                Err(crate::dkim_verify::DkimResolveError::NotFound) => false,
                Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
                    resolution_error = Some(detail);
                    continue;
                }
            },
        };
        if forward_matches && domain_or_subdomain_matches(&ptr_name, &target) {
            return MechanismOutcome::Match;
        }
    }
    if let Some(detail) = resolution_error {
        MechanismOutcome::Unknown(format!(
            "{domain} の PTR forward 確認に失敗しました: {detail}"
        ))
    } else if ptr_names.len() > 10 {
        MechanismOutcome::Unknown(format!(
            "{domain} の PTR 候補が多すぎるため全件を確認できません"
        ))
    } else {
        MechanismOutcome::NoMatch
    }
}

fn domain_or_subdomain_matches(host: &str, domain: &str) -> bool {
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

fn reverse_dns_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!(
            "{}.{}.{}.{}.in-addr.arpa",
            ip.octets()[3],
            ip.octets()[2],
            ip.octets()[1],
            ip.octets()[0]
        ),
        IpAddr::V6(ip) => {
            let nibbles = ip
                .octets()
                .iter()
                .rev()
                .flat_map(|octet| [octet & 0x0f, octet >> 4])
                .map(|nibble| {
                    char::from_digit(u32::from(nibble), 16)
                        .unwrap_or('0')
                        .to_string()
                })
                .collect::<Vec<_>>()
                .join(".");
            format!("{nibbles}.ip6.arpa")
        }
    }
}

/// `a[:domain][/v4cidr[//v6cidr]]` / `mx[:domain][/v4cidr[//v6cidr]]` を分解する。
fn parse_host_mechanism(
    mechanism: &str,
    kind: &str,
    default_domain: &str,
) -> Option<(String, Option<u32>, Option<u32>)> {
    let rest = if mechanism == kind {
        ""
    } else if let Some(rest) = mechanism
        .strip_prefix(kind)
        .and_then(|r| r.strip_prefix(':'))
    {
        rest
    } else if let Some(rest) = mechanism
        .strip_prefix(kind)
        .and_then(|r| r.strip_prefix('/'))
    {
        // `a/24` は target 省略 + CIDR。
        rest
    } else {
        return None;
    };

    let (host, cidr) = if mechanism.starts_with(&format!("{kind}/")) {
        // strip_prefix('/') 済みの rest は cidr 本体。
        ("", Some(rest))
    } else {
        split_domain_spec_cidr(rest)
    };
    let host = if host.is_empty() {
        default_domain.to_string()
    } else {
        normalize_domain(host)
    };
    if host.is_empty() {
        return None;
    }

    let (v4_cidr, v6_cidr) = match cidr {
        None => (None, None),
        Some(cidr) => {
            if let Some(v6_only) = cidr.strip_prefix('/') {
                (None, Some(v6_only))
            } else if let Some((v4, v6)) = cidr.split_once("//") {
                (Some(v4), Some(v6))
            } else {
                (Some(cidr), None)
            }
        }
    };
    let parse_cidr = |value: Option<&str>, max: u32| -> Option<Option<u32>> {
        match value {
            None => Some(None),
            Some("") => None,
            Some(value) => parse_cidr_length(value, max).map(Some),
        }
    };
    let v4_prefix = parse_cidr(v4_cidr, 32)?;
    let v6_prefix = parse_cidr(v6_cidr, 128)?;
    Some((host, v4_prefix, v6_prefix))
}

/// domain-spec と dual-cidr-length の境界になる '/' を探して分割する。
/// マクロ (`%{...}`) の内側の '/' は RFC 7208 §7.1 の区切り文字であり
/// CIDR の区切りではないため、括弧内は読み飛ばす。素朴に最初の '/' で
/// 割ると `a:%{l/}.example.net` のような正当なレコードで host が
/// `%{l` に切断され、mechanism が評価不能 (中立) になる。`%%` は
/// リテラルの '%' でマクロ開始ではない (expand_macros と同じ解釈)。
/// 閉じ括弧の無いマクロは展開時にエラーになるため、残り全体を
/// domain-spec として返す。
fn split_domain_spec_cidr(rest: &str) -> (&str, Option<&str>) {
    let bytes = rest.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'%' && bytes.get(pos + 1) == Some(&b'%') {
            pos += 2;
            continue;
        }
        if bytes[pos] == b'%' && bytes.get(pos + 1) == Some(&b'{') {
            match rest[pos + 2..].find('}') {
                Some(offset) => pos += 2 + offset + 1,
                None => break,
            }
            continue;
        }
        if bytes[pos] == b'/' {
            return (&rest[..pos], Some(&rest[pos + 1..]));
        }
        pos += 1;
    }
    (rest, None)
}

fn consume_lookup(lookups: &mut usize) -> bool {
    if *lookups >= MAX_DNS_LOOKUPS {
        return false;
    }
    *lookups += 1;
    true
}

fn lookup_address_match(
    resolver: &dyn DkimKeyResolver,
    ip: IpAddr,
    domain: &str,
    host: &str,
    v4_prefix: Option<u32>,
    v6_prefix: Option<u32>,
) -> MechanismOutcome {
    match ip {
        IpAddr::V4(connecting) => match resolver.lookup_a(host) {
            Ok(addresses) => {
                if addresses.iter().any(|address| {
                    ipv4_matches_prefix(connecting, *address, v4_prefix.unwrap_or(32))
                }) {
                    MechanismOutcome::Match
                } else {
                    MechanismOutcome::NoMatch
                }
            }
            Err(crate::dkim_verify::DkimResolveError::NotFound) => MechanismOutcome::NoMatch,
            Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
                MechanismOutcome::Unknown(format!("{domain} の A 参照に失敗しました: {detail}"))
            }
        },
        IpAddr::V6(connecting) => match resolver.lookup_aaaa(host) {
            Ok(addresses) => {
                if addresses.iter().any(|address| {
                    ipv6_matches_prefix(connecting, *address, v6_prefix.unwrap_or(128))
                }) {
                    MechanismOutcome::Match
                } else {
                    MechanismOutcome::NoMatch
                }
            }
            Err(crate::dkim_verify::DkimResolveError::NotFound) => MechanismOutcome::NoMatch,
            Err(crate::dkim_verify::DkimResolveError::Temporary(detail)) => {
                MechanismOutcome::Unknown(format!("{domain} の AAAA 参照に失敗しました: {detail}"))
            }
        },
    }
}

fn ipv4_matches_prefix(ip: std::net::Ipv4Addr, network: std::net::Ipv4Addr, prefix: u32) -> bool {
    if prefix > 32 {
        return false;
    }
    let shift = 32 - prefix;
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX.checked_shl(shift).unwrap_or(0)
    };
    (u32::from(ip) & mask) == (u32::from(network) & mask)
}

fn ipv6_matches_prefix(ip: std::net::Ipv6Addr, network: std::net::Ipv6Addr, prefix: u32) -> bool {
    if prefix > 128 {
        return false;
    }
    let shift = 128 - prefix;
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX.checked_shl(shift).unwrap_or(0)
    };
    (u128::from(ip) & mask) == (u128::from(network) & mask)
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

/// RFC 7208 の ip4-cidr-length / ip6-cidr-length / dual-cidr-length は
/// DIGIT のみ (符号不可)。Rust の parse は先行 '+' を黙って受理してしまう
/// ため、数字だけの値か先に確認する (DKIM の l=/t=/x= と同じ型の欠陥)。
fn parse_cidr_length(value: &str, max: u32) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<u32>().ok().filter(|prefix| *prefix <= max)
}

fn ip4_matches(ip: IpAddr, network: &str) -> Option<bool> {
    let (addr, prefix) = parse_network(network, 32)?;
    let network: std::net::Ipv4Addr = addr.parse().ok()?;
    let prefix = parse_cidr_length(&prefix, 32)?;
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
    let prefix = parse_cidr_length(&prefix, 128)?;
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
        a: HashMap<String, Vec<std::net::Ipv4Addr>>,
        aaaa: HashMap<String, Vec<std::net::Ipv6Addr>>,
        mx: HashMap<String, Vec<String>>,
        ptr: HashMap<String, Vec<String>>,
    }

    impl DkimKeyResolver for MockResolver {
        fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            self.txt
                .get(&normalize_domain(name))
                .cloned()
                .ok_or(DkimResolveError::NotFound)
        }

        fn lookup_a(&self, name: &str) -> Result<Vec<std::net::Ipv4Addr>, DkimResolveError> {
            self.a
                .get(&normalize_domain(name))
                .cloned()
                .ok_or(DkimResolveError::NotFound)
        }

        fn lookup_aaaa(&self, name: &str) -> Result<Vec<std::net::Ipv6Addr>, DkimResolveError> {
            self.aaaa
                .get(&normalize_domain(name))
                .cloned()
                .ok_or(DkimResolveError::NotFound)
        }

        fn lookup_mx(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            self.mx
                .get(&normalize_domain(name))
                .cloned()
                .ok_or(DkimResolveError::NotFound)
        }

        fn lookup_ptr(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            self.ptr
                .get(&normalize_domain(name))
                .cloned()
                .ok_or(DkimResolveError::NotFound)
        }
    }

    fn resolver(records: &[(&str, &str)]) -> MockResolver {
        MockResolver {
            txt: records
                .iter()
                .map(|(name, value)| (normalize_domain(name), vec![(*value).to_string()]))
                .collect(),
            a: HashMap::new(),
            aaaa: HashMap::new(),
            mx: HashMap::new(),
            ptr: HashMap::new(),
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
    fn direct_ip4_signed_cidr_is_neutral() {
        let r = resolver(&[("sender.example", "v=spf1 ip4:192.0.2.0/+24 -all")]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Neutral);
    }

    #[test]
    fn direct_ip6_signed_cidr_is_neutral() {
        let r = resolver(&[("sender.example", "v=spf1 ip6:2001:db8::/+64 -all")]);
        let raw = message("2001:db8::10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Neutral);
    }

    #[test]
    fn a_mechanism_signed_cidr_is_neutral() {
        let mut r = resolver(&[("sender.example", "v=spf1 a/+24 -all")]);
        r.a.insert(
            "sender.example".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Neutral);
    }

    #[test]
    fn mx_mechanism_signed_cidr_is_neutral() {
        let mut r = resolver(&[("sender.example", "v=spf1 mx/+24 -all")]);
        r.mx.insert(
            "sender.example".to_string(),
            vec!["mail.sender.example".to_string()],
        );
        r.a.insert(
            "mail.sender.example".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Neutral);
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
        // 未知 mechanism が一致するかもしれないため、未対応だからといって後続の -all で
        // 確定 fail にしてはいけない。
        let r = resolver(&[("sender.example", "v=spf1 foo -all")]);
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
    fn a_mechanism_passes_when_domain_a_matches() {
        let mut r = resolver(&[("sender.example", "v=spf1 a -all")]);
        r.a.insert(
            "sender.example".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn a_mechanism_nonmatch_reaches_fail() {
        let mut r = resolver(&[("sender.example", "v=spf1 a -all")]);
        r.a.insert(
            "sender.example".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("198.51.100.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn a_mechanism_honors_v4_cidr() {
        let mut r = resolver(&[("sender.example", "v=spf1 a/24 -all")]);
        r.a.insert(
            "sender.example".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.99", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn a_mechanism_honors_ipv6_only_cidr() {
        let mut r = resolver(&[("sender.example", "v=spf1 a//64 -all")]);
        r.aaaa.insert(
            "sender.example".to_string(),
            vec!["2001:db8::1".parse().expect("ip")],
        );
        let raw = message("2001:db8::99", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn mx_mechanism_passes_through_exchange_a_record() {
        let mut r = resolver(&[("sender.example", "v=spf1 mx -all")]);
        r.mx.insert(
            "sender.example".to_string(),
            vec!["mail.sender.example".to_string()],
        );
        r.a.insert(
            "mail.sender.example".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn mx_mechanism_nonmatch_reaches_fail() {
        let mut r = resolver(&[("sender.example", "v=spf1 mx -all")]);
        r.mx.insert(
            "sender.example".to_string(),
            vec!["mail.sender.example".to_string()],
        );
        r.a.insert(
            "mail.sender.example".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("198.51.100.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn ptr_mechanism_passes_only_after_forward_confirmation() {
        let mut r = resolver(&[("sender.example", "v=spf1 ptr -all")]);
        r.ptr.insert(
            "10.2.0.192.in-addr.arpa".to_string(),
            vec!["host.sender.example".to_string()],
        );
        r.a.insert(
            "host.sender.example".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn ptr_mechanism_rejects_unvalidated_reverse_name() {
        let mut r = resolver(&[("sender.example", "v=spf1 ptr -all")]);
        r.ptr.insert(
            "10.2.0.192.in-addr.arpa".to_string(),
            vec!["host.sender.example".to_string()],
        );
        r.a.insert(
            "host.sender.example".to_string(),
            vec!["198.51.100.10".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn exists_mechanism_expands_ip_macro() {
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{i}._spf.example.net -all")]);
        r.a.insert(
            "192.0.2.10._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn exists_mechanism_expands_reversed_ip_macro() {
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{ir}.%{v}._spf.example.net -all",
        )]);
        r.a.insert(
            "10.2.0.192.in-addr._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn expand_macros_escapes_only_for_uppercase_letters() {
        // RFC 7208 §7.3: 大文字マクロは小文字と同じ展開の後に URL エスケープ
        // する。エスケープ対象は RFC 3986 の unreserved 集合に無い文字。
        let context = MacroContext {
            sender: "user+tag@sender.example".to_string(),
            sender_local: "user+tag".to_string(),
            sender_domain: "sender.example".to_string(),
            ip: "192.0.2.10".parse().expect("ip"),
            helo: None,
        };
        let r = resolver(&[]);
        assert_eq!(
            expand_macros("%{S}", &context, "sender.example", &r).expect("展開できる"),
            "user%2Btag%40sender.example"
        );
        assert_eq!(
            expand_macros("%{s}", &context, "sender.example", &r).expect("展開できる"),
            "user+tag@sender.example"
        );
        // unreserved 文字 (英数字と -._~) は大文字マクロでもエスケープしない。
        assert_eq!(
            expand_macros("%{D}", &context, "sender.example", &r).expect("展開できる"),
            "sender.example"
        );
    }

    #[test]
    fn uppercase_local_macro_is_url_escaped_in_exists() {
        // 公開側は %{L} のエスケープ済み名前で A レコードを置く。term の
        // 小文字化でマクロ文字まで小文字になると、エスケープされない名前を
        // 引いて正当な送信者を fail にしてしまう。
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{L}._spf.example.net -all")]);
        r.a.insert(
            "user%2btag._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "user+tag@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn uppercase_sender_macro_is_url_escaped_in_exists() {
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{S}.example.net -all")]);
        r.a.insert(
            "user%2btag%40sender.example.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "user+tag@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn lowercase_local_macro_is_not_escaped_in_exists() {
        // 小文字マクロはエスケープしない (対照: 大文字だけが対象)。
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{l}._spf.example.net -all")]);
        r.a.insert(
            "user+tag._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "user+tag@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn modifier_term_classification_follows_rfc_grammar() {
        // modifier は name "=" value の形 (RFC 7208 §5・§6)。name は
        // ALPHA で始まり ALPHA / DIGIT / "-" / "_" / "." のみ。
        assert!(is_modifier_term("exp=why.example.net"));
        assert!(is_modifier_term("foo.bar_1-baz=qux"));
        // modifier の value 側にマクロ区切り '=' があっても modifier。
        assert!(is_modifier_term("foo=%{l=}"));
        // mechanism の domain-spec 内のマクロ区切り '=' は modifier ではない。
        assert!(!is_modifier_term("exists:%{l=}._spf.example.net"));
        assert!(!is_modifier_term("a:%{l=}.mail.example.net"));
        // qualifier 付きは directive であり modifier ではない。
        assert!(!is_modifier_term("-exists:%{l=}._spf.example.net"));
        assert!(!is_modifier_term("ip4:192.0.2.0/24"));
        assert!(!is_modifier_term("all"));
    }

    #[test]
    fn exists_with_equals_delimiter_macro_matches() {
        // '=' は RFC 7208 §7.1 の正規のマクロ区切り文字。区切り '=' を
        // 含む無修飾 mechanism term を modifier と誤判定して読み飛ばすと、
        // 一致するはずの exists が評価されず -all で誤 fail になる。
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{l=}._spf.example.net -all",
        )]);
        r.a.insert(
            "bounce._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn exists_with_equals_delimiter_splits_local_part() {
        // 区切り '=' が実際にローカル部を分割するケース (BATV 等)。
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{l=}._spf.example.net -all",
        )]);
        r.a.insert(
            "foo.bar._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "foo=bar@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn equals_delimiter_macro_in_a_mechanism_matches() {
        // exists 以外の mechanism の domain-spec でも同型 (':' の後に
        // マクロ区切り '=' が来る形は全て modifier ではない)。
        let mut r = resolver(&[("sender.example", "v=spf1 a:%{l=}.mail.example.net -all")]);
        r.a.insert(
            "bounce.mail.example.net".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn exists_with_equals_delimiter_no_match_fails() {
        // 評価したうえで一致しない場合は、読み飛ばしではなく通常の
        // 不一致として後続の -all で fail になる (中立にはならない)。
        let r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{l=}._spf.example.net -all",
        )]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn unknown_modifier_is_still_ignored() {
        // 未知 modifier の読み飛ばし (寛容さ) は維持する。value 側に
        // マクロ区切り '=' を含む modifier も、最初の '=' の前が
        // name の形であれば modifier として読み飛ばす。
        let r = resolver(&[("sender.example", "v=spf1 foo=%{l=} ip4:192.0.2.0/24 -all")]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn uppercase_macro_is_escaped_in_include_target() {
        let r = resolver(&[
            (
                "sender.example",
                "v=spf1 include:%{L}._spf.example.net -all",
            ),
            ("user%2Btag._spf.example.net", "v=spf1 ip4:192.0.2.10 -all"),
        ]);
        let raw = message("192.0.2.10", "user+tag@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn uppercase_macro_is_escaped_in_redirect_target() {
        let r = resolver(&[
            ("sender.example", "v=spf1 redirect=%{L}._spf.example.net"),
            ("user%2Btag._spf.example.net", "v=spf1 ip4:192.0.2.10 -all"),
        ]);
        let raw = message("192.0.2.10", "user+tag@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn uppercase_mechanism_name_still_matches() {
        // mechanism 名の大文字小文字は区別しない (従来どおり)。マクロ文字の
        // 大文字だけがエスケープの意味を持つ。
        let mut r = resolver(&[("sender.example", "v=spf1 EXISTS:%{L}._spf.example.net -all")]);
        r.a.insert(
            "user%2btag._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "user+tag@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn redirect_expands_domain_digit_macro() {
        let r = resolver(&[
            ("mail.sender.example", "v=spf1 redirect=%{d2}"),
            ("sender.example", "v=spf1 ip4:192.0.2.10 -all"),
        ]);
        let raw = message("192.0.2.10", "bounce@mail.sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn null_return_path_uses_helo_identity() {
        let r = resolver(&[("mail.sender.example", "v=spf1 ip4:192.0.2.10 -all")]);
        let raw = "Return-Path: <>\r\nReceived: from mail.sender.example (mail.sender.example [192.0.2.10]) by mx.recipient.example\r\nFrom: Sender <sender@sender.example>\r\n\r\nbody\r\n";
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
        assert_eq!(result.sender_domain, "mail.sender.example");
    }

    #[test]
    fn p_macro_uses_forward_confirmed_ptr_name() {
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{p}.example.net -all")]);
        r.ptr.insert(
            "10.2.0.192.in-addr.arpa".to_string(),
            vec!["host.sender.example".to_string()],
        );
        r.a.insert(
            "host.sender.example".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        r.a.insert(
            "host.sender.example.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn unsupported_macro_transform_prevents_false_fail() {
        let r = resolver(&[("sender.example", "v=spf1 exists:%{c}.example.net -all")]);
        let raw = message("198.51.100.10", "bounce@sender.example");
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

    #[test]
    fn received_parser_prefers_comment_ip_over_helo_address_literal() {
        // EHLO でアドレスリテラルを名乗った場合、Postfix は
        // `from [申告IP] (unknown [実IP])` と記録する。`from` 直後の
        // リテラルは送信者の申告であり、接続元はコメント内の実 IP。
        let ip = extract_source_ip(
            "from [203.0.113.99] (unknown [198.51.100.7]) by mx.example.net with ESMTP",
        );
        assert_eq!(ip, Some("198.51.100.7".parse().expect("ip")));
    }

    #[test]
    fn received_parser_prefers_comment_ipv6_over_helo_literal() {
        let ip = extract_source_ip(
            "from [IPv6:2001:db8::99] (unknown [IPv6:2001:db8::7]) by mx.example.net",
        );
        assert_eq!(ip, Some("2001:db8::7".parse().expect("ip")));
    }

    #[test]
    fn received_parser_ignores_helo_equals_literal_in_comment() {
        // コメント内の `helo=[...]` は EHLO の申告値であり接続元ではない。
        let ip = extract_source_ip(
            "from mail.example.com (helo=[203.0.113.99]) (unknown [198.51.100.7]) by mx.example.net",
        );
        assert_eq!(ip, Some("198.51.100.7".parse().expect("ip")));
    }

    #[test]
    fn received_parser_rejects_lone_helo_literal_without_comment() {
        // EHLO リテラルの申告しか記録されていない Received からは
        // 接続元を決められない。申告 IP で評価すると偽の pass を作るため
        // 判定不能 (None) に倒す。
        let ip = extract_source_ip("from [203.0.113.99] by mx.example.net with ESMTP");
        assert_eq!(ip, None);
    }

    #[test]
    fn helo_address_literal_cannot_forge_spf_pass() {
        // 攻撃者は 198.51.100.7 から接続し、EHLO で sender.example の
        // 正規サーバ 203.0.113.99 を名乗る。SPF は実接続元で評価され
        // なければならないため結果は Fail になる。
        let r = resolver(&[("sender.example", "v=spf1 ip4:203.0.113.99 -all")]);
        let raw = "Return-Path: <bounce@sender.example>\r\nReceived: from [203.0.113.99] (unknown [198.51.100.7]) by mx.recipient.example\r\nFrom: Sender <sender@sender.example>\r\n\r\nbody\r\n";
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(
            result.source_ip,
            "198.51.100.7".parse::<IpAddr>().expect("ip")
        );
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn received_parser_accepts_exim_rcvhost_bracket_after_name() {
        // Exim は `from name [実IP] (helo=申告名)` と記録する。ホスト名の
        // 後のブラケットは受信サーバが記録した実接続元。
        let ip = extract_source_ip(
            "from mail.example.com [192.0.2.10] (helo=other.example) by mx.example.net",
        );
        assert_eq!(ip, Some("192.0.2.10".parse().expect("ip")));
    }

    #[test]
    fn received_parser_accepts_lone_literal_with_helo_comment() {
        // Exim / CommuniGate は逆引き名が無い場合 `from [実IP] (helo=申告名)`
        // と記録する。helo コメントを併記する形式では、`from` 直後の
        // ブラケットはサーバ側の接続記録である。
        let ip = extract_source_ip("from [192.0.2.10] (helo=mail.example.com) by mx.example.net");
        assert_eq!(ip, Some("192.0.2.10".parse().expect("ip")));
    }

    #[test]
    fn received_parser_extracts_bare_ip_in_parens() {
        // Exchange 形式: `from host (192.0.2.10) by ...`
        let ip = extract_source_ip("from mail.example.com (192.0.2.10) by mx.example.net");
        assert_eq!(ip, Some("192.0.2.10".parse().expect("ip")));
    }

    #[test]
    fn received_parser_extracts_qmail_parenthesized_ip() {
        // qmail 形式: `from unknown (HELO host) (192.0.2.10) by ...`
        let ip = extract_source_ip(
            "from unknown (HELO mail.example.com) (192.0.2.10) by mx.example.net",
        );
        assert_eq!(ip, Some("192.0.2.10".parse().expect("ip")));
    }

    #[test]
    fn exists_macro_domain_exactly_253_is_not_truncated() {
        // 展開後がちょうど253文字なら §7.3 の切り詰めは働かず、そのまま照会する。
        let local = "a".repeat(236);
        let expanded = format!("{local}._spf.example.net");
        assert_eq!(expanded.len(), 253);
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{l}._spf.example.net -all")]);
        r.a.insert(expanded, vec!["192.0.2.1".parse().expect("ip")]);
        let raw = message("192.0.2.10", &format!("{local}@sender.example"));
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn exists_macro_domain_over_253_drops_leftmost_label() {
        // 展開後が254文字なら、左端のラベル (と後続のドット) を1つ取り除いて
        // 252文字にしてから照会する。切り詰めが無ければ未登録の254文字の
        // 名前を引いて一致しない。
        let local = format!("b.{}", "a".repeat(235));
        let truncated = format!("{}._spf.example.net", "a".repeat(235));
        assert_eq!(truncated.len(), 252);
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{l}._spf.example.net -all")]);
        r.a.insert(truncated, vec!["192.0.2.1".parse().expect("ip")]);
        let raw = message("192.0.2.10", &format!("{local}@sender.example"));
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn exists_macro_domain_drops_successive_labels_until_within_253() {
        // 1つ取り除いても253文字を超える場合は、収まるまで左端のラベルを
        // 順に取り除く (256文字 → 254文字 → 252文字)。
        let local = format!("c.d.{}", "a".repeat(235));
        let truncated = format!("{}._spf.example.net", "a".repeat(235));
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{l}._spf.example.net -all")]);
        r.a.insert(truncated, vec!["192.0.2.1".parse().expect("ip")]);
        let raw = message("192.0.2.10", &format!("{local}@sender.example"));
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn exists_macro_domain_truncation_respects_label_boundary() {
        // ラベルの途中で切ってはいけない。240文字の単一ラベルが先頭にある
        // 257文字の名前は、ラベルごと取り除いて "_spf.example.net" になる。
        let local = "a".repeat(240);
        let mut r = resolver(&[("sender.example", "v=spf1 exists:%{l}._spf.example.net -all")]);
        r.a.insert(
            "_spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", &format!("{local}@sender.example"));
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn truncate_expanded_domain_keeps_single_overlong_label() {
        // ドットの無い単一ラベルは §7.3 の手順 (ラベルと後続のドットの除去)
        // では縮められないため、そのまま返す。253文字以下も不変。
        let single = "a".repeat(300);
        assert_eq!(truncate_expanded_domain(single.clone()), single);
        let exact = format!("{}.example.net", "a".repeat(241));
        assert_eq!(exact.len(), 253);
        assert_eq!(truncate_expanded_domain(exact.clone()), exact);
    }

    #[test]
    fn multibyte_prefix_does_not_panic_and_is_not_spf() {
        let r = resolver(&[("sender.example", "あaあ v=spf1 -all")]);
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::None);
    }

    // ===== 区切り文字 (',' '/' '_' '+' '-') × 前処理の干渉の回帰テスト =====
    // '=' の誤判定修正 (is_modifier_term) に続く横断点検の固定化。
    // ',' '_' '+' '-' は干渉なしを実測で確認し、'/' は a/mx の CIDR
    // 分割との干渉を修正した (split_domain_spec_cidr)。

    fn rfc_example_context() -> MacroContext {
        // RFC 7208 §7.4 の例示条件: MAIL FROM = strong-bad@email.example.com,
        // クライアント IP = 192.0.2.3。
        MacroContext {
            sender: "strong-bad@email.example.com".to_string(),
            sender_local: "strong-bad".to_string(),
            sender_domain: "email.example.com".to_string(),
            ip: "192.0.2.3".parse().expect("ip"),
            helo: None,
        }
    }

    #[test]
    fn rfc_7208_section_7_4_transformer_examples() {
        // RFC 7208 §7.4 の公式例。transformer は「分割 → 反転 → 右端
        // N 個」の順で適用される (%{d2r} = example.email、%{l1r-} =
        // strong がその根拠)。
        let context = rfc_example_context();
        let r = resolver(&[]);
        let expand = |spec: &str| expand_macros(spec, &context, "email.example.com", &r);
        assert_eq!(expand("%{d2r}").expect("展開"), "example.email");
        assert_eq!(expand("%{dr}").expect("展開"), "com.example.email");
        assert_eq!(expand("%{d3}").expect("展開"), "email.example.com");
        assert_eq!(expand("%{lr-}").expect("展開"), "bad.strong");
        assert_eq!(expand("%{l1r-}").expect("展開"), "strong");
        assert_eq!(expand("%{l1r+-}").expect("展開"), "strong");
        assert_eq!(expand("%{lr}").expect("展開"), "strong-bad");
        assert_eq!(expand("%{ir}").expect("展開"), "3.2.0.192");
    }

    #[test]
    fn comma_delimiter_in_exists() {
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{l,}._spf.example.net -all",
        )]);
        r.a.insert(
            "a.b._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "a,b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn slash_delimiter_in_exists() {
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{l/}._spf.example.net -all",
        )]);
        r.a.insert(
            "a.b._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "a/b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn slash_delimiter_macro_in_a_mechanism() {
        let mut r = resolver(&[("sender.example", "v=spf1 a:%{l/}.mail.example.net -all")]);
        r.a.insert(
            "a.b.mail.example.net".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "a/b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn slash_delimiter_macro_in_a_mechanism_with_cidr() {
        let mut r = resolver(&[("sender.example", "v=spf1 a:%{l/}.mail.example.net/24 -all")]);
        r.a.insert(
            "a.b.mail.example.net".to_string(),
            vec!["192.0.2.99".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "a/b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn slash_delimiter_macro_in_a_mechanism_no_match_fails() {
        // 評価したうえで一致しない場合は、評価不能の中立ではなく通常の
        // 不一致として後続の -all で fail になる ('=' 区切りの対照
        // テスト exists_with_equals_delimiter_no_match_fails と同じ形)。
        let mut r = resolver(&[("sender.example", "v=spf1 a:%{l/}.mail.example.net -all")]);
        r.a.insert(
            "a.b.mail.example.net".to_string(),
            vec!["198.51.100.7".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "a/b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn macro_followed_by_cidr_in_a_mechanism_still_applies() {
        // マクロの外側の '/' は従来どおり CIDR の区切りとして解釈する
        // (括弧内だけを読み飛ばす)。A の結果 192.0.2.99 が /24 で
        // クライアント 192.0.2.10 と一致する。
        let mut r = resolver(&[("sender.example", "v=spf1 a:%{d}/24 -all")]);
        r.a.insert(
            "sender.example".to_string(),
            vec!["192.0.2.99".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "bounce@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn slash_delimiter_macro_in_mx_mechanism() {
        let mut r = resolver(&[("sender.example", "v=spf1 mx:%{l/}.mail.example.net -all")]);
        r.mx.insert(
            "a.b.mail.example.net".to_string(),
            vec!["mx1.example.net".to_string()],
        );
        r.a.insert(
            "mx1.example.net".to_string(),
            vec!["192.0.2.10".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "a/b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn slash_delimiter_in_include() {
        let r = resolver(&[
            ("sender.example", "v=spf1 include:%{l/}.example.net -all"),
            ("a.b.example.net", "v=spf1 ip4:192.0.2.10 -all"),
        ]);
        let raw = message("192.0.2.10", "a/b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn underscore_delimiter_in_exists() {
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{l_}._spf.example.net -all",
        )]);
        r.a.insert(
            "a.b._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "a_b@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn plus_delimiter_with_plus_qualifier() {
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 +exists:%{l+}._spf.example.net -all",
        )]);
        r.a.insert(
            "user.tag._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "user+tag@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Pass);
    }

    #[test]
    fn minus_delimiter_with_minus_qualifier() {
        // '-' qualifier は mechanism の一致時に fail を返す。区切り '-'
        // のマクロと qualifier が干渉しないことの確認 (A あり → Fail)。
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 -exists:%{l-}._spf.example.net ~all",
        )]);
        r.a.insert(
            "strong.bad._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "strong-bad@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Fail);
    }

    #[test]
    fn uppercase_macro_with_delimiters() {
        let context = rfc_example_context();
        let r = resolver(&[]);
        let expand = |spec: &str| expand_macros(spec, &context, "email.example.com", &r);
        // 区切りで消費された '+' はエスケープ対象として残らない。
        assert_eq!(expand("%{L+}").expect("展開"), "strong-bad");
        assert_eq!(expand("%{L-}").expect("展開"), "strong.bad");
        assert_eq!(expand("%{D2r}").expect("展開"), "example.email");
    }

    #[test]
    fn combined_equals_and_minus_delimiters() {
        let context = MacroContext {
            sender: "a=b-c@sender.example".to_string(),
            sender_local: "a=b-c".to_string(),
            sender_domain: "sender.example".to_string(),
            ip: "192.0.2.3".parse().expect("ip"),
            helo: None,
        };
        let r = resolver(&[]);
        assert_eq!(
            expand_macros("%{l=-}", &context, "sender.example", &r).expect("展開"),
            "a.b.c"
        );
        assert!(!is_modifier_term("exists:%{l=-}._spf.example.net"));
    }

    #[test]
    fn huge_digit_transformer_uses_all_parts() {
        let context = rfc_example_context();
        let r = resolver(&[]);
        let expanded = expand_macros(
            "%{d99999999999999999999999999}",
            &context,
            "email.example.com",
            &r,
        );
        assert_eq!(expanded.expect("展開"), "email.example.com");
    }

    #[test]
    fn zero_digit_transformer_is_an_error() {
        // RFC 7208 §7.3: DIGIT が指定された場合、その値は nonzero で
        // なければならない (MUST)。全パートを使うのは「桁指定なし」
        // と「指定がパート数を超える」場合だけで、値 0 の展開は仕様に
        // 存在しないため、%{d0} を含むレコードは正当なレコードでは
        // なく、エラー (= 評価は中立) が正しい。libspf2 はコンパイル
        // エラー (SPF_E_BIG_SUBDOM)、James jspf は PermError と同じ
        // 判断。pyspf は検査が無く、内部のスライス式の副産物で
        // '.example.com' のような先頭ドット付きの壊れた名前や空文字列
        // を返すが、意図的な「全パート」扱いではないため倣わない。
        let context = rfc_example_context();
        let r = resolver(&[]);
        let expand = |spec: &str| expand_macros(spec, &context, "email.example.com", &r);
        for spec in [
            "%{d0}",
            "%{d00}",
            "%{d0r}",
            "%{l0}",
            "%{i0}",
            "%{D0}",
            "%{d00000000000000000000000000}",
        ] {
            assert!(expand(spec).is_err(), "{spec} はエラーになるべき");
        }
        // 先行ゼロ自体は禁止されておらず、値が nonzero なら有効。
        assert_eq!(expand("%{d01}").expect("展開"), "com");
        assert_eq!(expand("%{d0001}").expect("展開"), "com");
    }

    #[test]
    fn zero_digit_transformer_does_not_match() {
        // %{d0} を仮に「全パート」として展開すれば exists が一致して
        // pass になるレコードでも、仕様違反のマクロからは一致を作ら
        // ず、中立に倒れることを固定する。
        let mut r = resolver(&[(
            "sender.example",
            "v=spf1 exists:%{d0}._spf.example.net -all",
        )]);
        r.a.insert(
            "sender.example._spf.example.net".to_string(),
            vec!["192.0.2.1".parse().expect("ip")],
        );
        let raw = message("192.0.2.10", "foo@sender.example");
        let result = verify_message(&r, raw.as_bytes(), None).expect("SPF を評価できる");
        assert_eq!(result.status, SpfVerificationStatus::Neutral);
    }
}
