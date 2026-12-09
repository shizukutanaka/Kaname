//! DMARC ポリシーの独立評価。
//!
//! 受信サーバの `Authentication-Results` 申告ではなく、Kaname 自身が
//! `_dmarc.<From ドメイン>` の DNS TXT を参照し、独立検証済みの SPF/DKIM
//! 結果と From ドメインのアライメントを評価する。組織ドメイン判定に
//! Public Suffix List を使わない subset のため、relaxed alignment は
//! 親子関係 (片方が他方のサブドメイン) で近似する。

#![deny(unsafe_code)]
#![deny(missing_docs)]

use crate::dkim_verify::{
    DkimKeyResolver, DkimResolveError, DkimVerification, DkimVerificationStatus,
};
use crate::spf_verify::{SpfVerification, SpfVerificationStatus};

/// DMARC 評価の結末。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcVerificationStatus {
    /// SPF または DKIM が From ドメインと一致して Pass。
    Pass,
    /// どちらも aligned pass でないことが確定し、DMARC 失敗。
    Fail,
    /// 独立検証だけでは確定できない。
    Unknown,
    /// DMARC レコードが存在しない。
    None,
}

/// DMARC 評価結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcVerification {
    /// 結末。
    pub status: DmarcVerificationStatus,
    /// RFC5322.From のドメイン。
    pub from_domain: String,
    /// レコードの `p=` ポリシー。
    pub policy: String,
    /// 人間可読な理由。
    pub detail: String,
}

/// DMARC を評価する。SPF/DKIM の独立検証結果は呼び出し側で計算済みのものを使う。
#[must_use]
pub fn verify_message(
    resolver: &dyn DkimKeyResolver,
    raw_message: &[u8],
    dkim_results: &[DkimVerification],
    spf_result: Option<&SpfVerification>,
) -> Option<DmarcVerification> {
    let raw = String::from_utf8_lossy(raw_message);
    let from_header = header_values(&raw, "from").into_iter().next()?;
    let from_domain = normalize_domain(crate::extract_domain(&from_header)?);
    if from_domain.is_empty() {
        return None;
    }

    // Public Suffix List を持たない subset のため、組織ドメインの
    // 近似として From ドメインから2ラベルまで親を辿る。
    let mut candidates = vec![from_domain.clone()];
    while candidates.last().is_some_and(|d| d.split('.').count() > 2) {
        let current = candidates.last().map_or("", String::as_str);
        let Some((_, parent)) = current.split_once('.') else {
            break;
        };
        candidates.push(parent.to_string());
    }
    let mut found: Option<(bool, String)> = None;
    let mut multiple_found = false;
    let mut searched = Vec::new();
    for domain in &candidates {
        let name = format!("_dmarc.{domain}");
        searched.push(name.clone());
        let records = match resolver.lookup_txt(&name) {
            Ok(records) => records,
            Err(DkimResolveError::NotFound) => continue,
            Err(DkimResolveError::Temporary(_)) => {
                return Some(DmarcVerification {
                    status: DmarcVerificationStatus::Unknown,
                    from_domain,
                    policy: "unknown".to_string(),
                    detail: "DMARC レコードの DNS 参照に失敗しました".to_string(),
                });
            }
        };
        // RFC 7489 §6.6.3 手順2: バージョンタグで DMARC レコードだけに絞る。
        let dmarc_records: Vec<&str> = records
            .iter()
            .map(String::as_str)
            .filter(|r| is_dmarc_record(r))
            .collect();
        match dmarc_records.as_slice() {
            [record] => {
                found = Some((*domain == from_domain, (*record).to_string()));
                break;
            }
            // 手順3: 絞った後に集合が空なら、組織ドメイン側 (親) を引き直す。
            // TXT 自体があっても DMARC レコードが無ければ打ち切らない。
            [] => {}
            // 手順5: 残った集合が複数なら発見は終わり、DMARC 処理は
            // 適用しない (親にも進まない)。
            _ => {
                multiple_found = true;
                break;
            }
        }
    }
    if multiple_found {
        return Some(DmarcVerification {
            status: DmarcVerificationStatus::None,
            from_domain,
            policy: "none".to_string(),
            detail: "DMARC レコードが複数あるためポリシーを適用しません".to_string(),
        });
    }
    let Some((found_on_exact_domain, record)) = found else {
        return Some(DmarcVerification {
            status: DmarcVerificationStatus::None,
            from_domain,
            policy: "none".to_string(),
            detail: format!("{} に DMARC レコードがありません", searched.join(" / ")),
        });
    };

    let mut policy = None;
    let mut subdomain_policy = None;
    let mut adkim_relaxed = None;
    let mut aspf_relaxed = None;
    let mut pct = None;
    for part in record.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_ascii_lowercase();
        // RFC 7489 §6.4 の ABNF では各タグは最大1回までで重複は文法外。
        // 消費するタグは全て最初の出現を優先し、後続の重複は無視する。
        match key.as_str() {
            "p" if policy.is_none() => policy = Some(value),
            "sp" if subdomain_policy.is_none() => subdomain_policy = Some(value),
            "adkim" if adkim_relaxed.is_none() => adkim_relaxed = Some(value != "s"),
            "aspf" if aspf_relaxed.is_none() => aspf_relaxed = Some(value != "s"),
            "pct" if pct.is_none() => pct = Some(parse_pct(&value)),
            _ => {}
        }
    }
    let adkim_relaxed = adkim_relaxed.unwrap_or(true);
    let aspf_relaxed = aspf_relaxed.unwrap_or(true);
    let pct = pct.unwrap_or(100);
    let policy = policy?;
    // 親ドメインのレコードをサブドメインへ適用するときは sp= が優先される。
    let policy = if found_on_exact_domain {
        policy
    } else {
        subdomain_policy.unwrap_or(policy)
    };
    if pct < 100 {
        return Some(DmarcVerification {
            status: DmarcVerificationStatus::Unknown,
            from_domain,
            policy,
            detail: format!("DMARC pct={pct} のため適用対象か確定できません"),
        });
    }
    if !matches!(policy.as_str(), "none" | "quarantine" | "reject") {
        return Some(DmarcVerification {
            status: DmarcVerificationStatus::Unknown,
            from_domain,
            policy,
            detail: "DMARC p= の値が不正です".to_string(),
        });
    }

    let mut aligned_dkim_unknown = false;
    let aligned_dkim_pass = dkim_results.iter().any(|r| {
        if !r
            .domain
            .as_deref()
            .is_some_and(|d| aligned(d, &from_domain, adkim_relaxed))
        {
            return false;
        }
        match r.status {
            DkimVerificationStatus::Pass => true,
            DkimVerificationStatus::Neutral => {
                aligned_dkim_unknown = true;
                false
            }
            DkimVerificationStatus::Fail => false,
        }
    });

    let mut aligned_spf_pass = false;
    let mut spf_unknown = true;
    if let Some(spf) = spf_result {
        let is_aligned = aligned(&spf.sender_domain, &from_domain, aspf_relaxed);
        match spf.status {
            SpfVerificationStatus::Pass => {
                spf_unknown = false;
                aligned_spf_pass = is_aligned;
            }
            // これらはいずれも「SPF pass ではない」ことが確定する。
            SpfVerificationStatus::Fail
            | SpfVerificationStatus::SoftFail
            | SpfVerificationStatus::None => spf_unknown = false,
            // 本実装では Neutral が「真の neutral」と「未対応 mechanism による不明」を
            // 兼ねるため、DMARC fail の根拠には使わない。
            SpfVerificationStatus::Neutral => {}
        }
    }

    let (status, detail) = if aligned_dkim_pass || aligned_spf_pass {
        (
            DmarcVerificationStatus::Pass,
            format!(
                "aligned {} pass により DMARC pass",
                if aligned_dkim_pass { "DKIM" } else { "SPF" }
            ),
        )
    } else if !aligned_dkim_unknown && !spf_unknown {
        (
            DmarcVerificationStatus::Fail,
            "aligned DKIM/SPF pass がなく DMARC fail".to_string(),
        )
    } else {
        (
            DmarcVerificationStatus::Unknown,
            "SPF/DKIM の独立検証だけでは aligned pass の有無を確定できません".to_string(),
        )
    };

    Some(DmarcVerification {
        status,
        from_domain,
        policy,
        detail,
    })
}

/// RFC 7489 §6.6.3 手順2の「DMARC レコードか」の判定。
///
/// §6.3: v タグはリストの先頭でなければならず、値は "DMARC1" と正確に
/// 一致しなければレコード全体を無視する。§6.4 の ABNF は "=" の前後の
/// 空白を許すため、先頭タグを key=value として解釈して比較する
/// (先頭の prefix 一致では "DMARC12" のような値まで受理してしまう)。
fn is_dmarc_record(record: &str) -> bool {
    let first = record.split(';').next().unwrap_or("");
    let Some((key, value)) = first.split_once('=') else {
        return false;
    };
    key.trim().eq_ignore_ascii_case("v") && value.trim().eq_ignore_ascii_case("dmarc1")
}

/// RFC 7489 §6.3 の pct (0〜100 の整数、既定値 100) の解釈。
///
/// §6.4 の ABNF は 1*3DIGIT のみを許す。形式外・範囲外の値は構文
/// エラーとして、§6.3 の「構文エラーは既定値で読み替える」に従い
/// 100 に倒す。
fn parse_pct(value: &str) -> u8 {
    if value.is_empty() || value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return 100;
    }
    value
        .parse::<u8>()
        .ok()
        .filter(|&v| v <= 100)
        .unwrap_or(100)
}

fn aligned(domain: &str, from_domain: &str, relaxed: bool) -> bool {
    let domain = normalize_domain(domain);
    if !relaxed {
        return domain == from_domain;
    }
    if domain == from_domain {
        return true;
    }
    // Public Suffix List を持たない subset のため、relaxed alignment は
    // 親子関係で近似する。公共 suffix そのもの (com 等) を署名側に
    // 使う異常なケースを避けるため、短い側は2ラベル以上に限る。
    let child_of_from = domain.ends_with(&format!(".{from_domain}"));
    let parent_of_from =
        from_domain.ends_with(&format!(".{domain}")) && domain.split('.').count() >= 2;
    child_of_from || parent_of_from
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn header_values(raw: &str, wanted: &str) -> Vec<String> {
    let head = raw
        .split_once("\r\n\r\n")
        .map(|(h, _)| h)
        .or_else(|| raw.split_once("\n\n").map(|(h, _)| h))
        .unwrap_or(raw);
    let mut values = Vec::new();
    let mut current = String::new();
    let mut current_matches = false;
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if current_matches {
                current.push(' ');
                current.push_str(line.trim());
            }
            continue;
        }
        if current_matches {
            values.push(current.trim().to_string());
        }
        current.clear();
        current_matches = false;
        if let Some((name, value)) = line.split_once(':') {
            current_matches = name.trim().eq_ignore_ascii_case(wanted);
            if current_matches {
                current.push_str(value.trim());
            }
        }
    }
    if current_matches {
        values.push(current.trim().to_string());
    }
    values
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::dkim_verify::DkimKeyResolver;
    use std::net::IpAddr;

    struct Resolver(&'static str);
    impl DkimKeyResolver for Resolver {
        fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            if name == "_dmarc.example.com" {
                Ok(vec![self.0.to_string()])
            } else {
                Err(DkimResolveError::NotFound)
            }
        }
    }

    fn raw(from: &str) -> Vec<u8> {
        format!("From: Sender <{from}>\r\nSubject: x\r\n\r\nbody\r\n").into_bytes()
    }
    fn dkim(domain: &str, status: DkimVerificationStatus) -> DkimVerification {
        DkimVerification {
            status,
            domain: Some(domain.to_string()),
            selector: Some("s".to_string()),
            detail: "test".to_string(),
        }
    }
    fn spf(domain: &str, status: SpfVerificationStatus) -> SpfVerification {
        SpfVerification {
            status,
            sender_domain: domain.to_string(),
            source_ip: IpAddr::from([192, 0, 2, 1]),
            detail: "test".to_string(),
        }
    }

    #[test]
    fn aligned_spf_pass_satisfies_dmarc() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject"),
            &raw("a@example.com"),
            &[],
            Some(&spf("mail.example.com", SpfVerificationStatus::Pass)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Pass));
    }

    #[test]
    fn strict_aspf_rejects_subdomain_alignment() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject; aspf=s"),
            &raw("a@example.com"),
            &[],
            Some(&spf("mail.example.com", SpfVerificationStatus::Pass)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Fail));
    }

    #[test]
    fn aligned_dkim_pass_satisfies_dmarc_even_when_spf_fails() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject"),
            &raw("a@example.com"),
            &[dkim("example.com", DkimVerificationStatus::Pass)],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Pass));
    }

    #[test]
    fn neutral_spf_is_not_enough_to_fail() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject"),
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Neutral)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Unknown));
    }

    #[test]
    fn relaxed_alignment_accepts_parent_dkim_domain() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject"),
            &raw("a@mail.example.com"),
            &[dkim("example.com", DkimVerificationStatus::Pass)],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Pass));
    }

    #[test]
    fn parent_sp_policy_applies_to_subdomain() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject; sp=none"),
            &raw("a@mail.example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        let r = r.expect("dmarc result");
        assert_eq!(r.status, DmarcVerificationStatus::Fail);
        assert_eq!(r.policy, "none");
    }

    #[test]
    fn pct_below_100_is_unknown() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject; pct=50"),
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Unknown));
    }

    #[test]
    fn missing_dmarc_record_is_none() {
        struct Empty;
        impl DkimKeyResolver for Empty {
            fn lookup_txt(&self, _: &str) -> Result<Vec<String>, DkimResolveError> {
                Err(DkimResolveError::NotFound)
            }
        }
        let r = verify_message(&Empty, &raw("a@example.com"), &[], None);
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::None));
    }

    #[test]
    fn multibyte_prefix_does_not_panic_and_is_not_dmarc() {
        // バージョンタグとして解釈できないレコードは §6.6.3 手順2で
        // 捨てられ、集合が空になるため「レコード無し」になる (panic しない)。
        let r = verify_message(
            &Resolver("あabcあ v=DMARC1; p=reject"),
            &raw("a@example.com"),
            &[],
            None,
        );
        let r = r.expect("dmarc result");
        assert_eq!(r.status, DmarcVerificationStatus::None);
        assert_eq!(r.detail, "_dmarc.example.com に DMARC レコードがありません");
    }

    // --- 所見2: バージョン値の完全一致 (RFC 7489 §6.3 / §6.4) ---

    #[test]
    fn version_value_dmarc12_is_not_a_dmarc_record() {
        let r = verify_message(
            &Resolver("v=DMARC12; p=reject"),
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::None));
    }

    #[test]
    fn version_value_with_suffix_is_not_a_dmarc_record() {
        let r = verify_message(
            &Resolver("v=DMARC1x; p=reject"),
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::None));
    }

    #[test]
    fn version_tag_allows_whitespace_around_equals() {
        // §6.4 の ABNF (dmarc-version) は "=" の前後の *WSP を許す。
        let r = verify_message(
            &Resolver("v = DMARC1; p=reject"),
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        let r = r.expect("dmarc result");
        assert_eq!(r.status, DmarcVerificationStatus::Fail);
        assert_eq!(r.policy, "reject");
    }

    // --- 所見3: 発見手順 (RFC 7489 §6.6.3) ---

    struct NonDmarcTxtAtExact;
    impl DkimKeyResolver for NonDmarcTxtAtExact {
        fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            match name {
                "_dmarc.mail.example.com" => {
                    Ok(vec!["google-site-verification=abc123".to_string()])
                }
                "_dmarc.example.com" => Ok(vec!["v=DMARC1; p=reject; sp=none".to_string()]),
                _ => Err(DkimResolveError::NotFound),
            }
        }
    }

    #[test]
    fn non_dmarc_txt_at_exact_domain_falls_through_to_parent() {
        // §6.6.3 手順2〜3: バージョンで捨てた後に集合が空なら
        // 組織ドメイン (ここでは親) を引き直す。
        let r = verify_message(
            &NonDmarcTxtAtExact,
            &raw("a@mail.example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        let r = r.expect("dmarc result");
        assert_eq!(r.status, DmarcVerificationStatus::Fail);
        assert_eq!(r.policy, "none");
    }

    struct TwoRecords;
    impl DkimKeyResolver for TwoRecords {
        fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            if name == "_dmarc.example.com" {
                Ok(vec![
                    "v=DMARC1; p=reject".to_string(),
                    "v=DMARC1; p=none".to_string(),
                ])
            } else {
                Err(DkimResolveError::NotFound)
            }
        }
    }

    #[test]
    fn multiple_dmarc_records_apply_no_policy() {
        // §6.6.3 手順5: 残った集合が複数なら DMARC 処理を適用しない。
        let r = verify_message(
            &TwoRecords,
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::None));
    }

    struct MultipleAtSub;
    impl DkimKeyResolver for MultipleAtSub {
        fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            match name {
                "_dmarc.sub.example.com" => Ok(vec![
                    "v=DMARC1; p=reject".to_string(),
                    "v=DMARC1; p=none".to_string(),
                ]),
                "_dmarc.example.com" => Ok(vec!["v=DMARC1; p=reject".to_string()]),
                _ => Err(DkimResolveError::NotFound),
            }
        }
    }

    #[test]
    fn multiple_records_at_exact_domain_stop_discovery() {
        // From ドメインで複数が見つかったら発見はそこで終わり、
        // 親の有効なレコードには進まない (§6.6.3 手順5)。
        let r = verify_message(
            &MultipleAtSub,
            &raw("a@sub.example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::None));
    }

    // --- 所見4: 重複タグは最初の出現を優先する ---

    #[test]
    fn duplicate_pct_first_occurrence_wins() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject; pct=50; pct=100"),
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Unknown));
    }

    #[test]
    fn duplicate_adkim_first_occurrence_wins() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=reject; adkim=s; adkim=r"),
            &raw("a@example.com"),
            &[dkim("mail.example.com", DkimVerificationStatus::Pass)],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        assert_eq!(r.map(|x| x.status), Some(DmarcVerificationStatus::Fail));
    }

    #[test]
    fn duplicate_policy_first_occurrence_wins() {
        let r = verify_message(
            &Resolver("v=DMARC1; p=none; p=reject"),
            &raw("a@example.com"),
            &[],
            Some(&spf("other.example", SpfVerificationStatus::Fail)),
        );
        let r = r.expect("dmarc result");
        assert_eq!(r.status, DmarcVerificationStatus::Fail);
        assert_eq!(r.policy, "none");
    }

    // --- 所見5: pct の形式外・範囲外は既定値 100 (RFC 7489 §6.3) ---

    #[test]
    fn invalid_pct_falls_back_to_default_100() {
        for record in [
            "v=DMARC1; p=reject; pct=abc",
            "v=DMARC1; p=reject; pct=+50",
            "v=DMARC1; p=reject; pct=",
        ] {
            let r = verify_message(
                &Resolver(record),
                &raw("a@example.com"),
                &[],
                Some(&spf("other.example", SpfVerificationStatus::Fail)),
            );
            let r = r.expect("dmarc result");
            assert_eq!(r.status, DmarcVerificationStatus::Fail, "record: {record}");
            assert_eq!(r.policy, "reject", "record: {record}");
        }
    }

    #[test]
    fn out_of_range_pct_falls_back_to_default_100() {
        for record in [
            "v=DMARC1; p=reject; pct=101",
            "v=DMARC1; p=reject; pct=256",
            "v=DMARC1; p=reject; pct=999",
        ] {
            let r = verify_message(
                &Resolver(record),
                &raw("a@example.com"),
                &[],
                Some(&spf("other.example", SpfVerificationStatus::Fail)),
            );
            let r = r.expect("dmarc result");
            assert_eq!(r.status, DmarcVerificationStatus::Fail, "record: {record}");
            assert_eq!(r.policy, "reject", "record: {record}");
        }
    }
}
