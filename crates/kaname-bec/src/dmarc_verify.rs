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
    let mut found = None;
    let mut found_on_exact_domain = false;
    let mut searched = Vec::new();
    for domain in candidates {
        let name = format!("_dmarc.{domain}");
        searched.push(name.clone());
        match resolver.lookup_txt(&name) {
            Ok(records) => {
                found_on_exact_domain = domain == from_domain;
                found = Some(records);
                break;
            }
            Err(DkimResolveError::NotFound) => {}
            Err(DkimResolveError::Temporary(_)) => {
                return Some(DmarcVerification {
                    status: DmarcVerificationStatus::Unknown,
                    from_domain,
                    policy: "unknown".to_string(),
                    detail: "DMARC レコードの DNS 参照に失敗しました".to_string(),
                });
            }
        }
    }
    let Some(records) = found else {
        return Some(DmarcVerification {
            status: DmarcVerificationStatus::None,
            from_domain,
            policy: "none".to_string(),
            detail: format!("{} に DMARC レコードがありません", searched.join(" / ")),
        });
    };
    let records: Vec<&str> = records
        .iter()
        .map(String::as_str)
        .filter(|r| {
            r.trim_start()
                .get(..8)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("v=dmarc1"))
        })
        .collect();
    let [record] = records.as_slice() else {
        return Some(DmarcVerification {
            status: DmarcVerificationStatus::Unknown,
            from_domain,
            policy: "unknown".to_string(),
            detail: "DMARC レコードが0件または複数あります".to_string(),
        });
    };

    let mut policy = None;
    let mut subdomain_policy = None;
    let mut adkim_relaxed = true;
    let mut aspf_relaxed = true;
    let mut pct = 100u8;
    for part in record.split(';') {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim().to_ascii_lowercase();
        match key.as_str() {
            "p" if policy.is_none() => policy = Some(value),
            "sp" if subdomain_policy.is_none() => subdomain_policy = Some(value),
            "adkim" => adkim_relaxed = value != "s",
            "aspf" => aspf_relaxed = value != "s",
            "pct" => pct = value.parse().unwrap_or(100),
            _ => {}
        }
    }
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
        let r = verify_message(
            &Resolver("あabcあ v=DMARC1; p=reject"),
            &raw("a@example.com"),
            &[],
            None,
        );
        let r = r.expect("dmarc result");
        assert_eq!(r.status, DmarcVerificationStatus::Unknown);
        assert_eq!(r.detail, "DMARC レコードが0件または複数あります");
    }
}
