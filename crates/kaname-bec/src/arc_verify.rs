//! ARC (RFC 8617) の構造と `ARC-Message-Signature` の独立検証。
//!
//! 現時点では受信サーバ申告を信用せず、ARC set の構造整合性と
//! AMS の DKIM 互換署名を検証する。`ARC-Seal` による連鎖そのものの
//! 暗号検証は未対応なので、pass を信頼の根拠には使わない。

use crate::dkim_verify::{DkimKeyResolver, DkimVerificationStatus};

/// ARC 評価の結末。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcVerificationStatus {
    /// 構造が整合し、全 AMS が暗号的に検証できた。連鎖 seal は未検証。
    MessageSignaturesPass,
    /// 構造不正または AMS の暗号検証失敗が確定した。
    Fail,
    /// DNS/未対応署名方式などで確定できない。
    Unknown,
    /// ARC set が存在しない。
    None,
}

/// ARC 評価結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcVerification {
    /// 結末。
    pub status: ArcVerificationStatus,
    /// 人間可読な根拠。
    pub detail: String,
}

struct ArcHeaderSet {
    aar: bool,
    ams: bool,
    seal: bool,
}

/// 生メッセージの ARC set を評価する。
#[must_use]
pub fn verify_message(resolver: &dyn DkimKeyResolver, raw_message: &[u8]) -> ArcVerification {
    let raw = String::from_utf8_lossy(raw_message);
    let mut sets: std::collections::BTreeMap<u32, ArcHeaderSet> = std::collections::BTreeMap::new();
    for (name, value) in parse_headers(&raw) {
        let kind = match name.as_str() {
            "arc-authentication-results" => 0,
            "arc-message-signature" => 1,
            "arc-seal" => 2,
            _ => continue,
        };
        let Some(instance) = parse_instance(&value) else {
            return ArcVerification {
                status: ArcVerificationStatus::Fail,
                detail: format!("{name} に有効な i= インスタンス番号がありません"),
            };
        };
        let entry = sets.entry(instance).or_insert(ArcHeaderSet {
            aar: false,
            ams: false,
            seal: false,
        });
        match kind {
            0 if !entry.aar => entry.aar = true,
            1 if !entry.ams => entry.ams = true,
            2 if !entry.seal => entry.seal = true,
            _ => {
                return ArcVerification {
                    status: ArcVerificationStatus::Fail,
                    detail: format!("ARC instance {instance} に重複した {name} があります"),
                };
            }
        }
    }
    if sets.is_empty() {
        return ArcVerification {
            status: ArcVerificationStatus::None,
            detail: "ARC ヘッダがありません".to_string(),
        };
    }
    let count = sets.len() as u32;
    for expected in 1..=count {
        let Some(set) = sets.get(&expected) else {
            return ArcVerification {
                status: ArcVerificationStatus::Fail,
                detail: format!("ARC instance {expected} が欠けています"),
            };
        };
        if !(set.aar && set.ams && set.seal) {
            return ArcVerification {
                status: ArcVerificationStatus::Fail,
                detail: format!("ARC instance {expected} の3種類のヘッダが揃っていません"),
            };
        }
    }

    let ams_results =
        crate::dkim_verify::verify_signatures_named(resolver, raw_message, "arc-message-signature");
    if ams_results.len() != sets.len() {
        return ArcVerification {
            status: ArcVerificationStatus::Fail,
            detail: "ARC-Message-Signature 数と ARC set 数が一致しません".to_string(),
        };
    }
    if let Some(fail) = ams_results
        .iter()
        .find(|r| r.status == DkimVerificationStatus::Fail)
    {
        return ArcVerification {
            status: ArcVerificationStatus::Fail,
            detail: format!(
                "ARC-Message-Signature の暗号検証に失敗しました: {}",
                fail.detail
            ),
        };
    }
    if ams_results
        .iter()
        .any(|r| r.status == DkimVerificationStatus::Neutral)
    {
        return ArcVerification {
            status: ArcVerificationStatus::Unknown,
            detail: "ARC-Message-Signature を DNS/署名方式の都合で確定できません".to_string(),
        };
    }
    ArcVerification {
        status: ArcVerificationStatus::MessageSignaturesPass,
        detail: "ARC set の構造が整合し、全 ARC-Message-Signature が暗号的に検証できました (ARC-Seal 連鎖は未検証)".to_string(),
    }
}

fn parse_headers(raw: &str) -> Vec<(String, String)> {
    let head = raw
        .split("\r\n\r\n")
        .next()
        .or_else(|| raw.split("\n\n").next())
        .unwrap_or(raw);
    let mut unfolded: Vec<String> = Vec::new();
    for line in head.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded.push(line.to_string());
        }
    }
    unfolded
        .into_iter()
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_ascii_lowercase(), value.trim().to_string()))
        })
        .collect()
}

fn parse_instance(value: &str) -> Option<u32> {
    let first = value.split(';').next()?;
    let (name, value) = first.trim().split_once('=')?;
    if name.trim().eq_ignore_ascii_case("i") {
        value.trim().parse::<u32>().ok().filter(|i| *i > 0)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkim_verify::{DkimKeyResolver, DkimResolveError};

    struct NoDns;
    impl DkimKeyResolver for NoDns {
        fn lookup_txt(&self, _name: &str) -> Result<Vec<String>, DkimResolveError> {
            Err(DkimResolveError::NotFound)
        }
    }

    #[test]
    fn missing_arc_is_none() {
        let result = verify_message(&NoDns, b"From: a@example.com\r\n\r\nbody\r\n");
        assert_eq!(result.status, ArcVerificationStatus::None);
    }

    #[test]
    fn incomplete_arc_set_fails() {
        let raw = "ARC-Message-Signature: i=1; a=rsa-sha256; d=example.com; s=x; h=from; bh=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=; b=aaaa\r\nFrom: a@example.com\r\n\r\nbody\r\n";
        let result = verify_message(&NoDns, raw.as_bytes());
        assert_eq!(result.status, ArcVerificationStatus::Fail);
    }

    #[test]
    fn non_contiguous_arc_instances_fail() {
        let raw = "ARC-Authentication-Results: i=2; mx.example; none\r\nARC-Message-Signature: i=2; a=rsa-sha256; d=example.com; s=x; h=from; bh=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=; b=aaaa\r\nARC-Seal: i=2; a=rsa-sha256; d=example.com; s=x; b=aaaa\r\nFrom: a@example.com\r\n\r\nbody\r\n";
        let result = verify_message(&NoDns, raw.as_bytes());
        assert_eq!(result.status, ArcVerificationStatus::Fail);
    }
}
