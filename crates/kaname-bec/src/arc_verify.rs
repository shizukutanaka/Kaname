//! ARC (RFC 8617) の構造と `ARC-Message-Signature` の独立検証。
//!
//! 現時点では受信サーバ申告を信用せず、ARC set の構造整合性と
//! 最新 instance の AMS の DKIM 互換署名を検証する。`ARC-Seal` による連鎖そのものの
//! 暗号検証は未対応なので、pass を信頼の根拠には使わない。

use crate::dkim_verify::{DkimKeyResolver, DkimVerificationStatus};

/// ARC 評価の結末。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcVerificationStatus {
    /// 構造が整合し、最新 instance の AMS が暗号的に検証できた。連鎖 seal は未検証。
    Pass,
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
    let mut sets: std::collections::BTreeMap<u32, ArcHeaderSet> = std::collections::BTreeMap::new();
    let mut ams_instances = Vec::new();
    for (name, value) in parse_headers(raw_message) {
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
            1 if !entry.ams => {
                entry.ams = true;
                ams_instances.push(instance);
            }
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
    if sets.len() > 50 {
        return ArcVerification {
            status: ArcVerificationStatus::Fail,
            detail: "ARC set が上限の50を超えています".to_string(),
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
    if ams_results.len() != sets.len() || ams_instances.len() != sets.len() {
        return ArcVerification {
            status: ArcVerificationStatus::Fail,
            detail: "ARC-Message-Signature 数と ARC set 数が一致しません".to_string(),
        };
    }

    // RFC 8617 §5.2: 最新 (最大 instance) の AMS だけが連鎖有効性の必須条件。
    // 転送で本文が書き換えられた場合、古い AMS の bh= は不一致になりうるが、
    // それは oldest-pass を下げるだけで Authenticated Received Chain 自体は fail にしない。
    let Some((_, newest_ams)) = ams_instances
        .iter()
        .zip(ams_results.iter())
        .find(|(instance, _)| **instance == count)
    else {
        return ArcVerification {
            status: ArcVerificationStatus::Fail,
            detail: "最大 instance の ARC-Message-Signature が見つかりません".to_string(),
        };
    };
    match newest_ams.status {
        DkimVerificationStatus::Fail => ArcVerification {
            status: ArcVerificationStatus::Fail,
            detail: format!(
                "最新の ARC-Message-Signature (i={count}) の暗号検証に失敗しました: {}",
                newest_ams.detail
            ),
        },
        DkimVerificationStatus::Neutral => ArcVerification {
            status: ArcVerificationStatus::Unknown,
            detail: format!(
                "最新の ARC-Message-Signature (i={count}) を DNS/署名方式の都合で確定できません"
            ),
        },
        DkimVerificationStatus::Pass => ArcVerification {
            status: ArcVerificationStatus::Pass,
            detail: "ARC set の構造が整合し、最新の ARC-Message-Signature が暗号的に検証できました (ARC-Seal 連鎖は未検証)".to_string(),
        },
    }
}

fn parse_headers(raw_message: &[u8]) -> Vec<(String, String)> {
    let (head_bytes, _) = crate::dkim_verify::split_message(raw_message);
    let head = String::from_utf8_lossy(head_bytes);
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
        let value = value.trim();
        // instance 番号は数字のみ (RFC 8617)。Rust の parse は先行 '+' を
        // 黙って受理してしまうため、数字だけの値か先に確認する
        // (DKIM の l=/t=/x= と同じ型の欠陥)。
        if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        value.parse::<u32>().ok().filter(|i| *i > 0)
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

    struct StaticResolver(&'static str);
    impl DkimKeyResolver for StaticResolver {
        fn lookup_txt(&self, name: &str) -> Result<Vec<String>, DkimResolveError> {
            if name == "arcsel._domainkey.example.net" {
                Ok(vec![self.0.to_string()])
            } else {
                Err(DkimResolveError::NotFound)
            }
        }
    }

    // RSA 1024bit のテスト専用鍵に対応する公開鍵レコード。署名値は
    // この公開鍵に対応するテスト秘密鍵でメッセージ固定値へ署名したもの。
    // フィクスチャは独立実装の署名器 (Python + openssl) で生成した。
    // bh= は simple 正規化の空本文 = 単一 CRLF の SHA-256
    // (RFC 6376 §3.4.3 が印字している値)。
    const ARC_RSA_RECORD: &str = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC9469T+SbwhAgJdAbsdutVJawBf8DcgoV5h2jIqnU9Pu9YeWIJpXWbAS8Np+YXknATabgcqXELWrbwQI+d2NkocNxYLe4mmuaCWyS3C06SI8UkRSGSCLjYkcNSGrcnszERQds4VNX4nrHdfx8yr0JhlbB1UtLIEszTPa0NLseosQIDAQAB";
    const EMPTY_BODY_SIMPLE_SHA256: &str = "frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=";
    const INVALID_SHA256: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const NEWEST_AMS_SIGNATURE: &str = "ZjBQdVXZxn9q0YqpGElPWN/ho5eYiFUQzbhGFdUlmYAOoVK/+iMee9wzmHCvINHzcJVH7KFs5W8Ml5S5HpvCKRN/SypUt97YFpnXJOEN512emdhfR91VNHZcWd93SfYqLaZM2TSOK/7vKT3/Xgs3BXXfTSXG18vUORPEWd4Kv9E=";

    fn two_instance_arc_message() -> String {
        format!(
            "ARC-Authentication-Results: i=2; mx.example.net; none\r\n\
             ARC-Message-Signature: i=2; a=rsa-sha256; c=simple/simple; d=example.net; s=arcsel; h=from; bh={EMPTY_BODY_SIMPLE_SHA256}; b={NEWEST_AMS_SIGNATURE}\r\n\
             ARC-Seal: i=2; a=rsa-sha256; cv=pass; d=example.net; s=arcsel; b=AAAA\r\n\
             ARC-Authentication-Results: i=1; mx.example.net; none\r\n\
             ARC-Message-Signature: i=1; a=rsa-sha256; c=simple/simple; d=example.net; s=arcsel; h=from; bh={INVALID_SHA256}; b=AAAA\r\n\
             ARC-Seal: i=1; a=rsa-sha256; cv=none; d=example.net; s=arcsel; b=AAAA\r\n\
             From: Alice <alice@example.net>\r\n\
             \r\n"
        )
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

    #[test]
    fn newest_valid_ams_passes_despite_older_forwarding_damage() {
        let raw = two_instance_arc_message();
        let result = verify_message(&StaticResolver(ARC_RSA_RECORD), raw.as_bytes());
        assert_eq!(
            result.status,
            ArcVerificationStatus::Pass,
            "最新 AMS が valid なら古い AMS の転送損傷で連鎖を fail にしない: {}",
            result.detail
        );
    }

    #[test]
    fn ams_version_tag_is_ignored() {
        // RFC 8617 §4.1.2: AMS に v= は定義されておらず、存在しても
        // 無視しなければならない (値の検査もしない)。v=2 を含む AMS が
        // 署名どおり検証できることを pin する。署名値はテスト専用鍵で
        // 独立実装の署名器 (Python + openssl) により生成した。
        let raw = format!(
            "ARC-Authentication-Results: i=1; mx.example.net; none\r\n\
             ARC-Message-Signature: i=1; v=2; a=rsa-sha256; c=simple/simple; d=example.net; s=arcsel; h=from; bh={EMPTY_BODY_SIMPLE_SHA256}; b=j7Qr51LrQHgk8xpdWRpwCES39GXh5MROUs33pZsIuWIZxzg7UOrmTgZZ4P/8Pki5tuBP/tbNFKnkGm2p4jqgedx/R+H+0a7uWpfPDASBVgSscssBm0+WUT1OE/K+gEXnFzVOlwfVMjSJ6qsWj5BBqhbUQqwvP4BPsCBpzrfVXZY=\r\n\
             ARC-Seal: i=1; a=rsa-sha256; cv=none; d=example.net; s=arcsel; b=AAAA\r\n\
             From: Alice <alice@example.net>\r\n\
             \r\n"
        );
        let result = verify_message(&StaticResolver(ARC_RSA_RECORD), raw.as_bytes());
        assert_eq!(
            result.status,
            ArcVerificationStatus::Pass,
            "AMS の v= は無視され検証が通るべき: {}",
            result.detail
        );
    }

    #[test]
    fn signed_instance_number_is_rejected() {
        // i=+1 のような符号付き値は instance 番号として受理しない
        // (Rust の parse が '+' を通してしまう型の欠陥の回帰防止)。
        // AMS 自体は有効な署名にして、'+' を受理すると Pass してしまう
        // ことを判別できる形にする。
        let raw = format!(
            "ARC-Authentication-Results: i=+1; mx.example.net; none\r\n\
             ARC-Message-Signature: i=1; a=rsa-sha256; c=simple/simple; d=example.net; s=arcsel; h=from; bh={EMPTY_BODY_SIMPLE_SHA256}; b=MnmFIYBngTpYCxHI18HrHH9PnkxQYPsM7hxd4x59XcCWF6f661OVx44dl9addqUwgS6jU3DmJY2OoQCD4P+bVbT6KYwZfZhZJp/CCPJfofP0ISZmncGjYaomSWoI1k6Q9aO6tjf41hvefRQzUDAA2fxkGxQUFmU9We1ITSGp2r8=\r\n\
             ARC-Seal: i=1; a=rsa-sha256; cv=none; d=example.net; s=arcsel; b=AAAA\r\n\
             From: Alice <alice@example.net>\r\n\
             \r\n"
        );
        let result = verify_message(&StaticResolver(ARC_RSA_RECORD), raw.as_bytes());
        assert_eq!(result.status, ArcVerificationStatus::Fail);
        assert!(
            result.detail.contains("i="),
            "i= の不正が理由であるべき: {}",
            result.detail
        );
    }

    #[test]
    fn lf_boundary_wins_over_later_crlf_boundary_in_body() {
        let raw = concat!(
            "From: a@example.com\n",
            "\n",
            "body\n",
            "ARC-Authentication-Results: i=1; mx.example; none\n",
            "ARC-Message-Signature: i=1; a=rsa-sha256; d=example.com; s=x; h=from; bh=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=; b=aaaa\n",
            "ARC-Seal: i=1; a=rsa-sha256; d=example.com; s=x; b=aaaa\n",
            "\r\n",
            "\r\n",
            "quoted message\n"
        );
        let result = verify_message(&NoDns, raw.as_bytes());
        assert_eq!(
            result.status,
            ArcVerificationStatus::None,
            "LF-only の本来の境界以降にある引用ARCヘッダを署名対象にしない: {}",
            result.detail
        );
    }
}
