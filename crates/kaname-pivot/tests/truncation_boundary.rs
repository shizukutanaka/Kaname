//! 回帰テスト: 1MB 切り詰め境界をマルチバイト文字が跨ぐ本文で
//! `PivotDetector::analyze` がパニックしないこと。
//!
//! 修正前は `&body[..MAX_BODY_LEN]` が文字境界を無視してスライスし、
//! 境界が文字の途中にある入力 (例: 999_999 バイト目から始まる「あ」)
//! で "byte index is not a char boundary" パニックを起こしていた。
//! 1MB 超のメール本文は攻撃者が自由に作れるため、分析経路全体を
//! 落とせる実害だった。

use kaname_pivot::PivotDetector;

fn body_with_char_at(pos: usize, ch: char) -> String {
    let mut body = "a".repeat(pos);
    body.push(ch);
    body.push_str(&"b".repeat(200));
    assert!(body.len() > 1_000_000);
    body
}

#[test]
fn multibyte_char_straddling_truncation_boundary_does_not_panic() {
    let det = PivotDetector::new();
    // 3 バイト文字が境界 (1_000_000) を跨ぐ
    let _ = det.analyze(&body_with_char_at(999_999, 'あ'));
    // 2 バイト文字が境界を跨ぐ
    let _ = det.analyze(&body_with_char_at(999_999, 'é'));
    // 4 バイト文字が境界を跨ぐ
    let _ = det.analyze(&body_with_char_at(999_998, '🦀'));
    // 文字が境界ちょうどで終わる (境界自体は安全なケース)
    let _ = det.analyze(&body_with_char_at(999_997, 'あ'));
}

#[test]
fn oversized_ascii_body_is_still_analyzed() {
    let det = PivotDetector::new();
    // 上限以内に電話番号を含む大きな本文は従来どおり検出できる
    let mut body = "a".repeat(500_000);
    body.push_str(" call me at 090-1234-5678 ");
    body.push_str(&"b".repeat(600_000));
    let pivots = det.analyze(&body);
    assert!(
        !pivots.is_empty(),
        "上限超の本文でも先頭 1MB 内の pivot は検出されるべき"
    );
}
