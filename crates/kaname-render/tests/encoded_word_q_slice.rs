#[test]
fn encoded_re_subject_multibyte_after_q_escape_does_not_panic() {
    let raw = "Subject: =?utf-8?Q?x=€?=\r\n\r\nbody\r\n";
    assert!(!kaname_render::has_encoded_re_subject(raw.as_bytes()));
    let _ = kaname_render::parse(raw.as_bytes());
}

#[test]
fn encoded_re_subject_ascii_q_payload_still_decodes() {
    let raw = "Subject: =?utf-8?Q?Re=3A_notice?=\r\n\r\nbody\r\n";
    assert!(kaname_render::has_encoded_re_subject(raw.as_bytes()));
}
