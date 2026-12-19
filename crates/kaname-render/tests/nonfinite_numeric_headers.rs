fn parse_header(header: &str, value: &str) -> kaname_render::Envelope {
    let raw = format!("From: a@x.example\r\n{header}: {value}\r\n\r\nbody\r\n");
    kaname_render::parse(raw.as_bytes()).expect("fixture must parse")
}

macro_rules! nonfinite_numeric_header_test {
    ($name:ident, $header:literal, $field:ident) => {
        #[test]
        fn $name() {
            for value in ["NaN", "inf", "-inf", "1e999"] {
                let env = parse_header($header, value);
                assert!(
                    env.$field,
                    "{}: {value} は有限数値ではないため異形として検出する",
                    $header
                );
            }
            let env = parse_header($header, "1.5");
            assert!(!env.$field, "{}: 有限数値は従来どおり受理する", $header);
        }
    };
}

nonfinite_numeric_header_test!(spam_score_rejects_nonfinite, "X-Spam-Score", spam_score_bad);
nonfinite_numeric_header_test!(
    content_duration_rejects_nonfinite,
    "Content-Duration",
    content_dur_bad
);
nonfinite_numeric_header_test!(
    spamd_processing_time_rejects_nonfinite,
    "X-Spamd-Processing-Time",
    xsdpt_bad
);
nonfinite_numeric_header_test!(
    amavis_score_rejects_nonfinite,
    "X-Amavis-SpamScore",
    xamsc_bad
);
nonfinite_numeric_header_test!(rspamd_score_rejects_nonfinite, "X-Rspamd-Score", xrpsc_bad);
nonfinite_numeric_header_test!(
    barracuda_start_time_rejects_nonfinite,
    "X-Barracuda-Start-Time",
    xbctime_bad
);
nonfinite_numeric_header_test!(
    mimedefang_score_rejects_nonfinite,
    "X-MIMEDefang-Spam-Score",
    xmdsc_bad
);
