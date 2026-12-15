use fission_plugin_protocol::{
    address, codes, parse_address, Error, Function, HelloParams, NamespaceRef, Peer,
};

fn next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

#[test]
fn canonical_addresses_roundtrip_for_generated_values() {
    let mut state = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..20_000 {
        let value = next(&mut state);
        let text = address(value);
        assert_eq!(parse_address(&text).unwrap(), value);
        assert_eq!(text, format!("0x{value:x}"));
    }
}

#[test]
fn error_normalization_is_total_and_idempotent() {
    let samples = [
        "",
        "future_code",
        "cancelled",
        "resource_exhausted",
        "not_found",
    ];
    for code in samples.iter().chain(codes::ALL) {
        let normalized = codes::normalize(code);
        assert!(codes::ALL.contains(&normalized));
        assert_eq!(codes::normalize(normalized), normalized);
        let error = Error::new(code, "detail").with_data(serde_json::json!({"n": 1}));
        let normalized_error = error.normalized();
        assert!(codes::ALL.contains(&normalized_error.code.as_str()));
        assert_eq!(normalized_error.message, "detail");
        assert_eq!(normalized_error.data, Some(serde_json::json!({"n": 1})));
    }
}

#[test]
fn generated_functions_and_hello_params_roundtrip_through_json() {
    let mut state = 0x1234_5678_9abc_def0;
    for index in 0..1000u64 {
        let raw = next(&mut state);
        let function = Function::new(address(raw), format!("fn_{index}"), raw % 64);
        let encoded = serde_json::to_vec(&function).unwrap();
        let decoded: Function = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, function);
    }
    let params = HelloParams::new(
        Peer {
            name: "property-test".into(),
            version: "0.1.0".into(),
        },
        vec![NamespaceRef {
            namespace: "analysis".into(),
            versions: vec![1],
        }],
    );
    let encoded = serde_json::to_vec(&params).unwrap();
    assert_eq!(
        serde_json::from_slice::<HelloParams>(&encoded).unwrap(),
        params
    );
}
