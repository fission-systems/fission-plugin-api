use fission_plugin_protocol::{
    codes, find_namespace, negotiate_protocol, Error, HelloParams, HelloV1Result, NamespaceRef,
    Peer, VersionRange,
};
use serde_json::json;

#[test]
fn v1_hello_negotiates_analysis_namespace() {
    let request: HelloParams = serde_json::from_value(json!({
        "protocol": {"min": 1, "max": 1},
        "peer": {"name": "test", "version": "0.1.0"},
        "wants": [{"namespace": "analysis", "versions": [1]}],
        "offers": [],
        "limits": {"max_frame_bytes": 1048576, "max_in_flight": 1}
    }))
    .unwrap();
    assert_eq!(negotiate_protocol(&request.protocol, 1, 1).unwrap(), 1);
    let result: HelloV1Result = serde_json::from_value(json!({
        "protocol": 1,
        "peer": {"name": "fixture", "version": "0.1.0"},
        "namespaces": [{
            "name": "analysis", "version": 1,
            "methods": ["functions.list"], "notifications": [], "features": {}
        }],
        "capabilities": ["functions.list"],
        "limits": {"max_frame_bytes": 1048576, "max_in_flight": 1}
    }))
    .unwrap();
    let namespace = find_namespace(&result.namespaces, "analysis", 1).unwrap();
    assert_eq!(namespace.methods, ["functions.list"]);
    assert!(find_namespace(&result.namespaces, "analysis", 2).is_none());
}

#[test]
fn public_negotiation_and_error_helpers_are_consistent() {
    let range = VersionRange { min: 1, max: 1 };
    assert_eq!(negotiate_protocol(&range, 1, 1).unwrap(), 1);
    assert_eq!(
        negotiate_protocol(&VersionRange { min: 2, max: 2 }, 1, 1)
            .unwrap_err()
            .code,
        codes::VERSION_MISMATCH
    );
    let error = Error::new("future", "newer").normalized();
    assert_eq!(error.code, codes::BACKEND);
    assert_eq!(error.message, "newer");
    let wanted = NamespaceRef {
        namespace: "analysis".into(),
        versions: vec![1],
    };
    assert_eq!(wanted.namespace, "analysis");
    let peer = Peer {
        name: "p".into(),
        version: "1".into(),
    };
    assert_eq!(peer.name, "p");
}
