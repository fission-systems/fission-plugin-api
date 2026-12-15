use fission_plugin_sdk::{Client, HelloParams, NamespaceRef, Peer, VERSION_V1};
use std::io::Cursor;

#[test]
fn v1_client_negotiates_and_uses_typed_analysis_methods() {
    let responses = concat!(
        r#"{"version":1,"id":0,"result":{"protocol":1,"peer":{"name":"fixture","version":"0.1.0"},"namespaces":[{"name":"analysis","version":1,"methods":["functions.list","memory.read"]}],"capabilities":["functions.list","memory.read"],"limits":{"max_frame_bytes":1048576,"max_in_flight":1}}}"#,
        "\n",
        r#"{"version":1,"id":1,"result":[{"address":"0x401000","name":"main","size":6,"name_is_generic":false}]}"#,
        "\n",
        r#"{"version":1,"id":2,"result":[232,1]}"#,
        "\n"
    );
    let mut writer = Vec::new();
    let mut client = Client::v1(Cursor::new(responses.as_bytes()), &mut writer);
    let params = HelloParams::new(
        Peer {
            name: "public-api-test".into(),
            version: "0.1.0".into(),
        },
        vec![NamespaceRef {
            namespace: "analysis".into(),
            versions: vec![1],
        }],
    );
    let hello = client.hello_v1(params).unwrap();
    assert_eq!(client.version(), VERSION_V1);
    assert_eq!(hello.capabilities, ["functions.list", "memory.read"]);
    let functions = client.functions().unwrap();
    assert_eq!(functions[0].name, "main");
    assert!(!functions[0].name_is_generic);
    assert_eq!(client.read(0x401000, 2).unwrap(), [232, 1]);
    let sent = String::from_utf8(writer).unwrap();
    assert_eq!(sent.lines().count(), 3);
}
