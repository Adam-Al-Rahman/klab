use klab::config::ClusterFile;

#[test]
fn parses_native_k0sctl_configuration_without_a_klab_inventory() {
    let source = include_str!("fixtures/native-k0sctl.yaml");
    let cluster = ClusterFile::parse(source).expect("native k0sctl configuration should parse");

    assert_eq!(cluster.name, "integration-test");
    assert_eq!(cluster.kubernetes_version, "v1.36.8+k0s.0");
    assert_eq!(cluster.api_address, "192.0.2.10");
    assert_eq!(cluster.api_port, 6443);
    assert_eq!(cluster.hosts.len(), 1);
    assert_eq!(cluster.hosts[0].private_address, "192.0.2.10");
    assert_eq!(cluster.hosts[0].ssh_address, "127.0.0.1");
    assert!(cluster.gateway_api_enabled);
}
