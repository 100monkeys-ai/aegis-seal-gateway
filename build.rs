fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path().expect("failed to locate protoc");
    // SAFETY: build scripts run single-process for this crate and setting PROTOC is required by tonic-prost-build.
    unsafe {
        std::env::set_var("PROTOC", protoc);
    }

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set");
    let manifest_path = std::path::Path::new(&manifest_dir);
    let vendored_dir = manifest_path.join("proto-vendor").join("aegis");
    let vendored_proto = vendored_dir.join("seal_gateway.proto");
    // aegis-proto is a Carbon submodule tree at vendor/aegis-proto (ADR-0197 O3);
    // a packaged crate carries only proto-vendor/aegis.
    let submodule_dir = manifest_path
        .join("vendor")
        .join("aegis-proto")
        .join("proto");
    let submodule_proto = submodule_dir.join("seal_gateway.proto");

    let (proto_dir, proto_file) = if submodule_proto.exists() {
        (submodule_dir, submodule_proto)
    } else if vendored_proto.exists() {
        (vendored_dir, vendored_proto)
    } else {
        panic!("seal_gateway.proto not found in vendor/aegis-proto/proto or proto-vendor/aegis");
    };

    let proto_text = std::fs::read_to_string(&proto_file).expect("read seal_gateway.proto");
    if !proto_text.contains("string server_url = 8;")
        || !proto_text.contains("repeated Header credential_headers = 9;")
        || !proto_text.contains("string server_url = 3;")
        || !proto_text.contains("repeated Header credential_headers = 4;")
        || !proto_text.contains("SealedCredential sealed_credential = 8;")
        || !proto_text.contains("string security_context = 9;")
    {
        panic!(
            "seal_gateway.proto at {} does not carry the ADR-158 server_url and ADR-167 sealed_credential and \
             security_context contracts; vendor/aegis-proto must be repos/aegis-proto at cut migrate-1-aegis-proto or later",
            proto_file.display()
        );
    }

    tonic_prost_build::configure()
        .build_server(true)
        .build_client(false)
        .compile_protos(
            &[proto_file.to_str().expect("proto path is not valid UTF-8")],
            &[proto_dir.to_str().expect("include dir is not valid UTF-8")],
        )
        .expect("failed to compile seal_gateway.proto");

    println!("cargo:rerun-if-changed={}", proto_file.display());
}
