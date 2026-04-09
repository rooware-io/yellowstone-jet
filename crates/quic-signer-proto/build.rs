fn main() -> anyhow::Result<()> {
    // TODO: Audit that the environment access only happens in single-threaded code.
    unsafe { std::env::set_var("PROTOC", protobuf_src::protoc()) };
    tonic_prost_build::configure().compile_protos(&["proto/quic_signer.proto"], &["proto"])?;
    Ok(())
}
