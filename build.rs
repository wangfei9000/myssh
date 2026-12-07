//! 编译期把 `hbb/protos/*.proto` 生成到 OUT_DIR，供 `src/hbb/*_proto.rs` include。

fn main() {
    let out_dir = format!("{}/protos", std::env::var("OUT_DIR").unwrap());
    std::fs::create_dir_all(&out_dir).unwrap();
    protobuf_codegen::Codegen::new()
        .pure()
        .out_dir(&out_dir)
        .inputs(["hbb/protos/message.proto", "hbb/protos/rendezvous.proto"])
        .include("hbb/protos")
        .customize(protobuf_codegen::Customize::default().tokio_bytes(true))
        .run()
        .expect("proto codegen failed");
}
