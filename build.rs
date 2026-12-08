//! 编译期把 `hbb/protos/*.proto` 生成到 OUT_DIR，供 `src/hbb/*_proto.rs` include。

fn main() {
    // 将生成的 Rust 代码放到 Cargo 分配的 OUT_DIR/protos，不污染源码树
    let out_dir = format!("{}/protos", std::env::var("OUT_DIR").unwrap());
    std::fs::create_dir_all(&out_dir).unwrap();
    protobuf_codegen::Codegen::new()
        // 使用纯 Rust 解析器，无需外部 protoc 二进制
        .pure()
        .out_dir(&out_dir)
        .inputs(["hbb/protos/message.proto", "hbb/protos/rendezvous.proto"])
        .include("hbb/protos")
        // 生成的 bytes 字段使用 bytes::Bytes，减少序列化/反序列化拷贝
        .customize(protobuf_codegen::Customize::default().tokio_bytes(true))
        .run()
        .expect("proto codegen failed");
}
