use prost_types::{
    field_descriptor_proto::{Label, Type},
    FieldDescriptorProto,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "../proto/v2ray_stats.proto";
    println!("cargo:rerun-if-changed={proto}");
    let mut descriptors = prost_build::Config::new()
        .skip_source_info()
        .load_fds(&[proto], &["../proto"])?;
    // sing-box 1.14.3 ignores V2Ray's legacy pattern (field 1). Its additive
    // field 3 prevents reset=true from draining unrelated inbound/outbound counters.
    let query = descriptors
        .file
        .iter_mut()
        .flat_map(|file| &mut file.message_type)
        .find(|message| message.name() == "QueryStatsRequest")
        .ok_or("missing QueryStatsRequest in shared proto")?;
    if !query.field.iter().any(|field| field.name() == "patterns") {
        query.field.push(FieldDescriptorProto {
            name: Some("patterns".into()),
            number: Some(3),
            label: Some(Label::Repeated as i32),
            r#type: Some(Type::String as i32),
            ..Default::default()
        });
    }
    tonic_build::configure()
        .build_server(false)
        .compile_fds(descriptors)?;
    Ok(())
}
