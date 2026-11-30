fn main() -> Result<(), cbindgen::Error> {
    cbindgen::generate(env!("CARGO_MANIFEST_DIR"))?
        .write_to_file(concat!(env!("CARGO_MANIFEST_DIR"), "/include/fcp_ffi.h"));
    Ok(())
}
