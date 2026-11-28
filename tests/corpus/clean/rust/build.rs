use std::env;
use std::fs;
use std::path::Path;

fn main() {
    let out_dir = env::var("OUT_DIR").unwrap();
    let version = env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    let dest = Path::new(&out_dir).join("version.rs");
    fs::write(&dest, format!("pub const VERSION: &str = {version:?};\n")).unwrap();
    println!("cargo:rerun-if-changed=build.rs");
}
