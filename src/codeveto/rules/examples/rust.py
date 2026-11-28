"""Examples for the rust pack."""

from codeveto.rules.base import bad, good

EXAMPLES = {
    "rust/todo-macro": [
        bad(
            "src/export.rs",
            "pub fn export(format: Format) -> Result<Vec<u8>, Error> {\n"
            "    match format {\n"
            "        Format::Json => to_json(),\n"
            "        Format::Csv => todo!(),  // expect\n"
            "    }\n"
            "}\n",
            note="The CSV branch compiles and panics the first time a user picks it.",
        ),
        bad(
            "src/storage/s3.rs",
            "impl Backend for S3 {\n"
            "    fn delete(&self, key: &str) -> io::Result<()> {\n"
            '        unimplemented!("delete {key}")  // expect\n'
            "    }\n"
            "}\n",
        ),
        good(
            "src/export.rs",
            "/// Exports data. Formats still to do: `todo!()` is never used here.\n"
            "pub fn export(format: Format) -> Result<Vec<u8>, Error> {\n"
            "    match format {\n"
            "        Format::Json => to_json(),\n"
            '        Format::Csv => Err(Error::Unsupported("csv")),\n'
            "    }\n"
            "}\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn csv() {\n"
            "        todo!()\n"
            "    }\n"
            "}\n",
            note="Doc comments and #[cfg(test)] code are not reported.",
        ),
        good(
            "tests/export.rs",
            "#[test]\n"
            "fn exports_csv() {\n"
            "    todo!(\"write once CSV lands\")\n"
            "}\n",
            note="Integration tests under tests/ are test files.",
        ),
    ],
    "rust/dbg-macro": [
        bad(
            "src/parse.rs",
            "pub fn parse(input: &str) -> Vec<Token> {\n"
            "    let tokens = dbg!(lex(input));  // expect\n"
            "    tokens\n"
            "}\n",
        ),
        bad(
            "src/lib.rs",
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn adds() {\n"
            "        dbg!(super::add(1, 2));  // expect\n"
            "    }\n"
            "}\n",
            note="dbg! is a leftover in tests too.",
        ),
        good(
            "src/parse.rs",
            "pub fn parse(input: &str) -> Vec<Token> {\n"
            "    let tokens = lex(input);\n"
            '    log::debug!("tokens: {tokens:?}");\n'
            "    tokens\n"
            "}\n",
        ),
        good(
            "src/help.rs",
            'pub const HINT: &str = "use dbg!(value) to inspect a value";\n'
            "// dbg!(x) was removed\n",
            note="Inside a string or a comment it is only text.",
        ),
    ],
    "rust/unsafe-block": [
        bad(
            "src/ffi.rs",
            "pub fn pid() -> i32 {\n"
            "    unsafe { libc::getpid() }  // expect\n"
            "}\n",
        ),
        bad(
            "src/buf.rs",
            "pub fn first(v: &[u8]) -> u8 {\n"
            "    // SAFETY: callers check that v is not empty.\n"
            "    let b = unsafe {  // expect\n"
            "        *v.get_unchecked(0)\n"
            "    };\n"
            "    b\n"
            "}\n",
            note="A SAFETY comment helps the reviewer but every new block still needs one.",
        ),
        good(
            "src/buf.rs",
            "pub fn first(v: &[u8]) -> Option<u8> {\n"
            "    v.first().copied()\n"
            "}\n",
        ),
        good(
            "src/ffi.rs",
            "/// Calls into C; see `unsafe { }` rules in CONTRIBUTING.\n"
            "pub unsafe fn raw_pid() -> i32;\n"
            "unsafe impl Send for Handle {}\n",
            note="Declarations (unsafe fn, unsafe impl) are not blocks.",
        ),
    ],
    "rust/unwrap": [
        bad(
            "src/config.rs",
            "pub fn load(path: &Path) -> Config {\n"
            "    let text = fs::read_to_string(path).unwrap();  // expect\n"
            "    toml::from_str(&text).unwrap()  // expect\n"
            "}\n",
        ),
        bad(
            "src/server.rs",
            "pub fn bind(addr: &str) -> TcpListener {\n"
            "    TcpListener::bind(addr)\n"
            "        .map_err(Error::from)\n"
            "        .unwrap()  // expect\n"
            "}\n",
            note="A chained call on its own line.",
        ),
        good(
            "src/config.rs",
            "pub fn load(path: &Path) -> Result<Config, Error> {\n"
            "    let text = fs::read_to_string(path)?;\n"
            '    let port = env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(80);\n'
            '    let cfg = toml::from_str(&text).expect("config validated at startup");\n'
            "    Ok(cfg.with_port(port))\n"
            "}\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    fn loads() {\n"
            '        super::load(Path::new("x.toml")).unwrap();\n'
            "    }\n"
            "}\n",
            note="unwrap_or, expect and test code are not reported.",
        ),
        good(
            "build.rs",
            "fn main() {\n"
            '    let out = std::env::var("OUT_DIR").unwrap();\n'
            '    println!("cargo:rerun-if-changed={out}");\n'
            "}\n",
            note="A build script fails the build visibly; unwrap is the idiom there.",
        ),
    ],
    "rust/panic": [
        bad(
            "src/pool.rs",
            "pub fn get(&self, id: usize) -> &Conn {\n"
            "    match self.conns.get(id) {\n"
            "        Some(c) => c,\n"
            '        None => panic!("no connection {id}"),  // expect\n'
            "    }\n"
            "}\n",
        ),
        bad(
            "src/codec.rs",
            "fn decode(b: u8) -> Kind {\n"
            "    if b > 3 {\n"
            '        panic!["bad kind byte"];  // expect\n'
            "    }\n"
            "    KINDS[b as usize]\n"
            "}\n",
        ),
        good(
            "src/pool.rs",
            "pub fn get(&self, id: usize) -> Result<&Conn, PoolError> {\n"
            "    self.conns.get(id).ok_or(PoolError::Missing(id))\n"
            "}\n"
            "\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    #[should_panic]\n"
            "    fn missing() {\n"
            '        panic!("expected");\n'
            "    }\n"
            "}\n",
        ),
        good(
            "examples/demo.rs",
            "fn main() {\n"
            '    let arg = std::env::args().nth(1).unwrap_or_else(|| panic!("usage: demo FILE"));\n'
            '    println!("{arg}");\n'
            "}\n",
            note="Examples are small programs; panicking on bad input is fine there.",
        ),
    ],
    "rust/transmute": [
        bad(
            "src/bits.rs",
            "pub fn to_bits(x: f32) -> u32 {\n"
            "    unsafe { std::mem::transmute(x) }  // expect\n"
            "}\n",
        ),
        bad(
            "src/handle.rs",
            "pub fn from_raw(p: *const u8) -> &'static Header {\n"
            "    unsafe { mem::transmute::<*const u8, &Header>(p) }  // expect\n"
            "}\n",
            note="Turbofish form; a pointer cast to a reference with an invented lifetime.",
        ),
        good(
            "src/bits.rs",
            "pub fn to_bits(x: f32) -> u32 {\n"
            "    x.to_bits()\n"
            "}\n",
        ),
        good(
            "src/docs.rs",
            "/// Never use `mem::transmute(x)` for this; see to_bits.\n"
            "pub fn transmuted_count(xs: &[Item]) -> usize {\n"
            "    xs.iter().filter(|x| x.transmuted).count()\n"
            "}\n",
            note="Comments and names that only contain the word are not calls.",
        ),
    ],
    "rust/allow-attribute": [
        bad(
            "src/lib.rs",
            "#![allow(dead_code)]  // expect\n"
            "\n"
            "pub mod api;\n",
            note="A crate-wide allow hides every unused item.",
        ),
        bad(
            "src/api.rs",
            "#[allow(clippy::too_many_arguments)]  // expect\n"
            "pub fn create(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8, h: u8) {}\n",
        ),
        good(
            "src/api.rs",
            '#[expect(clippy::too_many_arguments, reason = "mirrors the C API")]\n'
            "pub fn create(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8, h: u8) {}\n",
            note="#[expect] warns once the lint no longer fires, so it is not reported.",
        ),
        good(
            "src/lib.rs",
            "#![deny(missing_docs)]\n"
            '//! Use `#[allow(...)]` sparingly.\n'
            "pub mod api;\n",
        ),
        good(
            "src/ffi.rs",
            "#[allow(non_camel_case_types)]\npub type c_int = i32;\n\n"
            "#[allow(non_snake_case, non_upper_case_globals)]\n"
            "pub struct stat { pub st_mode: u32 }\n",
            note="FFI bindings allow naming lints to keep C's names.",
        ),
    ],
}
