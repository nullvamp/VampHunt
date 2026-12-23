use std::{env, fs, path::PathBuf};
fn main() {
    const ARCHIVE: &str = "sleuthkit-4.15.0.zip";
    println!("cargo:rerun-if-changed={ARCHIVE}");
    println!("cargo:rerun-if-changed=bridge.c");
    let root = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("libtsk");
    let mut archive = zip::ZipArchive::new(fs::File::open(ARCHIVE).unwrap()).unwrap();
    archive.extract(&root).unwrap();
    for cpp in [false, true] {
        let mut b = cc::Build::new();
        b.cpp(cpp).include(&root).warnings(false);
        b.includes(env::split_paths(
            &env::var_os("DEP_Z_INCLUDE").expect("zlib headers"),
        ));
        b.define("HAVE_LIBZ", "1");
        if b.get_compiler().is_like_msvc() {
            for key in [
                "NOMINMAX",
                "_CRT_SECURE_NO_DEPRECATE",
                "GUID_WINDOWS",
                "_CRT_SECURE_NO_WARNINGS",
                "WIN32",
                "NDEBUG",
                "_LIB",
            ] {
                b.define(key, None);
            }
            b.define("WINVER", "0x0601").flag("/Gy");
            if cpp {
                b.flag("/EHsc").std("c++17");
            }
        }
        if !cpp {
            b.file("bridge.c");
        }
        let suffix = if cpp { ".cpp" } else { ".c" };
        for file in archive.file_names().filter(|name| name.ends_with(suffix)) {
            b.file(root.join(file));
        }
        b.compile(if cpp { "tsk_cpp" } else { "tsk_c" });
    }
}
