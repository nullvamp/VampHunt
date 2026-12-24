fn main() {
    println!("cargo:rerun-if-env-changed=VAMPHUNT_SCRIPT_LAB_PACK");
    let mut attrs = tauri_build::Attributes::new();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let override_file = std::env::var_os("VAMPHUNT_SCRIPT_LAB_PACK");
        let pack = override_file
            .as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("target/script-lab/ScriptLab-x64.zip"));
        if override_file.is_some() || pack.exists() {
            let file = std::path::absolute(pack).expect("Script Lab pack path");
            assert!(
                file.is_file(),
                "Missing Script Lab pack at {}",
                file.display()
            );
            println!("cargo:rerun-if-changed={}", file.display());
            let rc = format!(
                "301 RCDATA \"{}\"",
                file.display().to_string().replace('\\', "/")
            );
            attrs = attrs
                .windows_attributes(tauri_build::WindowsAttributes::new().append_rc_content(rc));
        } else {
            println!("cargo:rerun-if-changed=target/script-lab");
        }
    }
    tauri_build::try_build(attrs).expect("Tauri build failed")
}
