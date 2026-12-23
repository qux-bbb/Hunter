fn main() {
    println!("cargo:rerun-if-changed=hunter.ico.rc");
    println!("cargo:rerun-if-changed=../../assets/hunter.ico");

    #[cfg(windows)]
    embed_resource::compile("hunter.ico.rc", embed_resource::NONE)
        .manifest_optional()
        .expect("failed to embed the Hunter Windows icon resource");
}
