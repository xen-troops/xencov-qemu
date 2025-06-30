use std::env;
use std::path::PathBuf;

fn main() {
    // Tell cargo to watch for QEMU_HEADER variable
    println!("cargo::rerun-if-env-changed=QEMU_HEADER");

    // Check if user provided path to QEMU API header
    let qemu_header_env = env::var("QEMU_HEADER");
    let qemu_header = qemu_header_env.unwrap_or_else(|_| {
	println!("cargo::warning=QEMU_HEADER environment variable is not specified. Defaulting to '/usr/include/qemu-plugin.h'");
	"/usr/include/qemu-plugin.h".to_string()
    });

    let bindings = bindgen::Builder::default()
        .clang_arg("-I/usr/include/glib-2.0")
        .clang_arg("-I/usr/lib/glib-2.0/include/")
        // The input header we would like to generate
        // bindings for.
        .header(qemu_header)
        // Tell cargo to invalidate the built crate whenever any of the
    // included header files changed.
	.allowlist_item("qemu_plugin.*")
	.allowlist_item("g_byte_array.*")
	.allowlist_item("g_array_.*")
	.allowlist_var("QEMU_PLUGIN_VERSION")
	.blocklist_function("qemu_plugin_install")
	.blocklist_var("qemu_plugin_version")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        // Finish the builder and generate the bindings.
        .generate()
        // Unwrap the Result and panic on failure.
        .expect("Unable to generate bindings");

    // Write the bindings to the $OUT_DIR/bindings.rs file.
    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("bindings.rs"))
        .expect("Couldn't write bindings!");
}
