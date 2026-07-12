//! Generate FFI bindings for nftables (libmnl/libnftnl) and journal (libsystemd).

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/nft/wrapper.h");
    println!("cargo:rerun-if-changed=src/journal/wrapper.h");

    generate_nft_bindings();
    generate_journal_bindings();
}

fn generate_nft_bindings() {
    let nftnl = pkg_config::probe_library("libnftnl")
        .expect("libnftnl not found; install libnftnl-dev (and libmnl-dev) for your distro");
    let mnl = pkg_config::probe_library("libmnl")
        .expect("libmnl not found; install libmnl-dev for your distro");

    let mut builder = bindgen::Builder::default()
        .header("src/nft/wrapper.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .default_enum_style(bindgen::EnumVariation::Consts)
        .prepend_enum_name(false)
        .allowlist_function("mnl_socket_.*")
        .allowlist_function("mnl_cb_run")
        .allowlist_function("mnl_nlmsg_.*")
        .allowlist_function("nftnl_set_.*")
        .allowlist_function("nftnl_set_elem_.*")
        .allowlist_function("nftnl_nlmsg_build_hdr")
        .allowlist_function("nftnl_batch_begin")
        .allowlist_function("nftnl_batch_end")
        .allowlist_var("NETLINK_NETFILTER")
        .allowlist_var("MNL_SOCKET_AUTOPID")
        .allowlist_var("MNL_CB_.*")
        .allowlist_var("NLM_F_.*")
        .allowlist_var("NFPROTO_.*")
        .allowlist_var("NFT_MSG_.*")
        .allowlist_var("NFTNL_SET_.*")
        .allowlist_var("NFTNL_SET_ELEM_.*")
        .allowlist_type("mnl_socket")
        .allowlist_type("mnl_nlmsg_batch")
        .allowlist_type("nlmsghdr")
        .allowlist_type("nftnl_set")
        .allowlist_type("nftnl_set_elem")
        .allowlist_type("nftnl_set_attr")
        .allowlist_type("nf_tables_msg_types")
        .blocklist_function("nftnl_table_.*")
        .blocklist_function("nftnl_chain_.*")
        .blocklist_function("nftnl_rule_.*")
        .blocklist_function("nftnl_expr_.*")
        .blocklist_function("nftnl_set_list_.*")
        .blocklist_function("nftnl_set_parse.*")
        .blocklist_function("nftnl_set_elem_parse.*")
        .blocklist_function("nftnl_set_snprintf")
        .blocklist_function("nftnl_set_fprintf")
        .blocklist_function("nftnl_set_elem_snprintf")
        .blocklist_function("nftnl_set_elem_fprintf")
        .blocklist_function("nftnl_set_clone")
        .blocklist_function("nftnl_set_elem_clone")
        .blocklist_function("nftnl_set_add_expr")
        .blocklist_function("nftnl_set_expr_foreach")
        .blocklist_function("nftnl_set_elem_add_expr")
        .blocklist_function("nftnl_set_elem_expr_foreach");

    for include in nftnl.include_paths.iter().chain(mnl.include_paths.iter()) {
        builder = builder.clang_arg(format!("-I{}", include.display()));
    }

    let bindings = builder
        .generate()
        .expect("Unable to generate libnftnl/libmnl bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("nft_bindings.rs"))
        .expect("Couldn't write nft bindings");
}

fn generate_journal_bindings() {
    let systemd = pkg_config::probe_library("libsystemd")
        .expect("libsystemd not found; install libsystemd-dev for your distro");

    let mut builder = bindgen::Builder::default()
        .header("src/journal/wrapper.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .default_enum_style(bindgen::EnumVariation::Consts)
        .prepend_enum_name(false)
        .allowlist_function("sd_journal_open")
        .allowlist_function("sd_journal_close")
        .allowlist_function("sd_journal_add_match")
        .allowlist_function("sd_journal_seek_realtime_usec")
        .allowlist_function("sd_journal_next")
        .allowlist_function("sd_journal_get_realtime_usec")
        .allowlist_function("sd_journal_get_data")
        .allowlist_var("SD_JOURNAL_LOCAL_ONLY")
        .allowlist_var("SD_JOURNAL_SYSTEM")
        .allowlist_type("sd_journal");

    for include in &systemd.include_paths {
        builder = builder.clang_arg(format!("-I{}", include.display()));
    }

    let bindings = builder
        .generate()
        .expect("Unable to generate libsystemd journal bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("journal_bindings.rs"))
        .expect("Couldn't write journal bindings");
}
