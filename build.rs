//! Generate FFI bindings for nftables, IPSET netlink (libmnl), and journal (libsystemd).

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/nft/wrapper.h");
    println!("cargo:rerun-if-changed=src/ipset/wrapper.h");
    println!("cargo:rerun-if-changed=src/journal/wrapper.h");

    generate_nft_bindings();
    generate_ipset_bindings();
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
        .allowlist_function("mnl_attr_.*")
        .allowlist_function("nftnl_set_.*")
        .allowlist_function("nftnl_set_elem_.*")
        .allowlist_function("nftnl_nlmsg_build_hdr")
        .allowlist_function("nftnl_batch_begin")
        .allowlist_function("nftnl_batch_end")
        .allowlist_var("NETLINK_NETFILTER")
        .allowlist_var("MNL_SOCKET_AUTOPID")
        .allowlist_var("MNL_CB_.*")
        .allowlist_var("NLM_F_.*")
        .allowlist_var("NLA_F_.*")
        .allowlist_var("NFNETLINK_V0")
        .allowlist_var("NFPROTO_.*")
        .allowlist_var("NFT_MSG_.*")
        .allowlist_var("NFTNL_SET_.*")
        .allowlist_var("NFTNL_SET_ELEM_.*")
        .allowlist_type("mnl_socket")
        .allowlist_type("mnl_nlmsg_batch")
        .allowlist_type("nlmsghdr")
        .allowlist_type("nlattr")
        .allowlist_type("nfgenmsg")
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

fn generate_ipset_bindings() {
    // IPSET UAPI only — libmnl symbols come from nft bindings (shared NETLINK_NETFILTER stack).
    let builder = bindgen::Builder::default()
        .header("src/ipset/wrapper.h")
        .parse_callbacks(Box::new(bindgen::CargoCallbacks::new()))
        .default_enum_style(bindgen::EnumVariation::Consts)
        .prepend_enum_name(false)
        .allowlist_var("NFNL_SUBSYS_IPSET")
        .allowlist_var("NFPROTO_.*")
        // Element ops + LIST only (ADR-0001: do not create/destroy sets).
        .allowlist_var("IPSET_PROTOCOL")
        .allowlist_var("IPSET_MAXNAMELEN")
        .allowlist_var("IPSET_CMD_LIST")
        .allowlist_var("IPSET_CMD_ADD")
        .allowlist_var("IPSET_CMD_DEL")
        .allowlist_var("IPSET_ATTR_PROTOCOL")
        .allowlist_var("IPSET_ATTR_SETNAME")
        .allowlist_var("IPSET_ATTR_TYPENAME")
        .allowlist_var("IPSET_ATTR_FAMILY")
        .allowlist_var("IPSET_ATTR_DATA")
        .allowlist_var("IPSET_ATTR_ADT")
        .allowlist_var("IPSET_ATTR_IP")
        .allowlist_var("IPSET_ATTR_TIMEOUT")
        .allowlist_var("IPSET_ATTR_CADT_FLAGS")
        .allowlist_var("IPSET_ATTR_IPADDR_IPV4")
        .allowlist_var("IPSET_FLAG_WITH_COUNTERS")
        .allowlist_var("IPSET_FLAG_WITH_SKBINFO")
        .allowlist_var("IPSET_ERR_EXIST")
        .allowlist_type("ipset_cmd")
        .allowlist_type("ipset_errno")
        .allowlist_type("ipset_cadt_flags");

    let bindings = builder
        .generate()
        .expect("Unable to generate IPSET UAPI bindings");

    let out_path = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out_path.join("ipset_bindings.rs"))
        .expect("Couldn't write ipset bindings");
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
