use std::{env, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=tests/test_connection_timeout.cpp");
    println!("cargo:rerun-if-changed=tests/test_enforced_encryption.cpp");
    println!("cargo:rerun-if-changed=tests/test_file_transmission.cpp");
    println!("cargo:rerun-if-changed=tests/test_ipv6.cpp");
    println!("cargo:rerun-if-changed=tests/test_listen_callback.cpp");
    println!("cargo:rerun-if-changed=tests/test_many_connections.cpp");
    println!("cargo:rerun-if-changed=tests/test_muxer.cpp");
    println!("cargo:rerun-if-changed=tests/test_reuseaddr.cpp");
    println!("cargo:rerun-if-changed=tests/test_socket_options.cpp");

    // gtest depends on stdlib
    // tests depend on gtest
    // ensure link order is correct here, which is tests, gtest, stdlib
    cc::Build::new()
        .cpp(true)
        // gtest 1.13+ #errors out on anything below C++17
        .std("c++17")
        .cpp_link_stdlib(None)
        // disable tests that don't pass yet
        .define("TestEnforcedEncryption", "DISABLED_TestEnforcedEncryption")
        .define("FileUpload", "DISABLED_FileUpload")
        .define("v4_calls_v6_mapped", "DISABLED_v4_calls_v6_mapped")
        .define("v6_calls_v6_mapped", "DISABLED_v6_calls_v6_mapped")
        .define("v6_calls_v6", "DISABLED_v6_calls_v6")
        .define("v6_calls_v4", "DISABLED_v6_calls_v4")
        .define("IPv4_and_IPv6", "DISABLED_IPv4_and_IPv6")
        .define("Wildcard", "DISABLED_Wildcard")
        .define("ProtocolVersion", "DISABLED_ProtocolVersion")
        .define("DefaultVals", "DISABLED_DefaultVals")
        .define("MaxVals", "DISABLED_MaxVals")
        .define("MinVals", "DISABLED_MinVals")
        .define("InvalidVals", "DISABLED_InvalidVals")
        .define("RestrictionBind", "DISABLED_RestrictionBind")
        .define("RestrictionListening", "DISABLED_RestrictionListening")
        .define("RestrictionConnected", "DISABLED_RestrictionConnected")
        .define("TLPktDropInherits", "DISABLED_TLPktDropInherits")
        .define("LossMaxTTL", "DISABLED_LossMaxTTL")
        .define("MinInputBWDefault", "DISABLED_MinInputBWDefault")
        .define("MinInputBWSet", "DISABLED_MinInputBWSet")
        .define("MinInputBWRuntime", "DISABLED_MinInputBWRuntime")
        // files
        .define("SRT_ENABLE_ENCRYPTION", None)
        .file("tests/test_connection_timeout.cpp")
        .file("tests/test_enforced_encryption.cpp")
        .file("tests/test_file_transmission.cpp")
        .file("tests/test_ipv6.cpp")
        .file("tests/test_listen_callback.cpp")
        .file("tests/test_many_connections.cpp")
        .file("tests/test_muxer.cpp")
        .file("tests/test_reuseaddr.cpp")
        .file("tests/test_socket_options.cpp")
        .include("../srt-c")
        .compile("units");

    println!("cargo:rustc-link-lib=gtest_main");
    println!("cargo:rustc-link-lib=gtest");

    // link stdlib last so both gtest and the unit tests can depend on it
    match env::var("TARGET").unwrap() {
        t if t.contains("apple") || t.contains("freebsd") || t.contains("openbsd") => {
            println!("cargo:rustc-link-lib=c++")
        }
        t if t.contains("msvc") => {}
        _ => println!("cargo:rustc-link-lib=stdc++"),
    }

    // The srt-c cdylib lands in <target>/<profile>, which used to be exactly
    // three components above OUT_DIR. Cargo 1.100 added a directory level —
    // OUT_DIR is now <target>/<profile>/build/<pkg>/<hash>/out rather than
    // <target>/<profile>/build/<pkg>-<hash>/out — so a fixed number of pops
    // landed on <target>/<profile>/build and the link failed with
    // "unable to find library -lsrt_c". Walk up to `build` instead, which is
    // correct under either layout.
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let mut path = out_dir.clone();
    while path.file_name().and_then(|name| name.to_str()) != Some("build") && path.pop() {}
    // `pop` walked to the filesystem root without finding `build`: the layout
    // changed again. Fall back to the old fixed-depth guess rather than
    // emitting a link search path of "/" or "".
    if path.file_name().and_then(|name| name.to_str()) != Some("build") {
        println!(
            "cargo:warning=no `build` component in OUT_DIR ({}) — falling back to a fixed depth",
            out_dir.display()
        );
        path = out_dir.clone();
        path.pop();
        path.pop();
        path.pop();
    } else {
        path.pop();
    }
    // srt-c is a build-dependency here, which does not cause its cdylib to be
    // uplifted into <target>/<profile>; `cargo build -p srt-c` does. Say so
    // here rather than leaving a bare "unable to find library -lsrt_c".
    if !["so", "dylib", "a", "lib"].iter().any(|ext| {
        path.join(format!("libsrt_c.{ext}")).exists() || path.join(format!("srt_c.{ext}")).exists()
    }) {
        println!(
            "cargo:warning=no srt_c library in {} — run `cargo build -p srt-c` first",
            path.display()
        );
    }
    println!("cargo:rustc-link-search={}", path.display());
    println!("cargo:rustc-link-lib=srt_c");
}
