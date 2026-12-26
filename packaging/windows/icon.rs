// Included by the build scripts of the app and the signer: gives a Windows
// program its icon. Writes the icon as a compiled resource file (.res),
// which the linker takes as it is, so no resource compiler is needed.

/// Links `ico` (made by packaging/build/icons.sh) into this package's
/// program, when that is built for Windows.
fn windows_icon(ico: &str) {
    println!("cargo:rerun-if-changed={ico}");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let file = std::fs::read(ico).expect("the icon file");
    let out = std::path::Path::new(&std::env::var_os("OUT_DIR").expect("OUT_DIR")).join("icon.res");
    std::fs::write(&out, resource(&file)).expect("icon.res");
    println!("cargo:rustc-link-arg-bins={}", out.display());
}

/// The .res file for an .ico: each picture (RT_ICON), then the group that
/// lists them (RT_GROUP_ICON).
fn resource(ico: &[u8]) -> Vec<u8> {
    const RT_ICON: u16 = 3;
    const RT_GROUP_ICON: u16 = 14;
    let u16_at = |at: usize| u16::from_le_bytes([ico[at], ico[at + 1]]);
    let u32_at = |at: usize| u32::from(u16_at(at)) | u32::from(u16_at(at + 2)) << 16;
    let count = u16_at(4);
    // An empty entry marks a 32-bit resource file.
    let mut res = entry(0, 0, &[]);
    let mut group = ico[..6].to_vec();
    for i in 1..=count {
        let at = 6 + 16 * (usize::from(i) - 1);
        let (len, start) = (u32_at(at + 8) as usize, u32_at(at + 12) as usize);
        res.extend(entry(RT_ICON, i, &ico[start..start + len]));
        // The same entry as in the .ico, with the picture's id for its place.
        group.extend(&ico[at..at + 12]);
        group.extend(i.to_le_bytes());
    }
    res.extend(entry(RT_GROUP_ICON, 1, &group));
    res
}

fn entry(kind: u16, id: u16, data: &[u8]) -> Vec<u8> {
    let mut e = Vec::new();
    e.extend((data.len() as u32).to_le_bytes());
    e.extend(32u32.to_le_bytes());
    for n in [0xffff, kind, 0xffff, id] {
        e.extend(n.to_le_bytes());
    }
    // Data version, flags, language, version, characteristics: none.
    e.extend([0; 16]);
    e.extend(data);
    e.resize(e.len().next_multiple_of(4), 0);
    e
}
