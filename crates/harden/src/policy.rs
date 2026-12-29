//! Whether AppArmor or SELinux holds this process to a policy: set up by
//! the Linux packages, not by [`crate::lock_down`], so it is only read.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::OnceLock;

use crate::{Check, State};

pub fn check() -> Check {
    // The first name is AppArmor's own; kernels before 5.8 have only the
    // second, which SELinux answers too.
    let label = std::fs::read_to_string("/proc/self/attr/apparmor/current");
    if let Some(c) = apparmor(&label) {
        return c;
    }
    let label = std::fs::read_to_string("/proc/self/attr/current");
    if Path::new(SELINUX).join("enforce").exists() {
        return selinux(&label.unwrap_or_default(), &selinux_mode());
    }
    apparmor(&label).unwrap_or_else(|| {
        Check::new(
            "AppArmor, SELinux",
            State::Unused,
            "This system uses neither.",
        )
    })
}

const SELINUX: &str = "/sys/fs/selinux";

/// What SELinux does with this process beyond its policy.
enum Mode {
    Enforced,
    /// It writes down what it would refuse: on the whole system, or for
    /// this type only.
    LogOnly,
    Unknown(String),
}

/// Whether SELinux enforces the policy for this process's type, or only
/// logs. Asked once: a type is seldom switched, and the question is a write,
/// which the signer's own rules refuse later.
static TYPE_ENFORCED: OnceLock<Result<bool, String>> = OnceLock::new();

/// Call it before the lock-down.
pub fn ask_first() {
    if Path::new(SELINUX).join("enforce").exists() {
        TYPE_ENFORCED.get_or_init(ask_type);
    }
}

fn ask_type() -> Result<bool, String> {
    let ask = || -> io::Result<Option<bool>> {
        let dir = Path::new(SELINUX);
        let label = std::fs::read_to_string("/proc/self/attr/current")?;
        let label = label.trim_end_matches(['\n', '\0']);
        // It is told with the answer to what the type may do to itself.
        let class = std::fs::read_to_string(dir.join("class/process/index"))?;
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.join("access"))?;
        f.write_all(format!("{label} {label} {}", class.trim()).as_bytes())?;
        let mut answer = [0; 256];
        let n = f.read(&mut answer)?;
        Ok(std::str::from_utf8(&answer[..n])
            .ok()
            .and_then(type_enforced))
    };
    match ask() {
        Ok(Some(on)) => Ok(on),
        Ok(None) => Err("unknown answer".into()),
        Err(e) => Err(e.to_string()),
    }
}

fn selinux_mode() -> Mode {
    match std::fs::read_to_string(Path::new(SELINUX).join("enforce")) {
        Err(e) => Mode::Unknown(e.to_string()),
        // The whole system only logs.
        Ok(s) if s.trim() != "1" => Mode::LogOnly,
        Ok(_) => match TYPE_ENFORCED.get_or_init(ask_type) {
            Ok(true) => Mode::Enforced,
            Ok(false) => Mode::LogOnly,
            Err(e) => Mode::Unknown(e.clone()),
        },
    }
}

/// The kernel's answer (`security/selinux/selinuxfs.c`): five numbers, then
/// the flags in hex, of which the lowest says that the type is only logged.
fn type_enforced(answer: &str) -> Option<bool> {
    let flags = answer.trim_end_matches(['\n', '\0']).split(' ').nth(5)?;
    Some(u32::from_str_radix(flags, 16).ok()? & 1 == 0)
}

/// `label`: `user:role:type` and mostly `:range`.
fn selinux(label: &str, mode: &Mode) -> Check {
    const NAME: &str = "SELinux";
    let kind = label.trim_end_matches(['\n', '\0']).split(':').nth(2);
    // The types of `packaging/linux/selinux/gallium.cil`.
    let Some(kind @ ("gallium_t" | "gallium_signer_t" | "gallium_bluetooth_t")) = kind else {
        return Check::new(
            NAME,
            State::Unused,
            "This system uses it, but not with Gallium's policy. Gallium's Linux packages bring one.",
        );
    };
    match mode {
        Mode::Enforced => Check::new(NAME, State::On, format!("On (type {kind}).")),
        Mode::LogOnly => Check::new(
            NAME,
            State::Partial,
            format!("Only writes down what it would refuse (type {kind})."),
        ),
        Mode::Unknown(e) => Check::new(
            NAME,
            State::Partial,
            format!("Set up (type {kind}), but whether it is enforced is not known: {e}."),
        ),
    }
}

/// What AppArmor says of this process: `profile (mode)`, or `unconfined`.
/// None: no AppArmor here.
fn apparmor(label: &io::Result<String>) -> Option<Check> {
    const NAME: &str = "AppArmor";
    let label = match label {
        Ok(l) => l.trim_end_matches(['\n', '\0']),
        // Without AppArmor the file is missing or cannot be read (EINVAL).
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Some(Check::new(
                NAME,
                State::Partial,
                "The system does not let Gallium see whether it is on.",
            ));
        }
        Err(_) => return None,
    };
    let none = "This system uses it, but no profile for Gallium is loaded. Gallium's Linux packages bring one.";
    if label == "unconfined" {
        return Some(Check::new(NAME, State::Unused, none));
    }
    let (profile, mode) = label.strip_suffix(')')?.rsplit_once(" (")?;
    Some(match mode {
        "enforce" => Check::new(NAME, State::On, format!("On (profile {profile}).")),
        "complain" => Check::new(
            NAME,
            State::Partial,
            format!("Only writes down what it would refuse (profile {profile})."),
        ),
        "unconfined" => Check::new(NAME, State::Unused, none),
        _ => Check::new(
            NAME,
            State::Partial,
            format!("Partly on (profile {profile}, {mode})."),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apparmor_labels() {
        let state = |l: &str| apparmor(&Ok(l.into())).map(|c| c.state);
        assert_eq!(state("gallium-signer (enforce)\n"), Some(State::On));
        assert_eq!(state("gallium (complain)\n"), Some(State::Partial));
        assert_eq!(state("a//&b (mixed)\n"), Some(State::Partial));
        assert_eq!(state("unconfined\n"), Some(State::Unused));
        assert_eq!(state("some app (unconfined)\n"), Some(State::Unused));
        // SELinux's answer in the file both use, and nonsense.
        assert_eq!(state("unconfined_u:unconfined_r:unconfined_t:s0\0"), None);
        assert_eq!(state(""), None);
        let err = |k: io::ErrorKind| apparmor(&Err(k.into())).map(|c| c.state);
        assert_eq!(err(io::ErrorKind::NotFound), None);
        assert_eq!(err(io::ErrorKind::InvalidInput), None);
        assert_eq!(err(io::ErrorKind::PermissionDenied), Some(State::Partial));
        let c = apparmor(&Ok("gallium (enforce)\n".into())).unwrap();
        assert_eq!(c.detail, "On (profile gallium).");
    }

    #[test]
    fn selinux_labels() {
        let state = |l: &str, m: Mode| selinux(l, &m).state;
        let app = "unconfined_u:unconfined_r:gallium_t:s0-s0:c0.c1023\0";
        let signer = "unconfined_u:unconfined_r:gallium_signer_t:s0";
        assert_eq!(state(app, Mode::Enforced), State::On);
        assert_eq!(state(signer, Mode::Enforced), State::On);
        assert_eq!(state(app, Mode::LogOnly), State::Partial);
        let unknown = Mode::Unknown("refused".into());
        assert_eq!(state(app, unknown), State::Partial);
        // Any other type is not Gallium's policy, nor is no answer.
        for l in [
            "unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023\0",
            "user_u:user_r:gallium_t_not:s0",
            "gallium_t:gallium_t:user_t:gallium_t",
            "gallium (enforce)\n",
            "",
        ] {
            assert_eq!(state(l, Mode::Enforced), State::Unused, "{l}");
        }
        assert_eq!(selinux(app, &Mode::Enforced).detail, "On (type gallium_t).");
        let bluetooth = "unconfined_u:unconfined_r:gallium_bluetooth_t:s0";
        assert_eq!(selinux(bluetooth, &Mode::Enforced).state, State::On);
    }

    #[test]
    fn selinux_answers() {
        assert_eq!(type_enforced("2 ffffffff 0 ffffffff 5 0"), Some(true));
        assert_eq!(type_enforced("2 ffffffff 0 ffffffff 5 1\0"), Some(false));
        assert_eq!(type_enforced("2 ffffffff 0 ffffffff 5"), None);
        assert_eq!(type_enforced("2 ffffffff 0 ffffffff 5 x"), None);
        assert_eq!(type_enforced(""), None);
    }
}
