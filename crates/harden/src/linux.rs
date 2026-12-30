//! Linux: not dumpable, and a seccomp filter for the signer.

use std::path::PathBuf;

use crate::landlock::Sockets;
use crate::{Check, State, was_applied};

/// Other processes of the same user can no longer ptrace this one or
/// open its `/proc/<pid>/mem`, `/fd` or `/environ`.
pub fn not_dumpable() -> Result<(), String> {
    // SAFETY: PR_SET_DUMPABLE takes one integer argument.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

pub fn debug_check(name: &'static str) -> Check {
    // SAFETY: PR_GET_DUMPABLE takes no arguments.
    let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
    match (dumpable, was_applied("not-dumpable")) {
        (0, _) => Check::new(
            name,
            State::On,
            "Not dumpable: other programs of this user cannot read its memory or attach a debugger (root still can).",
        ),
        (_, Some(Err(e))) => Check::new(name, State::Off, format!("Could not protect: {e}")),
        _ => Check::new(
            name,
            State::Off,
            "Other programs of this user may read its memory.",
        ),
    }
}

// Classic BPF, as seccomp runs it.
const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const RET_K: u16 = 0x06; // BPF_RET | BPF_K

// struct seccomp_data: nr, arch, instruction_pointer, args[6].
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0: u32 = 16; // low 32 bits on little-endian

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;

#[cfg(target_arch = "x86_64")]
const ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

const X32_SYSCALL_BIT: u32 = 0x4000_0000;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

/// The signer's filter: any other architecture is killed; `execve`,
/// `execveat` and `io_uring_setup` fail; `socket` works only for
/// `AF_UNIX` (X11, Wayland and D-Bus need it), every other family fails
/// with EACCES. Everything else is allowed.
fn program() -> Vec<libc::sock_filter> {
    let errno = |e: i32| stmt(RET_K, RET_ERRNO | (e as u32 & 0xffff));
    let mut p = vec![
        stmt(LD_W_ABS, OFF_ARCH),
        jump(JEQ_K, ARCH, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, OFF_NR),
    ];
    if cfg!(target_arch = "x86_64") {
        // x32 system calls reach the same kernel code under other numbers.
        p.push(jump(JSET_K, X32_SYSCALL_BIT, 0, 1));
        p.push(errno(libc::ENOSYS));
    }
    for nr in [libc::SYS_execve, libc::SYS_execveat] {
        p.push(jump(JEQ_K, nr as u32, 0, 1));
        p.push(errno(libc::EPERM));
    }
    p.push(jump(JEQ_K, libc::SYS_io_uring_setup as u32, 0, 1));
    p.push(errno(libc::ENOSYS));
    p.extend([
        jump(JEQ_K, libc::SYS_socket as u32, 1, 0),
        stmt(RET_K, RET_ALLOW),
        stmt(LD_W_ABS, OFF_ARG0),
        jump(JEQ_K, libc::AF_UNIX as u32, 0, 1),
        stmt(RET_K, RET_ALLOW),
        errno(libc::EACCES),
    ]);
    p
}

/// The system call filter, as the kernel reports it for this process.
pub fn seccomp_check() -> Check {
    const NAME: &str = "seccomp";
    let on = std::fs::read_to_string("/proc/self/status").is_ok_and(|s| {
        s.lines()
            .any(|l| l.split_whitespace().eq(["Seccomp:", "2"]))
    });
    // A container has a filter of its own: only this program's counts.
    match (on, was_applied("sandbox")) {
        (true, Some(Ok(()))) => Check::new(NAME, State::On, "On."),
        (_, Some(Err(e))) => Check::new(NAME, State::Off, format!("Could not turn on: {e}.")),
        _ => Check::new(NAME, State::Off, "Not turned on."),
    }
}

/// Mesa, the graphics driver, keeps compiled shaders in `~/.cache`, which
/// every program of this user can write. This process neither reads nor
/// writes them (the second name is the one before Mesa 21).
pub fn no_shader_cache() {
    for name in ["MESA_SHADER_CACHE_DISABLE", "MESA_GLSL_CACHE_DISABLE"] {
        // SAFETY: `lock_down` comes first in `main`, before any other
        // thread that could read the environment meanwhile.
        unsafe { std::env::set_var(name, "true") };
    }
}

/// The local services the signer needs, and whether it may also reach those
/// without a file: its window and the card reader service. On X11 it must:
/// the X library asks for the X server that way first, and gives up when
/// that is refused.
pub fn needed_sockets() -> Sockets {
    let set = |name| std::env::var_os(name).filter(|v| !v.is_empty());
    let cards = PathBuf::from("/run/pcscd");
    // As the window library chooses.
    if set("WAYLAND_DISPLAY").is_none() && set("WAYLAND_SOCKET").is_none() {
        return Sockets {
            files: vec![cards, "/tmp/.X11-unix".into()],
            nameless: true,
        };
    }
    // A name in XDG_RUNTIME_DIR, or a whole path.
    let window = set("WAYLAND_DISPLAY")
        .map(|name| PathBuf::from(set("XDG_RUNTIME_DIR").unwrap_or_default()).join(name));
    Sockets {
        files: [cards].into_iter().chain(window).collect(),
        nameless: false,
    }
}

/// No D-Bus: what would offer the window's text to screen readers finds
/// nobody to offer it to.
pub fn no_bus() {
    for name in ["DBUS_SESSION_BUS_ADDRESS", "AT_SPI_BUS_ADDRESS"] {
        // SAFETY: as in `no_shader_cache`.
        unsafe { std::env::set_var(name, "unix:path=/dev/null") };
    }
}

/// Whether the desktop's D-Bus refuses this process; `None`: there is none.
pub fn bus_refused() -> Option<bool> {
    // SAFETY: takes nothing and cannot fail.
    let user = unsafe { libc::geteuid() };
    match std::os::unix::net::UnixStream::connect(format!("/run/user/{user}/bus")) {
        Ok(_) => Some(false),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(true),
        Err(_) => None,
    }
}

/// Nothing this process starts gains privileges; required before an
/// unprivileged process may install a filter or Landlock rules.
pub fn no_new_privs() -> Result<(), String> {
    // SAFETY: PR_SET_NO_NEW_PRIVS takes one integer argument.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0 {
        Ok(())
    } else {
        Err(format!("no_new_privs: {}", std::io::Error::last_os_error()))
    }
}

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;

/// Installs `program()` on every thread of the process. It is inherited by
/// anything the process would start and can never be removed.
pub fn seccomp() -> Result<(), String> {
    let mut filter = program();
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    no_new_privs()?;
    // SAFETY: `prog` points to `filter`, which outlives the call; the
    // kernel copies the program.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &prog as *const libc::sock_fprog,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("seccomp: {}", std::io::Error::last_os_error()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every jump lands inside the program and every path ends in a return.
    #[test]
    fn filter_jumps_stay_inside() {
        let p = program();
        for (i, ins) in p.iter().enumerate() {
            if ins.code == JEQ_K || ins.code == JSET_K {
                assert!(i + 1 + (ins.jt as usize) < p.len());
                assert!(i + 1 + (ins.jf as usize) < p.len());
            }
        }
        assert_eq!(p.last().unwrap().code, RET_K);
    }

    /// In a child process (the filter cannot be removed): after the filter,
    /// AF_UNIX sockets work, internet sockets and exec do not.
    #[test]
    fn filter_blocks_network_and_exec() {
        if std::env::var_os("GALLIUM_SECCOMP_CHILD").is_some() {
            seccomp().expect("install");
            assert!(std::os::unix::net::UnixDatagram::unbound().is_ok());
            assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
            assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err());
            assert!(std::process::Command::new("/bin/true").status().is_err());
            return;
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "linux::tests::filter_blocks_network_and_exec",
                "--nocapture",
            ])
            .env("GALLIUM_SECCOMP_CHILD", "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
