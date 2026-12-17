//! Linux seccomp filters that deny a list of system calls with a chosen errno.
//!
//! The filter is a classic BPF program. It kills the process when the system call arrived under
//! an architecture other than the one it was built for, and it denies x32 system calls on
//! x86_64, so a denied call cannot be reached through another ABI. rustix has no seccomp API,
//! so the filter is installed with `prctl(2)`, which is the only unsafe call in this module.

#![allow(unsafe_code)] // Installs the filter with prctl(2), which rustix does not wrap; see the SAFETY comment in `install`.

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("the seccomp filter is only built for x86_64 and aarch64");

#[cfg(not(target_endian = "little"))]
compile_error!(
    "the ioctl request filter reads the low word of an argument, which needs little-endian"
);

use std::io;
use std::num::NonZeroU16;
use std::os::unix::process::CommandExt;
use std::process::Command;

/// System calls that [`deny_syscalls`] can block. Each variant is the call named after it in
/// `syscalls(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Syscall {
    /// `openat2(2)`.
    Openat2,
    /// `mount(2)`.
    Mount,
    /// `umount2(2)`.
    Umount2,
    /// `pivot_root(2)`.
    PivotRoot,
    /// `chroot(2)`.
    Chroot,
    /// `move_mount(2)`.
    MoveMount,
    /// `open_tree(2)`.
    OpenTree,
    /// `mount_setattr(2)`.
    MountSetattr,
    /// `fsopen(2)`.
    Fsopen,
    /// `fsconfig(2)`.
    Fsconfig,
    /// `fsmount(2)`.
    Fsmount,
    /// `fspick(2)`.
    Fspick,
    /// `open_by_handle_at(2)`.
    OpenByHandleAt,
    /// `unshare(2)`.
    Unshare,
    /// `setns(2)`.
    Setns,
    /// `bpf(2)`.
    Bpf,
    /// `perf_event_open(2)`.
    PerfEventOpen,
    /// `userfaultfd(2)`.
    Userfaultfd,
    /// `ptrace(2)`.
    Ptrace,
    /// `process_vm_readv(2)`.
    ProcessVmReadv,
    /// `process_vm_writev(2)`.
    ProcessVmWritev,
    /// `pidfd_open(2)`.
    PidfdOpen,
    /// `pidfd_getfd(2)`.
    PidfdGetfd,
    /// `kcmp(2)`.
    Kcmp,
    /// `keyctl(2)`.
    Keyctl,
    /// `add_key(2)`.
    AddKey,
    /// `request_key(2)`.
    RequestKey,
    /// `kexec_load(2)`.
    KexecLoad,
    /// `kexec_file_load(2)`.
    KexecFileLoad,
    /// `init_module(2)`.
    InitModule,
    /// `finit_module(2)`.
    FinitModule,
    /// `delete_module(2)`.
    DeleteModule,
    /// `reboot(2)`.
    Reboot,
    /// `syslog(2)`.
    Syslog,
    /// `io_uring_setup(2)`.
    IoUringSetup,
    /// `io_uring_enter(2)`.
    IoUringEnter,
    /// `io_uring_register(2)`.
    IoUringRegister,
    /// `settimeofday(2)`.
    Settimeofday,
    /// `clock_settime(2)`.
    ClockSettime,
    /// `clock_adjtime(2)`.
    ClockAdjtime,
    /// `adjtimex(2)`.
    Adjtimex,
    /// `sethostname(2)`.
    Sethostname,
    /// `setdomainname(2)`.
    Setdomainname,
    /// `acct(2)`.
    Acct,
    /// `swapon(2)`.
    Swapon,
    /// `swapoff(2)`.
    Swapoff,
    /// `quotactl(2)`.
    Quotactl,
    /// `close_range(2)`.
    CloseRange,
    /// `prctl(2)`.
    Prctl,
    /// `prlimit64(2)`.
    Prlimit64,
}

impl Syscall {
    /// The system call number for the architecture this crate is built for.
    fn number(self) -> u32 {
        // Linux system call numbers are small non-negative constants, so the cast is lossless.
        match self {
            Self::Openat2 => libc::SYS_openat2 as u32,
            Self::Mount => libc::SYS_mount as u32,
            Self::Umount2 => libc::SYS_umount2 as u32,
            Self::PivotRoot => libc::SYS_pivot_root as u32,
            Self::Chroot => libc::SYS_chroot as u32,
            Self::MoveMount => libc::SYS_move_mount as u32,
            Self::OpenTree => libc::SYS_open_tree as u32,
            Self::MountSetattr => libc::SYS_mount_setattr as u32,
            Self::Fsopen => libc::SYS_fsopen as u32,
            Self::Fsconfig => libc::SYS_fsconfig as u32,
            Self::Fsmount => libc::SYS_fsmount as u32,
            Self::Fspick => libc::SYS_fspick as u32,
            Self::OpenByHandleAt => libc::SYS_open_by_handle_at as u32,
            Self::Unshare => libc::SYS_unshare as u32,
            Self::Setns => libc::SYS_setns as u32,
            Self::Bpf => libc::SYS_bpf as u32,
            Self::PerfEventOpen => libc::SYS_perf_event_open as u32,
            Self::Userfaultfd => libc::SYS_userfaultfd as u32,
            Self::Ptrace => libc::SYS_ptrace as u32,
            Self::ProcessVmReadv => libc::SYS_process_vm_readv as u32,
            Self::ProcessVmWritev => libc::SYS_process_vm_writev as u32,
            Self::PidfdOpen => libc::SYS_pidfd_open as u32,
            Self::PidfdGetfd => libc::SYS_pidfd_getfd as u32,
            Self::Kcmp => libc::SYS_kcmp as u32,
            Self::Keyctl => libc::SYS_keyctl as u32,
            Self::AddKey => libc::SYS_add_key as u32,
            Self::RequestKey => libc::SYS_request_key as u32,
            Self::KexecLoad => libc::SYS_kexec_load as u32,
            Self::KexecFileLoad => KEXEC_FILE_LOAD,
            Self::InitModule => libc::SYS_init_module as u32,
            Self::FinitModule => libc::SYS_finit_module as u32,
            Self::DeleteModule => libc::SYS_delete_module as u32,
            Self::Reboot => libc::SYS_reboot as u32,
            Self::Syslog => libc::SYS_syslog as u32,
            Self::IoUringSetup => libc::SYS_io_uring_setup as u32,
            Self::IoUringEnter => libc::SYS_io_uring_enter as u32,
            Self::IoUringRegister => libc::SYS_io_uring_register as u32,
            Self::Settimeofday => libc::SYS_settimeofday as u32,
            Self::ClockSettime => libc::SYS_clock_settime as u32,
            Self::ClockAdjtime => libc::SYS_clock_adjtime as u32,
            Self::Adjtimex => libc::SYS_adjtimex as u32,
            Self::Sethostname => libc::SYS_sethostname as u32,
            Self::Setdomainname => libc::SYS_setdomainname as u32,
            Self::Acct => libc::SYS_acct as u32,
            Self::Swapon => libc::SYS_swapon as u32,
            Self::Swapoff => libc::SYS_swapoff as u32,
            Self::Quotactl => libc::SYS_quotactl as u32,
            Self::CloseRange => libc::SYS_close_range as u32,
            Self::Prctl => libc::SYS_prctl as u32,
            Self::Prlimit64 => libc::SYS_prlimit64 as u32,
        }
    }
}

/// Denies `syscalls` for the calling thread and for every process it starts later.
///
/// A denied call returns `errno` without running. Every other call is allowed. The filter
/// cannot be removed, so the denial lasts as long as the thread and its descendants. The call
/// first sets `no_new_privs`, which the kernel requires before an unprivileged thread may
/// install a filter; that setting is also permanent.
///
/// # Errors
///
/// Returns the OS error when `no_new_privs` cannot be set, and when the kernel rejects the
/// filter. The kernel rejects a filter with more than 4096 instructions with `EINVAL`. Returns
/// an [`io::ErrorKind::InvalidInput`] error, whose source is the length conversion error, when
/// the filter has more than `u16::MAX` instructions. Nothing is denied after an error.
pub fn deny_syscalls(syscalls: &[Syscall], errno: NonZeroU16) -> io::Result<()> {
    install_denial(&mut filter_program(syscalls, errno))
}

/// The `ioctl(2)` request that pushes a byte into a terminal's input queue. A guest that could
/// issue it would type into the terminal of whoever started carcel.
// libc declares the request as `c_ulong` on glibc and as `c_int` on musl. Both hold 0x5412, so
// the cast to the filter's `u32` width is lossless.
pub const TIOCSTI: u32 = libc::TIOCSTI as u32;

/// Denies every `ioctl(2)` call whose request is `request` for the calling thread and for every
/// process it starts later.
///
/// The request is the kernel's `unsigned int` command, so the filter compares the low 32 bits of
/// the second argument, which is the width the kernel reads. A denied call returns `errno`
/// without running. Every other call is allowed, including `ioctl` with other requests. Every x32
/// system call is denied too, because an x32 `ioctl` carries its own number and would skip the
/// check. The denial lasts as long as the thread and its descendants, as for [`deny_syscalls`].
///
/// # Errors
///
/// Returns the same errors as [`deny_syscalls`]. Nothing is denied after an error.
pub fn deny_ioctl(request: u32, errno: NonZeroU16) -> io::Result<()> {
    install_denial(&mut ioctl_program(request, errno))
}

/// Restricts a command's child before it executes its image.
///
/// Fork, vfork and non-thread clone return `errno`; clone3 returns ENOSYS so glibc can
/// fall back to clone. Thread clones with namespace flags are also denied. The restriction
/// persists across exec, but execve and execveat remain allowed: the guest can replace its
/// image with another executable in its filesystem view. Runtimes that do not fall back from
/// clone3 may not be able to create threads.
///
/// # Errors
///
/// This function performs no fallible work. Errors installing the filter are reported by the
/// subsequent command spawn.
pub fn deny_child_process_creation(command: &mut Command, errno: NonZeroU16) {
    restrict_child(command, process_program(errno));
}

/// Restricts a command's child so it cannot create a namespace. Unlike
/// [`deny_child_process_creation`], it still forks and starts threads.
///
/// A clone whose flags include a namespace flag, or any flag above the low 32 bits, returns
/// `errno`. clone3 returns ENOSYS so glibc falls back to clone, because clone3 passes its flags
/// in memory that the filter cannot read. `unshare(2)` and `setns(2)` are not covered; deny them
/// with [`deny_syscalls`]. As for [`deny_child_process_creation`], the restriction persists across
/// exec.
///
/// # Errors
///
/// This function performs no fallible work. Errors installing the filter are reported by the
/// subsequent command spawn.
pub fn deny_namespace_creation(command: &mut Command, errno: NonZeroU16) {
    restrict_child(command, namespace_program(errno));
}

/// Installs `program` in the child that `command` starts, before the child executes its image.
fn restrict_child(command: &mut Command, mut program: Vec<libc::sock_filter>) {
    // SAFETY: The program is built before fork and contains only plain data. The hook only
    // sets no_new_privs and installs that fixed-size program; its successful path allocates
    // nothing and takes no locks. The fixed program fits the filter length field. Standard
    // Command has no safe hook between fork and exec, and filtering the parent would prevent
    // it from spawning the guest.
    unsafe { command.pre_exec(move || install_denial(&mut program)) };
}

fn process_program(errno: NonZeroU16) -> Vec<libc::sock_filter> {
    let deny = libc::SECCOMP_RET_ERRNO | u32::from(errno.get());
    let mut program = prologue(deny);
    #[cfg(target_arch = "x86_64")]
    program.extend([
        jump(BPF_JEQ_K, libc::SYS_fork as u32, 0, 1),
        statement(BPF_RET_K, deny),
        jump(BPF_JEQ_K, libc::SYS_vfork as u32, 0, 1),
        statement(BPF_RET_K, deny),
    ]);
    program.extend([
        jump(BPF_JEQ_K, libc::SYS_clone3 as u32, 0, 1),
        statement(BPF_RET_K, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
        jump(BPF_JEQ_K, libc::SYS_clone as u32, 0, 7),
        statement(BPF_LD_W_ABS, CLONE_FLAGS_LOW_OFFSET),
        jump(BPF_JSET_K, 0x0001_0000, 0, 3),
        jump(BPF_JSET_K, CLONE_NAMESPACE_FLAGS, 2, 0),
        statement(BPF_LD_W_ABS, CLONE_FLAGS_HIGH_OFFSET),
        jump(BPF_JEQ_K, 0, 1, 0),
        statement(BPF_RET_K, deny),
        statement(BPF_RET_K, libc::SECCOMP_RET_ALLOW),
        statement(BPF_RET_K, libc::SECCOMP_RET_ALLOW),
    ]);
    program
}

/// Builds the BPF program for [`deny_namespace_creation`]. It differs from [`process_program`]
/// by allowing fork and clone calls without namespace flags, so the child can still run commands.
fn namespace_program(errno: NonZeroU16) -> Vec<libc::sock_filter> {
    let deny = libc::SECCOMP_RET_ERRNO | u32::from(errno.get());
    let mut program = prologue(deny);
    program.extend([
        jump(BPF_JEQ_K, libc::SYS_clone3 as u32, 0, 1),
        statement(BPF_RET_K, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32),
        jump(BPF_JEQ_K, libc::SYS_clone as u32, 0, 5),
        statement(BPF_LD_W_ABS, CLONE_FLAGS_LOW_OFFSET),
        jump(BPF_JSET_K, CLONE_NAMESPACE_FLAGS, 2, 0),
        statement(BPF_LD_W_ABS, CLONE_FLAGS_HIGH_OFFSET),
        jump(BPF_JEQ_K, 0, 1, 0),
        statement(BPF_RET_K, deny),
        statement(BPF_RET_K, libc::SECCOMP_RET_ALLOW),
    ]);
    program
}

/// Sets `no_new_privs` and installs `program` as the calling thread's filter.
fn install_denial(program: &mut [libc::sock_filter]) -> io::Result<()> {
    rustix::thread::set_no_new_privs(true)
        .map_err(io::Error::from)
        .and_then(|()| install(program))
}

/// Builds the BPF program that denies `syscalls`. Its instructions are checked in order, so the
/// architecture and system call number are loaded once and each denied call costs two
/// instructions.
fn filter_program(syscalls: &[Syscall], errno: NonZeroU16) -> Vec<libc::sock_filter> {
    let deny = libc::SECCOMP_RET_ERRNO | u32::from(errno.get());
    let mut program = prologue(deny);
    for syscall in syscalls {
        program.push(jump(BPF_JEQ_K, syscall.number(), 0, 1));
        program.push(statement(BPF_RET_K, deny));
    }
    program.push(statement(BPF_RET_K, libc::SECCOMP_RET_ALLOW));
    program
}

/// Builds the BPF program that denies `ioctl` requests equal to `request`. The rule compares
/// the request with the low word of the second argument, so it costs one load and two jumps.
fn ioctl_program(request: u32, errno: NonZeroU16) -> Vec<libc::sock_filter> {
    let deny = libc::SECCOMP_RET_ERRNO | u32::from(errno.get());
    let mut program = prologue(deny);
    program.extend([
        jump(BPF_JEQ_K, SYS_IOCTL, 0, 3),
        statement(BPF_LD_W_ABS, IOCTL_REQUEST_OFFSET),
        jump(BPF_JEQ_K, request, 0, 1),
        statement(BPF_RET_K, deny),
        statement(BPF_RET_K, libc::SECCOMP_RET_ALLOW),
    ]);
    program
}

/// Builds the checks that every filter starts with: the architecture, then the x32 guard. The
/// system call number is left in the accumulator for the rules that follow.
fn prologue(deny: u32) -> Vec<libc::sock_filter> {
    let mut program = vec![
        statement(BPF_LD_W_ABS, ARCH_OFFSET),
        jump(BPF_JEQ_K, AUDIT_ARCH, 1, 0),
        statement(BPF_RET_K, libc::SECCOMP_RET_KILL_PROCESS),
        statement(BPF_LD_W_ABS, NR_OFFSET),
    ];
    program.extend(x32_guard(deny));
    program
}

#[cfg(target_arch = "x86_64")]
fn x32_guard(deny: u32) -> [libc::sock_filter; 2] {
    [
        jump(BPF_JGE_K, X32_SYSCALL_BIT, 0, 1),
        statement(BPF_RET_K, deny),
    ]
}

#[cfg(not(target_arch = "x86_64"))]
fn x32_guard(_deny: u32) -> [libc::sock_filter; 0] {
    []
}

/// Installs `program` as the calling thread's filter.
fn install(program: &mut [libc::sock_filter]) -> io::Result<()> {
    let len = u16::try_from(program.len())
        .map_err(|source| io::Error::new(io::ErrorKind::InvalidInput, source))?;
    let filter = libc::sock_fprog {
        len,
        filter: program.as_mut_ptr(),
    };
    // SAFETY: `PR_SET_SECCOMP` with `SECCOMP_MODE_FILTER` reads one `sock_fprog` through the
    // third argument. `filter` lives on this stack frame until `prctl` returns, and its `filter`
    // pointer addresses `len` instructions in `program`, which is borrowed for the same span.
    // The kernel copies the program before returning, so nothing it reads outlives the call. The
    // remaining arguments are integers, and no memory is written through them.
    let result = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::c_ulong::from(libc::SECCOMP_MODE_FILTER),
            std::ptr::from_ref(&filter),
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
const KEXEC_FILE_LOAD: u32 = libc::SYS_kexec_file_load as u32;
// libc leaves this constant out for the musl aarch64 target. 294 is the asm-generic number that
// aarch64 uses, and the same value libc defines for the gnu target.
#[cfg(target_arch = "aarch64")]
const KEXEC_FILE_LOAD: u32 = 294;

const BPF_LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
const BPF_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_JSET_K: u16 = 0x45; // BPF_JMP | BPF_JSET | BPF_K
#[cfg(target_arch = "x86_64")]
const BPF_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

/// Offset of `seccomp_data.nr`, the system call number.
const NR_OFFSET: u32 = 0;
/// Offset of `seccomp_data.arch`.
const ARCH_OFFSET: u32 = 4;
/// Offset of `seccomp_data.args[1]`, the second argument. Its low word is the `ioctl` request,
/// which is the first four bytes of the argument on the little-endian targets built here.
const IOCTL_REQUEST_OFFSET: u32 = 24;
/// The `ioctl` system call number, which the request filter matches. Linux system call numbers
/// are small non-negative constants, so the cast is lossless.
const SYS_IOCTL: u32 = libc::SYS_ioctl as u32;
/// Namespace flags of `clone(2)`: CLONE_NEWTIME, CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS,
/// CLONE_NEWIPC, CLONE_NEWUSER, CLONE_NEWPID and CLONE_NEWNET.
const CLONE_NAMESPACE_FLAGS: u32 = 0x7e02_0080;
/// Offset of the low 32 bits of `clone(2)` flags, which are `seccomp_data.args[0]`.
const CLONE_FLAGS_LOW_OFFSET: u32 = 16;
/// Offset of the high 32 bits of `clone(2)` flags, which are `seccomp_data.args[0]`.
const CLONE_FLAGS_HIGH_OFFSET: u32 = 20;
/// Set in the number of every x32 system call on x86_64.
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

const fn statement(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}
