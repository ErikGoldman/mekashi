use std::io::{self, Read, Write};

use rustix::process::{Resource, Rlimit, setrlimit};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch, apply_filter};
use siem_contracts::raw_object::RawRecord;

use super::frames::{LENGTH_BYTES, MAX_REPLY_BYTES, READY, length_of, prefix};
use crate::runtime::Parser;

/// Enough for the largest body with the shortest lines.
const MAX_MEMORY_BYTES: u64 = 3 << 30;

/// Reading and writing the pipes that are already open, memory, and the end of the process. Opening a file or a
/// connection, starting a program and everything else kills the process.
const ALLOWED_SYSTEM_CALLS: [i64; 21] = [
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_mprotect,
    libc::SYS_madvise,
    libc::SYS_brk,
    libc::SYS_futex,
    libc::SYS_clock_gettime,
    libc::SYS_getrandom,
    libc::SYS_sched_yield,
    libc::SYS_sigaltstack,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_restart_syscall,
    libc::SYS_exit,
    libc::SYS_exit_group,
    // To stop itself after an error.
    libc::SYS_getpid,
    libc::SYS_gettid,
];

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("a limit was not accepted: {0}")]
    Limit(#[from] rustix::io::Errno),
    #[error("the filter of system calls was not accepted: {0}")]
    Filter(#[from] seccompiler::Error),
    #[error("the filter of system calls is wrong: {0}")]
    BadFilter(#[from] seccompiler::BackendError),
}

/// The main function of the process that a [`Sandbox`](super::Sandbox) starts. Ends when its input ends.
pub fn run_in_sandbox() -> Result<(), SandboxError> {
    // The message could repeat a log.
    std::panic::set_hook(Box::new(|_| {}));
    give_up_rights()?;
    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    write_frame(&mut output, READY)?;
    let source = read_frame(&mut input)?;
    let compiled = Parser::compile(&String::from_utf8_lossy(&source));
    let report = compiled.as_ref().map(|_| ()).map_err(String::clone);
    write_json(&mut output, &report)?;
    let Ok(parser) = compiled else {
        return Ok(());
    };
    loop {
        let header = read_frame(&mut input)?;
        let body = read_frame(&mut input)?;
        write_json(&mut output, &parser.parse(&RawRecord { header, body }))?;
    }
}

/// There is no way back, also not for the process itself.
fn give_up_rights() -> Result<(), SandboxError> {
    let at_most = |bytes| Rlimit {
        current: Some(bytes),
        maximum: Some(bytes),
    };
    setrlimit(Resource::As, at_most(MAX_MEMORY_BYTES))?;
    setrlimit(Resource::Core, at_most(0))?;
    let rules = ALLOWED_SYSTEM_CALLS.map(|call| (call, Vec::new()));
    let filter = SeccompFilter::new(
        rules.into_iter().collect(),
        SeccompAction::KillProcess,
        SeccompAction::Allow,
        TargetArch::x86_64,
    )?;
    let filter: BpfProgram = filter.try_into()?;
    Ok(apply_filter(&filter)?)
}

fn read_frame(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut length = [0; LENGTH_BYTES];
    input.read_exact(&mut length)?;
    let mut frame = vec![0; length_of(length, usize::MAX)?];
    input.read_exact(&mut frame)?;
    Ok(frame)
}

fn write_json(output: &mut impl Write, reply: &impl serde::Serialize) -> io::Result<()> {
    let reply = serde_json::to_vec(reply)?;
    if reply.len() > MAX_REPLY_BYTES {
        let refusal: Result<(), &str> = Err("the program returned too much");
        return write_frame(output, &serde_json::to_vec(&refusal)?);
    }
    write_frame(output, &reply)
}

fn write_frame(output: &mut impl Write, frame: &[u8]) -> io::Result<()> {
    output.write_all(&prefix(frame))?;
    output.write_all(frame)?;
    output.flush()
}
