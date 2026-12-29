//! The process that runs a parser program. The parse worker starts it.

fn main() -> Result<(), parsers::SandboxError> {
    parsers::run_in_sandbox()
}
