//! The process that runs a parser program. The tests start it.

fn main() -> Result<(), parsers::SandboxError> {
    parsers::run_in_sandbox()
}
