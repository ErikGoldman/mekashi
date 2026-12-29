//! The process in which a parser runs during the tests. `make local` uses its own program for that.

fn main() -> Result<(), parsers::SandboxError> {
    parsers::run_in_sandbox()
}
