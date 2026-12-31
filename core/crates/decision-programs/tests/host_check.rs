use std::fs;
use std::os::unix::fs::symlink;
use std::time::Duration;

use decision_programs::{HostProblem, built_programs, check_host};

const TIME_LIMIT: Duration = Duration::from_secs(20);

#[tokio::test]
async fn this_machine_passes() {
    let host = check_host(&built_programs(), TIME_LIMIT).await.unwrap();
    assert!((1..=4).contains(&host.processor_level));
    assert!(
        host.kernel
            .starts_with(|first: char| first.is_ascii_digit())
    );
}

#[tokio::test]
async fn a_wrong_or_missing_program_is_a_problem() {
    let folder = tempfile::tempdir().unwrap();
    let programs = folder.path();
    for program in fs::read_dir(built_programs()).unwrap() {
        let program = program.unwrap();
        symlink(program.path(), programs.join(program.file_name())).unwrap();
    }
    check_host(programs, TIME_LIMIT).await.unwrap();

    for replaced in ["case_status", "scorer"] {
        let built = built_programs();
        fs::remove_file(programs.join(replaced)).unwrap();
        let missing = check_host(programs, TIME_LIMIT).await;
        assert!(
            matches!(missing, Err(HostProblem::NoAnswer { program, .. }) if program == replaced)
        );

        fs::create_dir(programs.join(replaced)).unwrap();
        let other = built.join("raw_retention/raw_retention");
        symlink(other, programs.join(replaced).join(replaced)).unwrap();
        let wrong = check_host(programs, TIME_LIMIT).await;
        assert!(
            matches!(wrong, Err(HostProblem::WrongAnswer { program, .. }) if program == replaced)
        );

        fs::remove_dir_all(programs.join(replaced)).unwrap();
        symlink(built.join(replaced), programs.join(replaced)).unwrap();
    }
}
