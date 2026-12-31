use siem_contracts::InterfaceError;
use siem_contracts::decisions::ProgramFailure;

#[derive(Debug, thiserror::Error)]
pub enum SignInError {
    #[error("Sign in first")]
    NoSession,
    #[error("Another page asked for this, so nothing was done")]
    ForeignPage,
    #[error("Only admins can do this")]
    AdminsOnly,
    /// The same for a name that does not exist, so that nobody can find out who has an account.
    #[error("The name or the password is wrong")]
    WrongPassword,
    #[error("Too many tries. Wait 15 minutes, or ask somebody for a link to a new password")]
    TooManyTries,
    #[error("Too many people sign in at this moment. Try again")]
    Busy,
    #[error(transparent)]
    Refused(#[from] Refusal),
    #[error("{0}")]
    NotPossible(String),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error("alarm: a decision about a sign-in failed, so nobody gets in: {0}")]
    Program(#[from] ProgramFailure),
}

/// Why somebody does not get in who came back from another place, or with a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("This link does not work any more. Ask for a new one")]
    LinkUsed,
    #[error("This sign-in took too long, or was started in another browser. Try again")]
    NotStartedHere,
    #[error("The provider did not confirm who you are. The log of the server says why")]
    NotConfirmed,
    #[error(
        "You are not allowed in here yet. Ask an admin to add your address or a group of yours"
    )]
    NotAllowed,
    #[error(
        "Your address is the name of another account here, and nobody but its owner gets in with it"
    )]
    NameTaken,
    #[error("Your account is disabled")]
    Disabled,
}

impl Refusal {
    pub const ALL: [Self; 6] = [
        Self::LinkUsed,
        Self::NotStartedHere,
        Self::NotConfirmed,
        Self::NotAllowed,
        Self::NameTaken,
        Self::Disabled,
    ];

    /// For the address of the sign-in page. A text in there could be anybody's.
    pub fn code(self) -> &'static str {
        match self {
            Self::LinkUsed => "link-used",
            Self::NotStartedHere => "not-started-here",
            Self::NotConfirmed => "not-confirmed",
            Self::NotAllowed => "not-allowed",
            Self::NameTaken => "name-taken",
            Self::Disabled => "disabled",
        }
    }
}
