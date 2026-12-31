use aws_runtime::retries::classifiers::{THROTTLING_ERRORS, TRANSIENT_ERRORS};
use aws_sdk_s3::config::http::HttpResponse;
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use siem_contracts::{ErrorKind, InterfaceError};

/// What AWS says when credentials ran out or the clock is wrong. Both can heal without a new message.
const PASSING_ERRORS: [&str; 4] = [
    "ExpiredToken",
    "ExpiredTokenException",
    "RequestExpired",
    "RequestTimeTooSkewed",
];

/// Never returns `not_found`. A missing table or bucket would look like a missing record.
pub fn interface_error<E: ProvideErrorMetadata>(
    error: SdkError<E, HttpResponse>,
) -> InterfaceError {
    match &error {
        SdkError::ConstructionFailure(_) => {
            InterfaceError::new(ErrorKind::Permanent, "AWS cannot get this request")
        }
        SdkError::ServiceError(refusal) => {
            let code = refusal.err().code().unwrap_or("no error code");
            let status = refusal.raw().status().as_u16();
            let message = refusal.err().message().unwrap_or("no message");
            InterfaceError::new(
                kind_of(code, status),
                format!("AWS answered {status} {code}: {message}"),
            )
        }
        _ => InterfaceError::new(ErrorKind::Retryable, "no answer from AWS"),
    }
}

pub fn has_code<E: ProvideErrorMetadata>(error: &SdkError<E, HttpResponse>, code: &str) -> bool {
    error
        .as_service_error()
        .is_some_and(|refusal| refusal.code() == Some(code))
}

fn kind_of(code: &str, status: u16) -> ErrorKind {
    let is_passing = [THROTTLING_ERRORS, TRANSIENT_ERRORS, &PASSING_ERRORS]
        .iter()
        .any(|codes| codes.contains(&code));
    match (code, status) {
        ("PreconditionFailed" | "ConditionalCheckFailedException", _) => ErrorKind::Conflict,
        _ if is_passing => ErrorKind::Retryable,
        // S3 answers 409 if two writers meet, before it knows who wins.
        (_, 409 | 429 | 500..) => ErrorKind::Retryable,
        (_, 401 | 403) => ErrorKind::Denied,
        _ if code.contains("AccessDenied") => ErrorKind::Denied,
        _ => ErrorKind::Permanent,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_refusal_has_its_kind() {
        for (code, status, kind) in [
            ("PreconditionFailed", 412, ErrorKind::Conflict),
            ("ConditionalRequestConflict", 409, ErrorKind::Retryable),
            ("ConditionalCheckFailedException", 400, ErrorKind::Conflict),
            ("ThrottlingException", 400, ErrorKind::Retryable),
            (
                "ProvisionedThroughputExceededException",
                400,
                ErrorKind::Retryable,
            ),
            ("SlowDown", 503, ErrorKind::Retryable),
            ("InternalServerError", 500, ErrorKind::Retryable),
            ("ExpiredToken", 400, ErrorKind::Retryable),
            ("RequestTimeTooSkewed", 403, ErrorKind::Retryable),
            ("AccessDenied", 403, ErrorKind::Denied),
            ("AccessDeniedException", 400, ErrorKind::Denied),
            ("ResourceNotFoundException", 400, ErrorKind::Permanent),
            ("NoSuchBucket", 404, ErrorKind::Permanent),
            ("ValidationException", 400, ErrorKind::Permanent),
        ] {
            assert_eq!(kind_of(code, status), kind, "{code}");
        }
    }
}
