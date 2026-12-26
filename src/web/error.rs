use axum::{
	http::{StatusCode, header::RETRY_AFTER},
	response::{IntoResponse, Response},
};

use crate::core::errors::identity_error::IdentityError;

impl<T> IntoResponse for IdentityError<T> {
	fn into_response(self) -> Response {
		match self {
			IdentityError::UserNotFound => {
				(StatusCode::NOT_FOUND, "resource not found").into_response()
			}
			IdentityError::PasswordMismatch
			| IdentityError::InvalidToken
			| IdentityError::InvalidCode => {
				(StatusCode::UNAUTHORIZED, "invalid credentials").into_response()
			}
			IdentityError::LockedOut => (
				StatusCode::from_u16(423).unwrap_or(StatusCode::FORBIDDEN),
				"account is locked out",
			)
				.into_response(),
			IdentityError::DuplicateUserName
			| IdentityError::DuplicateEmail
			| IdentityError::ConcurrencyFailure => (StatusCode::CONFLICT, "conflict").into_response(),
			IdentityError::InvalidUserName
			| IdentityError::InvalidEmail
			| IdentityError::InvalidPhoneNumber
			| IdentityError::PasswordValidation(_) => {
				(StatusCode::BAD_REQUEST, "invalid request").into_response()
			}
			IdentityError::NotAllowed => {
				(StatusCode::FORBIDDEN, "operation not allowed").into_response()
			}
			IdentityError::ProofRequired => {
				(StatusCode::FORBIDDEN, "confirm your identity first").into_response()
			}
			IdentityError::SecurityStampMismatch => {
				(StatusCode::CONFLICT, "security state changed").into_response()
			}
			IdentityError::Busy => (
				StatusCode::SERVICE_UNAVAILABLE,
				[(RETRY_AFTER, "1")],
				"try again later",
			)
				.into_response(),
			IdentityError::TwoFactorNotSetUp => {
				(StatusCode::CONFLICT, "two-factor is not set up").into_response()
			}
			IdentityError::PasswordHash(_)
			| IdentityError::SecretProtection(_)
			| IdentityError::Store(_) => {
				(StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	async fn respond(error: IdentityError<&str>) -> (u16, String) {
		let response = error.into_response();
		let status = response.status().as_u16();
		let body = axum::body::to_bytes(response.into_body(), 1024)
			.await
			.unwrap();
		(status, String::from_utf8(body.to_vec()).unwrap())
	}

	#[tokio::test]
	async fn every_error_has_a_fixed_status_and_a_body_without_detail() {
		for (error, status, body) in [
			(IdentityError::UserNotFound, 404, "resource not found"),
			(IdentityError::PasswordMismatch, 401, "invalid credentials"),
			(IdentityError::InvalidToken, 401, "invalid credentials"),
			(IdentityError::InvalidCode, 401, "invalid credentials"),
			(
				IdentityError::TwoFactorNotSetUp,
				409,
				"two-factor is not set up",
			),
			(
				IdentityError::SecretProtection("secret".into()),
				500,
				"internal server error",
			),
			(IdentityError::LockedOut, 423, "account is locked out"),
			(IdentityError::DuplicateUserName, 409, "conflict"),
			(IdentityError::DuplicateEmail, 409, "conflict"),
			(IdentityError::ConcurrencyFailure, 409, "conflict"),
			(IdentityError::InvalidUserName, 400, "invalid request"),
			(IdentityError::InvalidEmail, 400, "invalid request"),
			(IdentityError::InvalidPhoneNumber, 400, "invalid request"),
			(
				IdentityError::PasswordValidation(vec!["rule".into()]),
				400,
				"invalid request",
			),
			(IdentityError::NotAllowed, 403, "operation not allowed"),
			(
				IdentityError::ProofRequired,
				403,
				"confirm your identity first",
			),
			(
				IdentityError::SecurityStampMismatch,
				409,
				"security state changed",
			),
			(
				IdentityError::PasswordHash("secret".into()),
				500,
				"internal server error",
			),
			(IdentityError::Store("secret"), 500, "internal server error"),
			(IdentityError::Busy, 503, "try again later"),
		] {
			let name = format!("{error:?}");
			assert_eq!(respond(error).await, (status, body.to_owned()), "{name}");
		}
	}

	#[test]
	fn a_busy_server_says_when_to_try_again() {
		let response = IdentityError::<()>::Busy.into_response();
		assert_eq!(response.headers()[RETRY_AFTER], "1");
	}
}
