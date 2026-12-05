use axum::{
	http::StatusCode,
	response::{IntoResponse, Response},
};

use crate::core::errors::identity_error::IdentityError;

impl<T> IntoResponse for IdentityError<T> {
	fn into_response(self) -> Response {
		match self {
			IdentityError::UserNotFound => {
				(StatusCode::NOT_FOUND, "resource not found").into_response()
			}
			IdentityError::PasswordMismatch | IdentityError::InvalidToken => {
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
			| IdentityError::PasswordValidation(_) => {
				(StatusCode::BAD_REQUEST, "invalid request").into_response()
			}
			IdentityError::NotAllowed => {
				(StatusCode::FORBIDDEN, "operation not allowed").into_response()
			}
			IdentityError::SecurityStampMismatch => {
				(StatusCode::CONFLICT, "security state changed").into_response()
			}
			IdentityError::PasswordHash(_) | IdentityError::Store(_) => {
				(StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
			}
		}
	}
}
