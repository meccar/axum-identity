/// Why an operation failed. Later versions can add reasons, so a `match` needs a `_` arm:
///
/// ```compile_fail,E0004
/// use axum_identity::IdentityError::{self, *};
/// fn status(error: IdentityError<std::io::Error>) -> u16 {
///     match error {
///         UserNotFound => 404,
///         Busy => 503,
///         PasswordHash(_) | Store(_) => 500,
///         PasswordMismatch | InvalidToken => 401,
///         NotAllowed | LockedOut => 403,
///         PasswordValidation(_) | InvalidUserName | InvalidEmail => 400,
///         DuplicateUserName | DuplicateEmail | SecurityStampMismatch | ConcurrencyFailure => 409,
///     }
/// }
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError<E> {
	#[error("password hashing failed: {0}")]
	PasswordHash(String),
	#[error("identity store error: {0}")]
	Store(E),
	#[error("user was not found")]
	UserNotFound,
	#[error("invalid password")]
	PasswordMismatch,
	#[error("password does not meet requirements: {0:?}")]
	PasswordValidation(Vec<String>),
	#[error("invalid user name")]
	InvalidUserName,
	#[error("invalid email address")]
	InvalidEmail,
	#[error("user name is already taken")]
	DuplicateUserName,
	#[error("email address is already taken")]
	DuplicateEmail,
	#[error("user is locked out")]
	LockedOut,
	#[error("sign-in is not allowed")]
	NotAllowed,
	#[error("invalid or expired token")]
	InvalidToken,
	#[error("security stamp has changed")]
	SecurityStampMismatch,
	#[error("concurrency conflict")]
	ConcurrencyFailure,
	/// Too many passwords are waiting to be hashed. Nothing was counted or changed, so the caller
	/// may try again later. See `HashingOptions::max_waiting`.
	#[error("too many requests at the moment")]
	Busy,
}
