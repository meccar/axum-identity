#[derive(Debug, thiserror::Error)]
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
}
