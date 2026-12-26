/// Why an operation failed. Later versions can add reasons, so a `match` needs a `_` arm:
///
/// ```compile_fail,E0004
/// use axum_identity::IdentityError::{self, *};
/// fn status(error: IdentityError<std::io::Error>) -> u16 {
///     match error {
///         UserNotFound => 404,
///         Busy => 503,
///         PasswordHash(_) | SecretProtection(_) | Store(_) => 500,
///         PasswordMismatch | InvalidToken | InvalidCode => 401,
///         NotAllowed | LockedOut | ProofRequired => 403,
///         PasswordValidation(_) | InvalidUserName | InvalidEmail | InvalidPhoneNumber => 400,
///         DuplicateUserName | DuplicateEmail | SecurityStampMismatch | ConcurrencyFailure
///         | TwoFactorNotSetUp => 409,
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
	#[error("invalid phone number")]
	InvalidPhoneNumber,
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
	/// The code of the second factor is wrong or used, or the authenticator accepts none at the moment.
	#[error("invalid code")]
	InvalidCode,
	/// There is nothing to check a code against: two-factor is off, or no authenticator is waiting for
	/// its first code, or that took too long.
	#[error("two-factor is not set up")]
	TwoFactorNotSetUp,
	/// The secret of an authenticator could not be encrypted or decrypted, for example because its key
	/// is missing. Nothing was counted.
	#[error("protecting a secret failed: {0}")]
	SecretProtection(String),
	/// The user is signed in, but last proved who they are too long ago, in an unknown way, or without
	/// the second factor that they have. Ask with `SignInManager::confirm_password`, or, for
	/// a user with two-factor on, `TwoFactorManager::confirm_identity`.
	#[error("a fresh proof of identity is required")]
	ProofRequired,
	#[error("security stamp has changed")]
	SecurityStampMismatch,
	#[error("concurrency conflict")]
	ConcurrencyFailure,
	/// Too many passwords are waiting to be hashed. Nothing was counted or changed, so the caller
	/// may try again later. See `HashingOptions::max_waiting`.
	#[error("too many requests at the moment")]
	Busy,
}
