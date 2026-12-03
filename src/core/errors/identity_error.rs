#[derive(Debug, thiserror::Error)]
pub enum IdentityError<E> {
	#[error("password hashing failed: {0}")]
	PasswordHash(String),
	#[error("identity store error: {0}")]
	Store(E),
}
