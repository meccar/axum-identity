use std::error::Error;
use std::future::Future;

/// Encrypts the secrets of authenticator apps before they are stored.
///
/// Anyone who reads such a secret can compute the codes, so the database must not be enough: the key
/// has to be kept elsewhere. `SecretKeys`, with the feature `mfa`, is an implementation. Write
/// another one to use a key service.
///
/// There is deliberately none that stores plain text.
pub trait SecretProtector: Send + Sync + 'static {
	type Error: Error + Send + Sync + 'static;

	/// Encrypts `plain`, with authentication. `context` says what it is and whose. It is not secret, but
	/// [`Self::unprotect`] must fail with any other, so that nobody can copy a value to another user.
	///
	/// At most 2048 characters. Encrypting the same input twice must not give the same text.
	fn protect(
		&self,
		context: &[u8],
		plain: &[u8],
	) -> impl Future<Output = Result<String, Self::Error>> + Send;

	/// Decrypts what [`Self::protect`] returned for the same context.
	fn unprotect(
		&self,
		context: &[u8],
		stored: &str,
	) -> impl Future<Output = Result<Vec<u8>, Self::Error>> + Send;

	/// Whether `stored` should be encrypted again, because its key is being replaced. That happens
	/// when the user next enters a code.
	fn is_outdated(&self, stored: &str) -> bool {
		let _ = stored;
		false
	}
}
