use crate::IdentityError;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::security::PasswordHasher;
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::core::entities::UserAccount;
use crate::infra::security::BcryptPasswordHasher;

use super::UserAccountManager;

/// Default identity manager implementation.
#[derive(Debug, Clone)]
pub struct IdentityManager<TId: IdentityId, TStore, H = BcryptPasswordHasher> {
	manager: UserAccountManager<TId, TStore>,
	hasher: H,
}

impl<TId: IdentityId, TStore, H> IdentityManager<TId, TStore, H>
where
	TStore: UserAccountStore<TId>,
	H: PasswordHasher + Clone,
{
	/// Creates a new identity manager using the default password hasher.
	///
	/// # Arguments
	///
	/// * `manager` - The user account manager used for identity operations.
	///
	/// # Returns
	///
	/// A new identity manager initialized with the default password hasher.
	pub fn new(manager: UserAccountManager<TId, TStore>) -> Self
	where
		H: Default,
	{
		Self::with_hasher(manager, H::default())
	}

	/// Creates a new identity manager with a custom password hasher.
	///
	/// # Arguments
	///
	/// * `manager` - The user account manager used for identity operations.
	/// * `hasher` - The password hasher implementation.
	///
	/// # Returns
	///
	/// A new identity manager initialized with the provided password hasher.
	pub fn with_hasher(manager: UserAccountManager<TId, TStore>, hasher: H) -> Self {
		Self { manager, hasher }
	}

	/// Returns a reference to the underlying user account manager.
	pub fn manager(&self) -> &UserAccountManager<TId, TStore> {
		&self.manager
	}

	/// Returns a reference to the configured password hasher.
	pub fn hasher(&self) -> &H {
		&self.hasher
	}
}

impl<TId, TStore, H> TIdentityManager for IdentityManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: UserAccountStore<TId>,
	H: PasswordHasher + Clone,
{
	type StoreError = <TStore as Repository<UserAccount<TId>>>::Error;

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<bool, IdentityError<Self::StoreError>> {
		self.hasher
			.verify_password(password, password_hash)
			.map_err(IdentityError::PasswordHash)
	}
}
