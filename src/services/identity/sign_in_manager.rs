use crate::core::abstractions::PasswordVerificationResult;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::sign_in_manager::{SignInResult, TSignInManager};
use crate::core::abstractions::user_account_store::UserAccountStore;
use crate::core::config::IdentityOptions;
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;
use crate::infra::security::Argon2PasswordHasher;

use super::{IdentityManager, UserAccountManager};

#[derive(Debug, Clone)]
pub struct SignInManager<TId: IdentityId, TStore, H = Argon2PasswordHasher> {
	manager: IdentityManager<TId, TStore, H>,
}

impl<TId: IdentityId, TStore, H> SignInManager<TId, TStore, H>
where
	TStore: UserAccountStore<TId>,
	H: crate::core::abstractions::security::PasswordHasher + Clone,
{
	pub fn new(
		user_manager: UserAccountManager<TId, TStore>,
		hasher: H,
		options: IdentityOptions,
	) -> Self {
		Self {
			manager: IdentityManager::with_options(user_manager, hasher, options),
		}
	}

	pub fn identity_manager(&self) -> &IdentityManager<TId, TStore, H> {
		&self.manager
	}
}

impl<TId, TStore, H> TSignInManager<TId> for SignInManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: UserAccountStore<TId>,
	H: crate::core::abstractions::security::PasswordHasher + Clone,
{
	type Error = <TStore as Repository<UserAccount<TId>>>::Error;

	async fn password_sign_in(
		&self,
		user_name: &str,
		password: &str,
		lockout_on_failure: bool,
	) -> Result<SignInResult, IdentityError<Self::Error>> {
		let Some(mut user) = self.manager.find_by_name(user_name).await? else {
			return Ok(SignInResult::InvalidCredentials);
		};
		if self.manager.is_locked_out(&user) {
			return Ok(SignInResult::LockedOut);
		}
		if !self.can_sign_in(&user)? {
			return Ok(SignInResult::NotAllowed);
		}
		match self.manager.check_password(&user, password) {
			Ok(true) => {
				if matches!(
					self.manager.verify_password(
						password,
						user.password_hash.as_deref().unwrap_or_default(),
					),
					Ok(PasswordVerificationResult::SuccessRehashNeeded)
				) && let Ok(hash) = self.manager.hash_password(password)
				{
					user.password_hash = Some(hash);
					self.manager.update(&mut user).await?;
				}
				self.manager.reset_access_failed_count(&mut user).await?;
				if user.two_factor_enabled {
					Ok(SignInResult::RequiresTwoFactor)
				} else {
					Ok(SignInResult::Success)
				}
			}
			Ok(false) => {
				if lockout_on_failure {
					let locked = self.manager.access_failed(&mut user).await?;
					if locked {
						return Ok(SignInResult::LockedOut);
					}
				}
				Ok(SignInResult::InvalidCredentials)
			}
			Err(IdentityError::LockedOut) => Ok(SignInResult::LockedOut),
			Err(error) => Err(error),
		}
	}

	fn sign_in(
		&self,
		user: &UserAccount<TId>,
		_is_persistent: bool,
	) -> impl std::future::Future<Output = Result<SignInResult, IdentityError<Self::Error>>> + Send
	{
		let result = if self.manager.is_locked_out(user) {
			Ok(SignInResult::LockedOut)
		} else if let Ok(false) = self.can_sign_in(user) {
			Ok(SignInResult::NotAllowed)
		} else if let Err(error) = self.can_sign_in(user) {
			Err(error)
		} else if user.two_factor_enabled {
			Ok(SignInResult::RequiresTwoFactor)
		} else {
			Ok(SignInResult::Success)
		};
		std::future::ready(result)
	}

	fn can_sign_in(&self, user: &UserAccount<TId>) -> Result<bool, IdentityError<Self::Error>> {
		let options = self.manager.options().sign_in.clone();
		if options.require_confirmed_email && !user.email_confirmed {
			return Ok(false);
		}
		if options.require_confirmed_phone_number && !user.phone_number_confirmed {
			return Ok(false);
		}
		Ok(true)
	}
}
