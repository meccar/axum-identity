use subtle::ConstantTimeEq;

use crate::core::abstractions::PasswordVerificationResult;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::sign_in_manager::{SignInResult, TSignInManager};
use crate::core::abstractions::user_account_store::{SignInCompletion, UserAccountStore};
use crate::core::config::IdentityOptions;
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;
use crate::infra::security::Argon2PasswordHasher;

use super::{IdentityManager, UserAccountManager};

/// How often to start again when the user changes during a sign-in.
const MAX_TRIES: usize = 3;

type StoreError<TId, TStore> = <TStore as Repository<UserAccount<TId>>>::Error;

/// The outcome of [`SignInManager::authenticate`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInAttempt<TId> {
	pub result: SignInResult,
	/// The user as it was when the password was accepted. Present only for
	/// [`SignInResult::Success`] and [`SignInResult::RequiresTwoFactor`], so having a user is
	/// not enough to sign in: check `result` too.
	pub user: Option<UserAccount<TId>>,
}

/// Leaves out the user's password hash and stamps, so that an attempt can be logged.
impl<TId: std::fmt::Debug> std::fmt::Debug for SignInAttempt<TId> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("SignInAttempt")
			.field("result", &self.result)
			.field("user_id", &self.user.as_ref().map(|user| &user.id))
			.finish_non_exhaustive()
	}
}

impl<TId> SignInAttempt<TId> {
	fn refused(result: SignInResult) -> Self {
		Self { result, user: None }
	}
}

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

	/// Checks a user name and password, and returns the user they were checked against.
	///
	/// Success means the password, security stamp, lockout and two-factor setting were all still
	/// in force when the result was recorded. They can change right afterwards, so build the
	/// session from the returned user, keep its `security_stamp` in the session, and check it with
	/// [`Self::validate_security_stamp`] on later requests. Do not load the user again to get the
	/// stamp: after a password change that would tie the old password to the new stamp.
	///
	/// # Errors
	/// Returns [`IdentityError::ConcurrencyFailure`] if the user kept changing during the
	/// attempt, or an error if the store or the password hasher fails.
	pub async fn authenticate(
		&self,
		user_name: &str,
		password: &str,
		lockout_on_failure: bool,
	) -> Result<SignInAttempt<TId>, IdentityError<StoreError<TId, TStore>>> {
		for _ in 0..MAX_TRIES {
			let Some(mut user) = self.manager.find_by_name(user_name).await? else {
				return Ok(SignInAttempt::refused(SignInResult::InvalidCredentials));
			};
			if self.manager.is_locked_out(&user) {
				return Ok(SignInAttempt::refused(SignInResult::LockedOut));
			}
			if !self.can_sign_in(&user)? {
				return Ok(SignInAttempt::refused(SignInResult::NotAllowed));
			}
			let verification = match &user.password_hash {
				Some(hash) => self.manager.verify_password(password, hash)?,
				None => PasswordVerificationResult::Failed,
			};
			if verification == PasswordVerificationResult::Failed {
				let locked = lockout_on_failure
					&& match self.manager.access_failed(&mut user).await {
						Err(IdentityError::UserNotFound) => false,
						locked => locked?,
					};
				return Ok(SignInAttempt::refused(if locked {
					SignInResult::LockedOut
				} else {
					SignInResult::InvalidCredentials
				}));
			}
			if self.complete(&mut user).await? {
				// Only now: a refused sign-in must not take longer for the right password.
				if verification == PasswordVerificationResult::SuccessRehashNeeded {
					self.upgrade_hash(&mut user, password).await;
				}
				let result = if user.two_factor_enabled {
					SignInResult::RequiresTwoFactor
				} else {
					SignInResult::Success
				};
				return Ok(SignInAttempt {
					result,
					user: Some(user),
				});
			}
			// The user changed while the password was being checked, so start again.
		}
		Err(IdentityError::ConcurrencyFailure)
	}

	/// Accepts the sign-in unless `user` changed since it was read.
	async fn complete(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<bool, IdentityError<StoreError<TId, TStore>>> {
		// With two-factor on, only the host knows when the sign-in is complete.
		let reset_failures = !user.two_factor_enabled;
		let completion = SignInCompletion {
			now: IdentityManager::<TId, TStore, H>::seconds_since_epoch(),
			check_auto_lockout: self.manager.options().lockout.enabled,
			reset_failures,
		};
		let store = self.manager.manager().store();
		if !store
			.complete_sign_in(user, completion)
			.await
			.map_err(IdentityError::Store)?
		{
			return Ok(false);
		}
		if reset_failures {
			user.access_failed_count = 0;
			user.auto_lockout_end = None;
		}
		Ok(true)
	}

	/// Stores a hash with the current settings. The sign-in is already accepted, so a failure
	/// only means that the next one tries again.
	async fn upgrade_hash(&self, user: &mut UserAccount<TId>, password: &str) {
		let Ok(hash) = self.manager.hash_password(password) else {
			return;
		};
		let store = self.manager.manager().store();
		if matches!(store.upgrade_password_hash(user, &hash).await, Ok(true)) {
			user.password_hash = Some(hash);
		}
	}

	/// Returns the user if a session holding `security_stamp` is still valid.
	///
	/// Call it on each request, or at a short interval. `None` means the session must end: the
	/// password changed, the user is gone, or an administrator locked the account. A lockout
	/// caused by failed sign-ins does not end sessions, because anyone can cause one.
	///
	/// # Errors
	/// Returns an error if the store fails.
	pub async fn validate_security_stamp(
		&self,
		user_id: &TId,
		security_stamp: &str,
	) -> Result<Option<UserAccount<TId>>, IdentityError<StoreError<TId, TStore>>> {
		Ok(self.manager.find_by_id(user_id).await?.filter(|user| {
			let current = user
				.security_stamp
				.as_deref()
				.is_some_and(|stamp| bool::from(stamp.as_bytes().ct_eq(security_stamp.as_bytes())));
			current && !IdentityManager::<TId, TStore, H>::is_locked_by_administrator(user)
		}))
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
		self.authenticate(user_name, password, lockout_on_failure)
			.await
			.map(|attempt| attempt.result)
	}

	async fn sign_in(
		&self,
		user: &UserAccount<TId>,
		_is_persistent: bool,
	) -> Result<SignInResult, IdentityError<Self::Error>> {
		let Some(stored) = self.manager.find_by_id(&user.id).await? else {
			return Err(IdentityError::UserNotFound);
		};
		if stored.security_stamp != user.security_stamp {
			return Err(IdentityError::SecurityStampMismatch);
		}
		if self.manager.is_locked_out(&stored) {
			Ok(SignInResult::LockedOut)
		} else if !self.can_sign_in(&stored)? {
			Ok(SignInResult::NotAllowed)
		} else if stored.two_factor_enabled {
			Ok(SignInResult::RequiresTwoFactor)
		} else {
			Ok(SignInResult::Success)
		}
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
