use subtle::ConstantTimeEq;

use crate::core::abstractions::authorization_store::AuthorizationStore;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::security_token_store::SecurityTokenStore;
use crate::core::abstractions::session_authenticator::SessionAuthenticator;
use crate::core::abstractions::sign_in_manager::{SignInResult, TSignInManager};
use crate::core::abstractions::user_account_store::{SignInCompletion, UserAccountStore};
use crate::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use crate::core::authorization::Principal;
use crate::core::config::IdentityOptions;
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;
use crate::core::security_token::{SecretToken, TokenPurpose, hash_token};
use crate::infra::security::Argon2PasswordHasher;

use super::{IdentityManager, UserAccountManager};

/// How often to start again when the user changes during a sign-in.
const MAX_TRIES: usize = 3;

type StoreError<TId, TStore> = <TStore as Repository<UserAccount<TId>>>::Error;

/// Why [`SignInManager::authenticate`] refused an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignInFailure {
	UnknownUser,
	/// The password is wrong, or the user has none.
	WrongPassword,
	/// The stored password hash cannot be read, so no password works. Reset the password.
	DamagedHash,
	/// The user is locked out, perhaps because of this attempt. This says nothing about the
	/// password.
	LockedOut,
	/// The password is right, but a confirmation that the options require is missing.
	NotAllowed,
}

/// The outcome of [`SignInManager::authenticate`].
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInAttempt<TId> {
	/// Safe to show to the caller: it says no more about an account than the password they gave
	/// entitles them to. Never [`SignInResult::LockedOut`].
	pub result: SignInResult,
	/// Why the attempt was refused, for logs and alerts. **Never show it to the caller**, also not as
	/// a different message or status code: it tells which users exist.
	pub failure: Option<SignInFailure>,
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
			.field("failure", &self.failure)
			.field("user_id", &self.user.as_ref().map(|user| &user.id))
			.finish_non_exhaustive()
	}
}

impl<TId> SignInAttempt<TId> {
	fn refused(failure: SignInFailure) -> Self {
		Self {
			result: match failure {
				SignInFailure::NotAllowed => SignInResult::NotAllowed,
				_ => SignInResult::InvalidCredentials,
			},
			failure: Some(failure),
			user: None,
		}
	}
}

#[derive(Debug, Clone)]
pub struct SignInManager<TId: IdentityId, TStore, H = Argon2PasswordHasher> {
	manager: IdentityManager<TId, TStore, H>,
}

impl<TId: IdentityId, TStore, H> SignInManager<TId, TStore, H>
where
	TStore: UserAccountStore<TId>,
	H: PasswordHasher + Clone + 'static,
{
	/// Reads the user again, and refuses a copy from before a security change.
	async fn read_current(
		&self,
		user: &UserAccount<TId>,
	) -> Result<UserAccount<TId>, IdentityError<StoreError<TId, TStore>>> {
		let stored = self.manager.find_by_id(&user.id).await?;
		let stored = stored.ok_or(IdentityError::UserNotFound)?;
		if stored.security_stamp != user.security_stamp {
			return Err(IdentityError::SecurityStampMismatch);
		}
		Ok(stored)
	}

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
	/// An unknown user, a wrong password and a locked account all give
	/// [`SignInResult::InvalidCredentials`] after one hash and the same statements, so that the caller
	/// cannot find out who has an account. A stored hash with other settings than the hasher's still
	/// takes a different time. [`SignInAttempt::failure`] has the real reason, for your logs.
	/// [`SignInResult::NotAllowed`] is returned only for the right password.
	///
	/// Success means the password, security stamp, lockout and two-factor setting were all still
	/// in force when the result was recorded. They can change right afterwards, so pass the
	/// returned user to [`Self::create_session`], which then refuses it. Do not load the user again:
	/// after a password change that would start a session for someone who knows only the old one.
	///
	/// If you keep sessions of your own, store the returned user's `security_stamp` in them, and
	/// check it with [`Self::validate_security_stamp`] on later requests.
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
		// Kept for the next round, so that no attempt checks the same hash twice.
		let mut checked: Option<(String, PasswordVerificationResult)> = None;
		let mut damaged = false;
		for round in 0..MAX_TRIES {
			// In a later round, the refused `complete` has taken the place of a counted failure.
			let imitate_failure = lockout_on_failure && round == 0;
			let Some(mut user) = self.manager.find_by_name(user_name).await? else {
				if checked.is_none() {
					self.manager.pretend_to_verify(password).await?;
				}
				return self
					.refuse_uncounted(SignInFailure::UnknownUser, imitate_failure)
					.await;
			};
			let verification = match (&user.password_hash, checked.take()) {
				(Some(hash), Some((old, result))) if *hash == old => result,
				(Some(hash), _) => self.verify(password, hash, &mut damaged).await?,
				(None, before) => {
					if before.is_none() {
						self.manager.pretend_to_verify(password).await?;
					}
					PasswordVerificationResult::Failed
				}
			};
			// Not before the check above: a quick answer would show that the user exists.
			if self.manager.is_locked_out(&user) {
				return self
					.refuse_uncounted(SignInFailure::LockedOut, imitate_failure)
					.await;
			}
			if verification == PasswordVerificationResult::Failed {
				let locked = lockout_on_failure
					&& match self.manager.access_failed(&mut user).await {
						Err(IdentityError::UserNotFound) => false,
						locked => locked?,
					};
				return Ok(SignInAttempt::refused(if locked {
					SignInFailure::LockedOut
				} else if damaged {
					SignInFailure::DamagedHash
				} else {
					SignInFailure::WrongPassword
				}));
			}
			let allowed = self.can_sign_in(&user)?;
			// Also if the answer is `NotAllowed`: it confirms the password, so a lockout must stop it.
			if self.complete(&mut user, allowed).await? {
				if !allowed {
					return Ok(SignInAttempt::refused(SignInFailure::NotAllowed));
				}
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
					failure: None,
					user: Some(user),
				});
			}
			// The user changed while the password was being checked, so start again.
			checked = user.password_hash.map(|hash| (hash, verification));
		}
		Err(IdentityError::ConcurrencyFailure)
	}

	/// Checks a password. A stored hash that cannot be read counts as a wrong password and takes as
	/// long, because an error would show that the user exists. If the hasher does not work at all,
	/// this fails, as it does for an unknown user.
	async fn verify(
		&self,
		password: &str,
		hash: &str,
		damaged: &mut bool,
	) -> Result<PasswordVerificationResult, IdentityError<StoreError<TId, TStore>>> {
		let result = self.manager.verify_password_async(password, hash).await;
		*damaged = result.is_err();
		if *damaged {
			self.manager.pretend_to_verify(password).await?;
			return Ok(PasswordVerificationResult::Failed);
		}
		result
	}

	/// Refuses an attempt that counts for nobody, with the statements that a wrong password needs.
	async fn refuse_uncounted(
		&self,
		failure: SignInFailure,
		imitate_failure: bool,
	) -> Result<SignInAttempt<TId>, IdentityError<StoreError<TId, TStore>>> {
		if imitate_failure {
			let mut nobody = UserAccount::create("");
			match self.manager.access_failed(&mut nobody).await {
				Ok(_) | Err(IdentityError::UserNotFound) => {}
				Err(error) => return Err(error),
			}
		}
		Ok(SignInAttempt::refused(failure))
	}

	/// Accepts the password unless `user` changed since it was read. `allowed` is whether the user
	/// may sign in with it.
	async fn complete(
		&self,
		user: &mut UserAccount<TId>,
		allowed: bool,
	) -> Result<bool, IdentityError<StoreError<TId, TStore>>> {
		// With two-factor on, only the host knows when the sign-in is complete.
		let reset_failures = allowed && !user.two_factor_enabled;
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

	/// Stores a hash with the current settings, also if the password no longer meets the policy:
	/// keeping the old hash would not make it better. The sign-in is already accepted, so a failure
	/// only means that the next one tries again.
	async fn upgrade_hash(&self, user: &mut UserAccount<TId>, password: &str) {
		let Ok(hash) = self.manager.hash_unchecked(password).await else {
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

impl<TId, TStore, H> SignInManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: SecurityTokenStore<TId>,
	H: PasswordHasher + Clone + 'static,
{
	/// Starts a session for a user who has just proved who they are, and returns its token.
	///
	/// Pass the user returned by [`Self::authenticate`]. The session ends after
	/// `TokenOptions::session_lifetime_secs`, or as soon as it is revoked, the password, email
	/// address, two-factor setting or security stamp changes, an administrator locks the user, or the
	/// user is deleted. An automatic lockout does not matter here.
	///
	/// This does not check a password. Never call it with a user found by name alone.
	///
	/// # Errors
	/// Returns [`IdentityError::NotAllowed`] if two-factor is on, because the second step is still
	/// missing: see [`Self::create_session_after_two_factor`]. Also `NotAllowed` if a required
	/// confirmation is missing, [`IdentityError::LockedOut`], [`IdentityError::UserNotFound`],
	/// [`IdentityError::SecurityStampMismatch`] if `user` is out of date, or a store error.
	pub async fn create_session(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		self.issue_session(user, false).await
	}

	/// Like [`Self::create_session`], for a user whose password **and** second factor the host has
	/// verified. This crate has no second factor of its own and cannot check either here.
	///
	/// Between the two steps, keep the user ID and the `security_stamp` of the user returned by
	/// [`Self::authenticate`] on the server. Do not take the ID from the second request: then a code
	/// alone would be enough. Load the user with [`Self::validate_security_stamp`].
	///
	/// # Errors
	/// The same as [`Self::create_session`], except for two-factor.
	pub async fn create_session_after_two_factor(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		self.issue_session(user, true).await
	}

	async fn issue_session(
		&self,
		user: &UserAccount<TId>,
		two_factor_verified: bool,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		let stored = self.read_current(user).await?;
		// Not an automatic lockout: strangers can cause one, and the user has proved who they are.
		if IdentityManager::<TId, TStore, H>::is_locked_by_administrator(&stored) {
			return Err(IdentityError::LockedOut);
		}
		if !self.can_sign_in(&stored)? || (stored.two_factor_enabled && !two_factor_verified) {
			return Err(IdentityError::NotAllowed);
		}
		let lifetime = self.manager.options().token.session_lifetime_secs;
		self.manager
			.issue_token(user, TokenPurpose::Session, lifetime)
			.await
	}

	/// Returns the owner of a session, or `None` if the session is not valid.
	///
	/// # Errors
	/// Returns an error if the store fails. Treat that as not signed in.
	pub async fn find_session_user(
		&self,
		token: &str,
	) -> Result<Option<UserAccount<TId>>, IdentityError<StoreError<TId, TStore>>> {
		let owner = self
			.manager
			.manager()
			.store()
			.find_token_owner(
				&hash_token(TokenPurpose::Session, token),
				TokenPurpose::Session,
				IdentityManager::<TId, TStore, H>::seconds_since_epoch(),
			)
			.await
			.map_err(IdentityError::Store)?;
		Ok(owner
			.filter(|user| !IdentityManager::<TId, TStore, H>::is_locked_by_administrator(user)))
	}

	/// Signs out: ends one session. Returns `false` if there was none.
	///
	/// # Errors
	/// Returns an error if the store fails. The session is then still valid.
	pub async fn revoke_session(
		&self,
		token: &str,
	) -> Result<bool, IdentityError<StoreError<TId, TStore>>> {
		let hash = hash_token(TokenPurpose::Session, token);
		let store = self.manager.manager().store();
		store
			.revoke_token(&hash, TokenPurpose::Session)
			.await
			.map_err(IdentityError::Store)
	}

	/// Signs the user out everywhere, and returns how many sessions were deleted.
	///
	/// A sign-in that finishes at the same moment can start a new session. If the password may be
	/// known to someone else, change it instead.
	///
	/// # Errors
	/// Returns an error if the store fails. The sessions are then still valid.
	pub async fn revoke_sessions(
		&self,
		user_id: &TId,
	) -> Result<u64, IdentityError<StoreError<TId, TStore>>> {
		let store = self.manager.manager().store();
		store
			.revoke_tokens(user_id, TokenPurpose::Session)
			.await
			.map_err(IdentityError::Store)
	}
}

impl<TId, TStore, H> SessionAuthenticator for SignInManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: SecurityTokenStore<TId> + AuthorizationStore<TId> + Clone + 'static,
	H: PasswordHasher + Clone + 'static,
{
	type Id = TId;
	type Error = StoreError<TId, TStore>;

	/// Reads the user, roles and claims from the database each time, so a removed role or a
	/// revoked session takes effect with the next request.
	async fn authenticate_session(
		&self,
		token: &str,
	) -> Result<Option<Principal<TId>>, IdentityError<Self::Error>> {
		let Some(user) = self.find_session_user(token).await? else {
			return Ok(None);
		};
		let store = self.manager.manager().store();
		let roles = store.find_role_names(&user.id).await;
		let claims = store.find_claims(&user.id).await;
		Ok(Some(Principal::new(
			&user,
			roles.map_err(IdentityError::Store)?,
			claims.map_err(IdentityError::Store)?,
		)))
	}
}

impl<TId, TStore, H> TSignInManager<TId> for SignInManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: UserAccountStore<TId>,
	H: PasswordHasher + Clone + 'static,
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
		let stored = self.read_current(user).await?;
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
