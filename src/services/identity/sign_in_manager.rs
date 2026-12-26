use std::time::Duration;

use subtle::ConstantTimeEq;
use ulid::Ulid;

use crate::core::abstractions::authorization_store::AuthorizationStore;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::security::PasswordValidator;
use crate::core::abstractions::session_authenticator::SessionAuthenticator;
use crate::core::abstractions::session_store::{
	IdleExtension, NewSession, SessionEmailChange, SessionPasswordChange, SessionRenewal,
	SessionStore, StoredSession,
};
use crate::core::abstractions::sign_in_manager::{SignInResult, TSignInManager};
use crate::core::abstractions::user_account_store::{SignInCompletion, UserAccountStore};
use crate::core::abstractions::{PasswordHasher, PasswordVerificationResult};
use crate::core::authorization::Principal;
use crate::core::config::IdentityOptions;
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;
use crate::core::security_token::{SecretToken, TokenPurpose, hash_token};
use crate::core::session::{AuthMethod, SessionInfo, SessionStart, format_methods};
use crate::infra::security::Argon2PasswordHasher;

use super::{IdentityManager, UserAccountManager};

/// How often to start again when the user changes during a sign-in.
const MAX_TRIES: usize = 3;

/// How many wrong passwords end a session.
pub(super) const MAX_SESSION_ATTEMPTS: i32 = 5;

pub(super) type StoreError<TId, TStore> = <TStore as Repository<UserAccount<TId>>>::Error;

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

	/// See [`IdentityManager::with_password_validator`].
	#[must_use]
	pub fn with_password_validator(mut self, validator: impl PasswordValidator + 'static) -> Self {
		self.manager = self.manager.with_password_validator(validator);
		self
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
	/// attempt, or an error if the store or the password hasher fails. [`IdentityError::Busy`] means
	/// that too many passwords are waiting: nothing was counted, and it says nothing about the user.
	pub async fn authenticate(
		&self,
		user_name: &str,
		password: &str,
		lockout_on_failure: bool,
	) -> Result<SignInAttempt<TId>, IdentityError<StoreError<TId, TStore>>> {
		// Kept for the next round, so that no attempt checks the same hash twice.
		let mut checked: Option<(String, PasswordVerificationResult)> = None;
		let mut damaged = false;
		// Before looking for the user, so that a full queue answers everyone after the same work.
		let mut place = Some(self.manager.enter_queue()?);
		let mut enter = || match place.take() {
			Some(place) => Ok(place),
			// Only if the hash changed during the first round.
			None => self.manager.enter_queue(),
		};
		for round in 0..MAX_TRIES {
			// In a later round, the refused `complete` has taken the place of a counted failure.
			let imitate_failure = lockout_on_failure && round == 0;
			let Some(mut user) = self.manager.find_by_name(user_name).await? else {
				if checked.is_none() {
					self.manager.pretend_to_verify(enter()?, password).await?;
				}
				return self
					.refuse_uncounted(SignInFailure::UnknownUser, imitate_failure)
					.await;
			};
			let verification = match (&user.password_hash, checked.take()) {
				(Some(hash), Some((old, result))) if *hash == old => result,
				(Some(hash), _) => {
					let result = self
						.manager
						.verify_or_pretend(enter()?, password, hash)
						.await?;
					damaged = result.is_none();
					result.unwrap_or(PasswordVerificationResult::Failed)
				}
				(None, before) => {
					if before.is_none() {
						self.manager.pretend_to_verify(enter()?, password).await?;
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
		// With two-factor on, the sign-in is not complete yet: `TwoFactorStore::complete_challenge` does it.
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
	TStore: SessionStore<TId>,
	H: PasswordHasher + Clone + 'static,
{
	/// Starts a session for a user who has just proved who they are, and returns its token.
	///
	/// Pass the user returned by [`Self::authenticate`]. The session ends after
	/// `TokenOptions::session_lifetime_secs`, or as soon as it is revoked, the password, user
	/// name, email address, phone number, two-factor setting or security stamp changes, an
	/// administrator locks the user, or the user is deleted. With `TokenOptions::session_idle_secs`, it also ends when it is not used for so
	/// long. An automatic lockout does not matter here.
	///
	/// The session says neither when nor how the user signed in, because this method cannot know.
	/// [`Self::create_session_with`] records both.
	///
	/// This does not check a password. Never call it with a user found by name alone.
	///
	/// # Errors
	/// Returns [`IdentityError::NotAllowed`] if two-factor is on, because the second step is still
	/// missing: see `TwoFactorManager::start_challenge`. Also `NotAllowed` if a required
	/// confirmation is missing, [`IdentityError::LockedOut`], [`IdentityError::UserNotFound`],
	/// [`IdentityError::SecurityStampMismatch`] if `user` is out of date, or a store error.
	pub async fn create_session(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		self.issue_session(user, None).await
	}

	/// Like [`Self::create_session`], and records that the user has just passed `start.methods`.
	/// [`Principal::session`] shows them.
	///
	/// # Errors
	/// The same as [`Self::create_session`]. Also [`IdentityError::NotAllowed`] if the methods include a
	/// second factor: only `TwoFactorManager`, which checks one, can say so.
	pub async fn create_session_with(
		&self,
		user: &UserAccount<TId>,
		start: SessionStart,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		if start
			.methods
			.iter()
			.any(|method| *method != AuthMethod::Password)
		{
			return Err(IdentityError::NotAllowed);
		}
		self.issue_session(user, Some(&start)).await
	}

	/// Reads the user again, and refuses one who may not sign in. Whoever calls it has seen a proof of
	/// who they are.
	pub(super) async fn read_allowed(
		&self,
		user: &UserAccount<TId>,
	) -> Result<UserAccount<TId>, IdentityError<StoreError<TId, TStore>>> {
		let stored = self.read_current(user).await?;
		// Not an automatic lockout: strangers can cause one.
		if IdentityManager::<TId, TStore, H>::is_locked_by_administrator(&stored) {
			return Err(IdentityError::LockedOut);
		}
		if self.can_sign_in(&stored)? {
			Ok(stored)
		} else {
			Err(IdentityError::NotAllowed)
		}
	}

	/// When a session that starts now ends, and its idle limit.
	pub(super) fn session_limits(&self, now: i64, persistent: bool) -> (i64, Option<i64>) {
		let options = &self.manager.options().token;
		let after = |seconds| now.saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX));
		let lifetime = if persistent {
			options.persistent_session_lifetime_secs
		} else {
			options.session_lifetime_secs
		};
		let idle = options.session_idle_secs;
		(
			after(lifetime),
			(idle > 0 && !persistent).then(|| after(idle)),
		)
	}

	async fn issue_session(
		&self,
		user: &UserAccount<TId>,
		start: Option<&SessionStart>,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		if self.read_allowed(user).await?.two_factor_enabled {
			return Err(IdentityError::NotAllowed);
		}
		let now = IdentityManager::<TId, TStore, H>::seconds_since_epoch();
		let methods = start.and_then(|start| format_methods(&start.methods));
		let persistent = start.is_some_and(|start| start.persistent);
		let (expires_at, idle_expires_at) = self.session_limits(now, persistent);
		let token = SecretToken::generate();
		let issued = match user.security_stamp.as_deref() {
			Some(security_stamp) => {
				let session = NewSession {
					token_hash: &hash_token(TokenPurpose::Session, token.expose()),
					user_id: &user.id,
					security_stamp,
					session_id: &Ulid::generate().to_string(),
					created_at: now,
					expires_at,
					// Without a method, nothing is known about the proof, so nor is its time.
					authenticated_at: methods.is_some().then_some(now),
					auth_methods: methods.as_deref(),
					idle_expires_at,
				};
				let issued = self.store().issue_session(session).await;
				issued.map_err(IdentityError::Store)?
			}
			None => false,
		};
		if issued {
			Ok(token)
		} else {
			Err(self.manager.why_not_issued(&user.id).await?)
		}
	}

	pub(super) fn store(&self) -> &TStore {
		self.manager.manager().store()
	}

	/// Returns a live session, and records its use if it has an idle limit.
	async fn use_session(
		&self,
		token_hash: &str,
	) -> Result<Option<StoredSession<TId>>, IdentityError<StoreError<TId, TStore>>> {
		let now = IdentityManager::<TId, TStore, H>::seconds_since_epoch();
		let found = self.store().find_session(token_hash, now).await;
		// The store checks an administrator's lockout too. A custom one might not.
		let Some(session) = found.map_err(IdentityError::Store)?.filter(|session| {
			!IdentityManager::<TId, TStore, H>::is_locked_by_administrator(&session.user)
		}) else {
			return Ok(None);
		};
		let idle = self.manager.options().token.session_idle_secs;
		let idle = i64::try_from(idle).unwrap_or(i64::MAX);
		if idle > 0
			&& let Some(limit) = session.idle_expires_at
		{
			let idle_expires_at = now.saturating_add(idle);
			let only_before = idle_expires_at - idle / 10;
			if limit < only_before {
				let extension = IdleExtension {
					now,
					idle_expires_at,
					only_before,
				};
				// The session was valid for this request. A failure only makes it end sooner.
				let _ = self.store().extend_session(token_hash, extension).await;
			}
		}
		Ok(Some(session))
	}

	/// Checks the password of the user who owns a session, for a sensitive action.
	///
	/// The attempt is counted first, in the session: whoever has stolen one must not be able to try
	/// passwords with it, not even in parallel. The last one allowed ends the session if it is wrong.
	/// Strangers cannot cause that, and failed sign-ins do not count here.
	pub(super) async fn check_password_in_session(
		&self,
		token_hash: &str,
		password: &str,
	) -> Result<StoredSession<TId>, IdentityError<StoreError<TId, TStore>>> {
		let session = self.use_session(token_hash).await?;
		let session = session.ok_or(IdentityError::InvalidToken)?;
		let Some(password_hash) = &session.user.password_hash else {
			return Err(IdentityError::PasswordMismatch);
		};
		// Before counting: a full queue must not use up an attempt.
		let place = self.manager.enter_queue()?;
		let now = IdentityManager::<TId, TStore, H>::seconds_since_epoch();
		let store = self.store();
		if !store
			.count_session_attempt(token_hash, now, MAX_SESSION_ATTEMPTS)
			.await
			.map_err(IdentityError::Store)?
		{
			// Five requests may have been given up before their check ended.
			self.end_exhausted_session(token_hash).await?;
			return Err(IdentityError::InvalidToken);
		}
		match self.manager.verify_at(place, password, password_hash).await {
			Ok(PasswordVerificationResult::Failed) => {
				self.end_exhausted_session(token_hash).await?;
				Err(IdentityError::PasswordMismatch)
			}
			// The attempt stays counted until the session has its new token.
			Ok(_) => Ok(session),
			Err(error) => {
				// Only this one. If it cleared the count, a hasher that refuses some passwords would
				// allow endless guessing.
				let _ = store.uncount_session_attempt(token_hash).await;
				Err(error)
			}
		}
	}

	pub(super) async fn end_exhausted_session(
		&self,
		token_hash: &str,
	) -> Result<(), IdentityError<StoreError<TId, TStore>>> {
		let ended = self
			.store()
			.end_exhausted_session(token_hash, MAX_SESSION_ATTEMPTS)
			.await;
		ended.map(drop).map_err(IdentityError::Store)
	}

	/// Asks a signed-in user for the password again, before something sensitive. Returns a new token
	/// for the same session; the old one stops working.
	///
	/// [`Principal::session`] then says that the user has just proved who they are **with a password**.
	/// That replaces what it said before, so a second factor from the sign-in no longer counts.
	/// The session still ends when it would have.
	///
	/// Five wrong passwords end the session.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the session is not valid, or another request changed
	/// its token meanwhile; [`IdentityError::PasswordMismatch`]; [`IdentityError::Busy`], which counts
	/// nothing; or a hashing or store error.
	pub async fn confirm_password(
		&self,
		session: &str,
		password: &str,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		let old_token_hash = hash_token(TokenPurpose::Session, session);
		let checked = self
			.check_password_in_session(&old_token_hash, password)
			.await?;
		let token = SecretToken::generate();
		let methods = format_methods(&[AuthMethod::Password]);
		let renewal = SessionRenewal {
			user_id: &checked.user.id,
			// A live session has the stamp of its user, so there is one.
			security_stamp: checked.user.security_stamp.as_deref().unwrap_or_default(),
			old_token_hash: &old_token_hash,
			new_token_hash: &hash_token(TokenPurpose::Session, token.expose()),
			now: IdentityManager::<TId, TStore, H>::seconds_since_epoch(),
			auth_methods: methods.as_deref(),
		};
		let renewed = self.store().renew_session(renewal).await;
		if renewed.map_err(IdentityError::Store)? {
			Ok(token)
		} else {
			Err(IdentityError::InvalidToken)
		}
	}

	/// Changes the password of the user who owns a session, and returns a new token for this session.
	/// Every other session and reset token of the user stops working.
	///
	/// Prefer it to [`TIdentityManager::change_password`], which counts no wrong passwords. Here, five
	/// of them end the session, so a stolen one is of no use for guessing.
	///
	/// The session keeps its ID, its end and what it says about the sign-in. The new password, the end
	/// of the other sessions and the new token are stored together, or not at all.
	///
	/// # Errors
	/// Returns [`IdentityError::PasswordValidation`] if the new password is refused, which counts
	/// nothing; [`IdentityError::InvalidToken`] if the session is not valid, or the user changed
	/// meanwhile; [`IdentityError::PasswordMismatch`] if the current password is wrong;
	/// [`IdentityError::Busy`]; or a hashing or store error.
	pub async fn change_password(
		&self,
		session: &str,
		current_password: &str,
		new_password: &str,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		self.manager.validate_password(new_password)?;
		let old_token_hash = hash_token(TokenPurpose::Session, session);
		let checked = self
			.check_password_in_session(&old_token_hash, current_password)
			.await?;
		let password_hash = match self.manager.hash_unchecked(new_password).await {
			Ok(hash) => hash,
			Err(error) => {
				// The current password was right, and nothing changed.
				let _ = self.store().uncount_session_attempt(&old_token_hash).await;
				return Err(error);
			}
		};
		let token = SecretToken::generate();
		let user = &checked.user;
		let change = SessionPasswordChange {
			user_id: &user.id,
			// A live session has the stamp of its user, so there is one.
			old_security_stamp: user.security_stamp.as_deref().unwrap_or_default(),
			old_token_hash: &old_token_hash,
			now: IdentityManager::<TId, TStore, H>::seconds_since_epoch(),
			new_token_hash: &hash_token(TokenPurpose::Session, token.expose()),
			password_hash: &password_hash,
			security_stamp: &Ulid::generate().to_string(),
			concurrency_stamp: &Ulid::generate().to_string(),
		};
		let changed = self.store().change_password_in_session(change).await;
		if changed.map_err(IdentityError::Store)? {
			Ok(token)
		} else {
			Err(IdentityError::InvalidToken)
		}
	}

	/// Returns the owner of a session, if they have proved who they are at most
	/// `TokenOptions::fresh_proof_secs` ago, with a second factor if they have one. A session can be
	/// stolen, so ask for this before something sensitive that has no method of its own here.
	///
	/// Pass the returned user on, for example to [`TIdentityManager::set_user_name`], which refuses it
	/// if the user has changed since.
	///
	/// [`Self::confirm_password`] gives a fresh proof, and to a user with two-factor on
	/// `TwoFactorManager::confirm_identity`.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the session is not valid,
	/// [`IdentityError::ProofRequired`] if the proof is too old, unknown or not enough, or a store
	/// error.
	pub async fn find_recently_authenticated_user(
		&self,
		session: &str,
	) -> Result<UserAccount<TId>, IdentityError<StoreError<TId, TStore>>> {
		let session = self.recent_session(session).await?;
		let methods = SessionInfo::new(None, None, session.auth_methods.as_deref(), 0);
		let second_factor = methods
			.methods()
			.is_some_and(|methods| methods.contains(&AuthMethod::SecondFactor));
		if session.user.two_factor_enabled && !second_factor {
			return Err(IdentityError::ProofRequired);
		}
		Ok(session.user)
	}

	/// Returns a session whose owner has proved who they are a short time ago, in whatever way.
	pub(super) async fn recent_session(
		&self,
		session: &str,
	) -> Result<StoredSession<TId>, IdentityError<StoreError<TId, TStore>>> {
		let token_hash = hash_token(TokenPurpose::Session, session);
		let session = self.use_session(&token_hash).await?;
		let session = session.ok_or(IdentityError::InvalidToken)?;
		let info = SessionInfo::new(None, session.authenticated_at, None, 0);
		let limit = Duration::from_secs(self.manager.options().token.fresh_proof_secs);
		if info.authenticated_within(limit) {
			Ok(session)
		} else {
			Err(IdentityError::ProofRequired)
		}
	}

	/// Changes the email address of the user who owns a session, and returns a new token for this
	/// session. Every other session and pending token of the user stops working, and the address is
	/// unconfirmed.
	///
	/// Whoever has the address can reset the password, so this needs a fresh proof of identity: see
	/// [`Self::find_recently_authenticated_user`]. The session keeps everything else that it says.
	///
	/// Tell the old address about it. And limit it by user ID, as
	/// [`LimitedAction::EmailChange`](crate::LimitedAction::EmailChange): `DuplicateEmail` tells the
	/// caller that someone else has the address.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the session is not valid, or the user changed
	/// meanwhile; [`IdentityError::ProofRequired`]; [`IdentityError::InvalidEmail`];
	/// [`IdentityError::DuplicateEmail`]; or a store error.
	pub async fn change_email(
		&self,
		session: &str,
		email: &str,
	) -> Result<SecretToken, IdentityError<StoreError<TId, TStore>>> {
		let mut user = self.find_recently_authenticated_user(session).await?;
		self.manager.validate_email(email)?;
		let normalized_email = self.manager.normalize_email(email);
		if self.manager.options().user.require_unique_email
			&& let Some(other) = self.manager.find_by_email(email).await?
			&& other.id != user.id
		{
			return Err(IdentityError::DuplicateEmail);
		}
		let token = SecretToken::generate();
		let change = SessionEmailChange {
			user_id: &user.id,
			// A live session has the stamp of its user, so there is one.
			old_security_stamp: user.security_stamp.as_deref().unwrap_or_default(),
			old_token_hash: &hash_token(TokenPurpose::Session, session),
			now: IdentityManager::<TId, TStore, H>::seconds_since_epoch(),
			new_token_hash: &hash_token(TokenPurpose::Session, token.expose()),
			email,
			normalized_email: &normalized_email,
			security_stamp: &Ulid::generate().to_string(),
			concurrency_stamp: &Ulid::generate().to_string(),
		};
		match self.store().change_email_in_session(change).await {
			Ok(true) => Ok(token),
			Ok(false) => Err(IdentityError::InvalidToken),
			Err(error) => {
				// Someone may have taken the address since the check above.
				user.normalized_email = Some(normalized_email);
				Err(self.manager.duplicate_or(&user, error).await)
			}
		}
	}

	/// Returns the user's valid sessions, newest first, at most 1000. None of it can be used to sign
	/// in. Compare [`SessionInfo::id`] with that of [`Principal::session`] to mark the current one.
	///
	/// Pass the ID of the signed-in user.
	///
	/// # Errors
	/// Returns an error if the store fails.
	pub async fn list_sessions(
		&self,
		user_id: &TId,
	) -> Result<Vec<SessionInfo>, IdentityError<StoreError<TId, TStore>>> {
		let now = IdentityManager::<TId, TStore, H>::seconds_since_epoch();
		let sessions = self.store().list_sessions(user_id, now).await;
		sessions.map_err(IdentityError::Store)
	}

	/// Ends the session with this ID, from [`Self::list_sessions`]. Returns `false` if the user has no
	/// such session, also if it is someone else's.
	///
	/// Pass the ID of the signed-in user, not one from the request.
	///
	/// # Errors
	/// Returns an error if the store fails. The session is then still valid.
	pub async fn revoke_session_by_id(
		&self,
		user_id: &TId,
		session_id: &str,
	) -> Result<bool, IdentityError<StoreError<TId, TStore>>> {
		let revoked = self.store().revoke_session_by_id(user_id, session_id).await;
		revoked.map_err(IdentityError::Store)
	}

	/// Returns the owner of a session, or `None` if the session is not valid. Counts as a use of the
	/// session, for `TokenOptions::session_idle_secs`.
	///
	/// # Errors
	/// Returns an error if the store fails. Treat that as not signed in.
	pub async fn find_session_user(
		&self,
		token: &str,
	) -> Result<Option<UserAccount<TId>>, IdentityError<StoreError<TId, TStore>>> {
		let session = self
			.use_session(&hash_token(TokenPurpose::Session, token))
			.await?;
		Ok(session.map(|session| session.user))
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

	/// Signs the user out everywhere, and returns how many sessions were deleted. A sign-in that waits
	/// for its second factor has to start again.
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
		// First, so that a pending second step cannot finish after the sessions are gone.
		store
			.revoke_tokens(user_id, TokenPurpose::TwoFactor)
			.await
			.map_err(IdentityError::Store)?;
		store
			.revoke_tokens(user_id, TokenPurpose::Session)
			.await
			.map_err(IdentityError::Store)
	}
}

impl<TId, TStore, H> SessionAuthenticator for SignInManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: SessionStore<TId> + AuthorizationStore<TId> + Clone + 'static,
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
		let token_hash = hash_token(TokenPurpose::Session, token);
		let Some(session) = self.use_session(&token_hash).await? else {
			return Ok(None);
		};
		let user = session.user;
		let store = self.manager.manager().store();
		let roles = store.find_role_names(&user.id).await;
		let claims = store.find_claims(&user.id).await;
		Ok(Some(
			Principal::new(
				&user,
				roles.map_err(IdentityError::Store)?,
				claims.map_err(IdentityError::Store)?,
			)
			.with_session(SessionInfo::new(
				session.session_id,
				session.authenticated_at,
				session.auth_methods.as_deref(),
				session.expires_at,
			)),
		))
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
