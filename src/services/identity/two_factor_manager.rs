use std::fmt;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use ulid::Ulid;

use crate::core::abstractions::PasswordHasher;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::secret_protector::SecretProtector;
use crate::core::abstractions::session_store::{NewSession, SessionRenewal, StoredSession};
use crate::core::abstractions::two_factor_store::{
	AcceptedCode, AuthenticatorConfirmation, ChallengeCompletion, CodeLimits, NewRecoveryCodes,
	PendingSecret, SessionChange, StoredAuthenticator, TwoFactorRemoval, TwoFactorStore,
};
use crate::core::entities::UserAccount;
use crate::core::errors::IdentityError;
use crate::core::security_token::{SecretToken, TokenPurpose, hash_token, hex, random_bytes};
use crate::core::session::{AuthMethod, format_methods};
use crate::infra::security::{Argon2PasswordHasher, totp};

use super::SignInManager;
use super::sign_in_manager::{MAX_SESSION_ATTEMPTS, StoreError};

/// How long there is for the second step of a sign-in.
const CHALLENGE_SECS: i64 = 300;

/// How many codes one challenge allows, right or wrong.
const MAX_CHALLENGE_ATTEMPTS: i32 = 5;

/// How long a new secret waits for its first code.
const ENROLLMENT_SECS: i64 = 600;

const RECOVERY_CODES: usize = 10;

/// NIST SP 800-63B allows 100 wrong codes in a row. A code has 6 digits and three are valid at a time,
/// so that alone would still let someone who knows the password through in time. The same number
/// therefore also holds for any 30 days, whether or not right codes come in between.
const LIMITS: CodeLimits = CodeLimits {
	max_failures: 100,
	window_secs: 30 * 24 * 3600,
	pause_after: 5,
	pause_secs: 900,
};

type Result<T, TId, TStore> = std::result::Result<T, IdentityError<StoreError<TId, TStore>>>;

/// What a user enters as the second factor. Spaces are ignored, and so are hyphens and case in a
/// recovery code.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum SecondFactor<'a> {
	/// The 6 digits that the authenticator app shows.
	Code(&'a str),
	/// One of the recovery codes, which work once.
	RecoveryCode(&'a str),
}

impl fmt::Debug for SecondFactor<'_> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str(match self {
			Self::Code(_) => "Code([redacted])",
			Self::RecoveryCode(_) => "RecoveryCode([redacted])",
		})
	}
}

/// Why [`TwoFactorManager::complete_sign_in`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TwoFactorFailure {
	/// There is no such challenge, it has expired, it has been used, five codes have been tried, or
	/// the user has changed. Start again with the password.
	InvalidChallenge,
	/// The code is wrong, or has been used.
	WrongCode,
	/// Five wrong codes in a row, perhaps with this one, have started a pause of 15 minutes. A code
	/// sent during it is not checked. **Tell the user:** someone else may know the password.
	Paused,
	/// After 100 wrong codes, the authenticator accepts none any more. A recovery code still works.
	AuthenticatorDisabled,
}

/// The outcome of [`TwoFactorManager::complete_sign_in`].
#[derive(Clone)]
#[non_exhaustive]
pub struct TwoFactorAttempt<TId> {
	/// The session, if the code was accepted.
	pub session: Option<SecretToken>,
	/// Why there is none, for logs and messages to the user's address. Answer every refusal alike.
	pub failure: Option<TwoFactorFailure>,
	/// The user who is signed in now. Present only together with `session`.
	pub user: Option<UserAccount<TId>>,
	/// After a refusal, the user whose challenge it was, if that is known: to write to them, not to
	/// sign them in.
	pub refused_user: Option<UserAccount<TId>>,
}

impl<TId: fmt::Debug> fmt::Debug for TwoFactorAttempt<TId> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let user = self.user.as_ref().or(self.refused_user.as_ref());
		f.debug_struct("TwoFactorAttempt")
			.field("signed_in", &self.session.is_some())
			.field("failure", &self.failure)
			.field("user_id", &user.map(|user| &user.id))
			.finish_non_exhaustive()
	}
}

/// A new secret for an authenticator app, from [`TwoFactorManager::begin_enrollment`]. Show it once,
/// to its owner only, and do not store it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Enrollment {
	/// To type in: Base32.
	pub secret: SecretToken,
	/// An `otpauth://` link, for a QR code. It contains the secret, so do not let another service
	/// draw the image.
	pub link: SecretToken,
}

/// The result of [`TwoFactorManager::confirm_enrollment`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TwoFactorEnabled {
	/// The new token of this session. Every other session has ended.
	pub session: SecretToken,
	/// To be shown once, and kept by the user somewhere else than the authenticator.
	pub recovery_codes: Vec<SecretToken>,
}

/// From [`TwoFactorManager::status`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TwoFactorStatus {
	/// Whether signing in takes a second factor.
	pub enabled: bool,
	/// Whether there is an authenticator that still accepts codes, perhaps after a pause.
	pub authenticator: bool,
	/// Until when it accepts none, in seconds since the Unix epoch.
	pub paused_until: Option<i64>,
	pub recovery_codes_left: u64,
}

/// Two-factor sign-in with an authenticator app (TOTP) and recovery codes.
///
/// # Signing in
/// When [`SignInManager::authenticate`] returns
/// [`RequiresTwoFactor`](crate::SignInResult::RequiresTwoFactor), pass its `needs_second_factor` to
/// [`Self::start_challenge`] and give the client the token. The client sends it back with a code, for
/// [`Self::complete_sign_in`]. No other way leads to a session while two-factor is on.
///
/// # Setting up
/// [`Self::begin_enrollment`], then [`Self::confirm_enrollment`] with the first code. All methods that
/// change settings take the token of the session, need a proof of identity from the last few minutes
/// ([`SignInManager::confirm_password`]), and return a new token: other sessions end.
///
/// # Wrong codes
/// Five in a row start a pause of 15 minutes. After 100, in a row or within 30 days, the authenticator
/// is disabled for good. These limits are in the database and hold wherever a code is accepted.
/// Someone who knows the password can cause this, but no stranger can.
pub struct TwoFactorManager<TId: IdentityId, TStore, P, H = Argon2PasswordHasher> {
	sign_in: SignInManager<TId, TStore, H>,
	protector: Arc<P>,
	issuer: Arc<str>,
}

impl<TId: IdentityId, TStore: Clone, P, H: Clone> Clone for TwoFactorManager<TId, TStore, P, H> {
	fn clone(&self) -> Self {
		Self {
			sign_in: self.sign_in.clone(),
			protector: Arc::clone(&self.protector),
			issuer: Arc::clone(&self.issuer),
		}
	}
}

impl<TId: IdentityId, TStore, P, H> fmt::Debug for TwoFactorManager<TId, TStore, P, H> {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("TwoFactorManager")
			.field("issuer", &self.issuer)
			.finish_non_exhaustive()
	}
}

impl<TId, TStore, P, H> TwoFactorManager<TId, TStore, P, H>
where
	TId: IdentityId,
	TStore: TwoFactorStore<TId>,
	P: SecretProtector,
	H: PasswordHasher + Clone + 'static,
{
	/// `issuer` is the name of your application, as the app shows it next to the code. `sign_in` should
	/// be a clone of the one that the application uses, so that both share the limit for hashing.
	pub fn new(sign_in: SignInManager<TId, TStore, H>, protector: P, issuer: &str) -> Self {
		Self {
			sign_in,
			protector: Arc::new(protector),
			issuer: issuer.into(),
		}
	}

	/// Starts the second step, for a user whose password has just been accepted. Returns the token of a
	/// challenge, which lasts 5 minutes and allows five codes.
	///
	/// Pass `needs_second_factor` from [`SignInManager::authenticate`]. Never one found by name alone: a
	/// code would then be enough. The token is no session, and says nothing about the user. Give it to
	/// the client that sent the password; for browsers, in a cookie of its own.
	///
	/// # Errors
	/// Returns [`IdentityError::TwoFactorNotSetUp`] if two-factor is off, or on without an
	/// authenticator, as an older version allowed. Otherwise the errors of
	/// [`SignInManager::create_session`].
	pub async fn start_challenge(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, TId, TStore> {
		let stored = self.sign_in.read_allowed(user).await?;
		let authenticator = self.find_authenticator(&stored.id).await?;
		if !stored.two_factor_enabled || authenticator.secret.is_none() {
			return Err(IdentityError::TwoFactorNotSetUp);
		}
		let stamp = stored.security_stamp.as_deref();
		let stamp = stamp.ok_or(IdentityError::SecurityStampMismatch)?;
		let token = SecretToken::generate();
		let now = Self::now();
		let methods = format_methods(&[AuthMethod::Password]);
		let challenge = NewSession {
			token_hash: &hash_token(TokenPurpose::TwoFactor, token.expose()),
			user_id: &stored.id,
			security_stamp: stamp,
			session_id: &Ulid::generate().to_string(),
			created_at: now,
			expires_at: now.saturating_add(CHALLENGE_SECS),
			authenticated_at: Some(now),
			auth_methods: methods.as_deref(),
			idle_expires_at: None,
		};
		let issued = self.store().issue_challenge(challenge).await;
		if issued.map_err(IdentityError::Store)? {
			Ok(token)
		} else {
			Err(IdentityError::SecurityStampMismatch)
		}
	}

	/// Checks the second factor, and turns the challenge into a session. `persistent` is for users who
	/// want to stay signed in: see [`SessionStart::persistent`](crate::SessionStart::persistent).
	///
	/// A code is used up before the session starts. If a store error comes in between, the user needs
	/// the next code, or another recovery code. The same holds for the other methods that take one.
	///
	/// # Errors
	/// A refusal is no error: see [`TwoFactorAttempt::failure`]. Returns
	/// [`IdentityError::SecretProtection`], which counts nothing, [`IdentityError::NotAllowed`] if a
	/// required confirmation is missing, or a store error.
	pub async fn complete_sign_in(
		&self,
		challenge: &str,
		factor: SecondFactor<'_>,
		persistent: bool,
	) -> Result<TwoFactorAttempt<TId>, TId, TStore> {
		let refused = |failure, user| TwoFactorAttempt {
			session: None,
			failure: Some(failure),
			user: None,
			refused_user: user,
		};
		let challenge_hash = hash_token(TokenPurpose::TwoFactor, challenge);
		let found = self.store().find_challenge(&challenge_hash, Self::now());
		let Some(StoredSession { user, .. }) = found.await.map_err(IdentityError::Store)? else {
			return Ok(refused(TwoFactorFailure::InvalidChallenge, None));
		};
		// The options may have changed since. The store checks the rest again at the end.
		let user = match self.sign_in.read_allowed(&user).await {
			Ok(user) => user,
			Err(error) if is_changed_user(&error) => {
				return Ok(refused(TwoFactorFailure::InvalidChallenge, None));
			}
			Err(error) => return Err(error),
		};
		let checked = self.check_factor(&user.id, factor, Some(&challenge_hash));
		let methods = match checked.await {
			Ok(Ok(methods)) => methods,
			Ok(Err(refusal)) => return Ok(refused(refusal.failure, Some(user))),
			Err(error) if is_changed_user(&error) => {
				return Ok(refused(TwoFactorFailure::InvalidChallenge, None));
			}
			Err(error) => return Err(error),
		};
		let token = SecretToken::generate();
		let now = Self::now();
		let (expires_at, idle_expires_at) = self.sign_in.session_limits(now, persistent);
		let completion = ChallengeCompletion {
			user_id: &user.id,
			// A live challenge has the stamp of its user, so there is one.
			security_stamp: user.security_stamp.as_deref().unwrap_or_default(),
			challenge_hash: &challenge_hash,
			session_hash: &hash_token(TokenPurpose::Session, token.expose()),
			now,
			auth_methods: &methods,
			expires_at,
			idle_expires_at,
		};
		let completed = self.store().complete_challenge(completion).await;
		Ok(if completed.map_err(IdentityError::Store)? {
			TwoFactorAttempt {
				session: Some(token),
				failure: None,
				user: Some(user),
				refused_user: None,
			}
		} else {
			refused(TwoFactorFailure::InvalidChallenge, Some(user))
		})
	}

	/// Asks a signed-in user for the password **and** the second factor, before something sensitive.
	/// Like [`SignInManager::confirm_password`], which is not enough for a user with two-factor on.
	/// Returns a new token for the same session.
	///
	/// Five wrong attempts, at either, end the session. [`SignInManager::confirm_password`] with the
	/// right password starts that count again, so someone who knows it can try more codes in one session.
	/// The limits of the authenticator go on counting.
	///
	/// While the authenticator is paused or disabled, **every code gets
	/// [`IdentityError::InvalidCode`], the right one too**, and such an attempt with the right password
	/// does not count in the session. Someone who knows the password can cause this. So look at
	/// [`Self::status`] after that error, and offer a recovery code, which works all the time, or a
	/// password reset by mail: `SignInManager::change_password` needs this proof.
	///
	/// # Errors
	/// The same as [`SignInManager::confirm_password`]. Also [`IdentityError::InvalidCode`],
	/// [`IdentityError::TwoFactorNotSetUp`] or [`IdentityError::SecretProtection`].
	pub async fn confirm_identity(
		&self,
		session: &str,
		password: &str,
		factor: SecondFactor<'_>,
	) -> Result<SecretToken, TId, TStore> {
		let old_token_hash = hash_token(TokenPurpose::Session, session);
		// This attempt stays counted until the session has its new token.
		let checked = self
			.sign_in
			.check_password_in_session(&old_token_hash, password)
			.await?;
		let methods = match self.check_factor(&checked.user.id, factor, None).await {
			Ok(methods) => methods,
			Err(error) => {
				// Nothing was checked, so it is not the user's fault. The password was right.
				let _ = self.store().uncount_session_attempt(&old_token_hash).await;
				return Err(error);
			}
		};
		let methods = match methods {
			Ok(methods) => methods,
			Err(refusal) => {
				if refusal.checked {
					self.sign_in.end_exhausted_session(&old_token_hash).await?;
				} else {
					// Only this attempt, whose password was right, so nobody gets to guess one. The answer
					// does not depend on the code either.
					let _ = self.store().uncount_session_attempt(&old_token_hash).await;
				}
				return Err(IdentityError::InvalidCode);
			}
		};
		let token = SecretToken::generate();
		let renewal = SessionRenewal {
			user_id: &checked.user.id,
			security_stamp: checked.user.security_stamp.as_deref().unwrap_or_default(),
			old_token_hash: &old_token_hash,
			new_token_hash: &hash_token(TokenPurpose::Session, token.expose()),
			now: Self::now(),
			auth_methods: Some(&methods),
		};
		let renewed = self.store().renew_session(renewal).await;
		if renewed.map_err(IdentityError::Store)? {
			Ok(token)
		} else {
			Err(IdentityError::InvalidToken)
		}
	}

	/// Creates a secret for an authenticator app. Nothing changes until
	/// [`Self::confirm_enrollment`] gets a code from it, within 10 minutes and **in the same session**. A
	/// second call replaces the first. Whatever ends the session ends the enrollment, and so does a new
	/// password, also one that is set in this session.
	///
	/// To change to another device, a user with two-factor on also gives `current`: a code from the old
	/// device, or a recovery code.
	///
	/// Takes the **current password**: a stolen session alone must not be able to enrol an authenticator
	/// and lock the owner out. See [`SignInManager::change_password`] for why a fresh sign-in is not
	/// proof enough. Five wrong passwords end the session, as in `confirm_password`.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the session is not valid, or has no ID because an old
	/// version started it: the user signs in again;
	/// [`IdentityError::PasswordMismatch`] if the password is wrong, or the account has none;
	/// [`IdentityError::ProofRequired`] if the user signed in too long ago, or two-factor is on and
	/// `current` is missing;
	/// [`IdentityError::InvalidCode`]; [`IdentityError::TwoFactorNotSetUp`]
	/// if two-factor is on without an authenticator; [`IdentityError::Busy`];
	/// [`IdentityError::SecretProtection`]; or a store or hashing error.
	pub async fn begin_enrollment(
		&self,
		session: &str,
		password: &str,
		current: Option<SecondFactor<'_>>,
	) -> Result<Enrollment, TId, TStore> {
		// A recent sign-in and the password; the old device's factor, if any, is checked just below.
		let session = self
			.sign_in
			.require_proof_and_password(session, password, false)
			.await?;
		// Before a code is used up.
		let binding = enrollment_binding(&session).ok_or(IdentityError::InvalidToken)?;
		let user = &session.user;
		if user.two_factor_enabled {
			let current = current.ok_or(IdentityError::ProofRequired)?;
			self.require_factor(&user.id, current).await?;
		}
		let secret = totp::generate_secret();
		let bound = [&binding[..], &secret].concat();
		let stored = self.protect(&user.id, &bound).await?;
		let now = Self::now();
		let pending = PendingSecret {
			user_id: &user.id,
			security_stamp: user.security_stamp.as_deref().unwrap_or_default(),
			secret: &stored,
			now,
			expires_at: now.saturating_add(ENROLLMENT_SECS),
		};
		let saved = self.store().set_pending_secret(pending).await;
		if !saved.map_err(IdentityError::Store)? {
			return Err(IdentityError::InvalidToken);
		}
		let id = user.id.to_string();
		let account = user.user_name.as_deref().or(user.email.as_deref());
		let link = totp::link(&self.issuer, account.unwrap_or(&id), &secret);
		Ok(Enrollment {
			secret: SecretToken::from_text(totp::base32(&secret)),
			link: SecretToken::from_text(link),
		})
	}

	/// Turns two-factor on, or changes to the new device, with the first code from it. Ends all other
	/// sessions and pending resets, and replaces all recovery codes.
	///
	/// Five wrong codes end the session.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the session is not valid or has no ID, or another
	/// request changed the user or the secret meanwhile; [`IdentityError::ProofRequired`];
	/// [`IdentityError::TwoFactorNotSetUp`] if no secret is waiting, or it was made in another session;
	/// [`IdentityError::InvalidCode`];
	/// [`IdentityError::SecretProtection`]; or a store error.
	pub async fn confirm_enrollment(
		&self,
		session: &str,
		code: &str,
	) -> Result<TwoFactorEnabled, TId, TStore> {
		let found = self.sign_in.recent_session(session).await?;
		let binding = enrollment_binding(&found).ok_or(IdentityError::InvalidToken)?;
		let user = &found.user;
		let now = Self::now();
		let authenticator = self.find_authenticator(&user.id).await?;
		let waiting = authenticator
			.pending_expires_at
			.is_some_and(|end| end > now);
		let pending = authenticator.pending_secret.filter(|_| waiting);
		let pending = pending.ok_or(IdentityError::TwoFactorNotSetUp)?;
		let bound = self.unprotect(&user.id, &pending).await?;
		// Someone who was signed out must not leave a device behind for a later session.
		let secret = bound.strip_prefix(&binding[..]);
		let secret = secret.ok_or(IdentityError::TwoFactorNotSetUp)?;
		// Counted before the check. Whoever has stolen the session must not be able to guess.
		let old_token_hash = hash_token(TokenPurpose::Session, session);
		let counted = self
			.store()
			.count_session_attempt(&old_token_hash, now, MAX_SESSION_ATTEMPTS)
			.await;
		if !counted.map_err(IdentityError::Store)? {
			self.sign_in.end_exhausted_session(&old_token_hash).await?;
			return Err(IdentityError::InvalidToken);
		}
		let Some(step) = totp::matching_step(secret, code, now) else {
			self.sign_in.end_exhausted_session(&old_token_hash).await?;
			return Err(IdentityError::InvalidCode);
		};
		let token = SecretToken::generate();
		let (recovery_codes, hashes) = new_recovery_codes();
		let confirmation = AuthenticatorConfirmation {
			user_id: &user.id,
			old_security_stamp: user.security_stamp.as_deref().unwrap_or_default(),
			now,
			pending_secret: &pending,
			step,
			recovery_code_hashes: &hashes,
			security_stamp: &Ulid::generate().to_string(),
			concurrency_stamp: &Ulid::generate().to_string(),
			session: SessionChange {
				old_token_hash: &old_token_hash,
				new_token_hash: &hash_token(TokenPurpose::Session, token.expose()),
				auth_methods: &proof(&[]),
			},
		};
		let confirmed = self.store().confirm_authenticator(confirmation).await;
		if confirmed.map_err(IdentityError::Store)? {
			Ok(TwoFactorEnabled {
				session: token,
				recovery_codes,
			})
		} else {
			Err(IdentityError::InvalidToken)
		}
	}

	/// Turns two-factor off. Deletes the secret and the recovery codes, and ends all other sessions and
	/// pending resets.
	///
	/// A user who has lost the device signs in with one recovery code and uses another one here.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the session is not valid, or the user changed
	/// meanwhile; [`IdentityError::ProofRequired`]; [`IdentityError::InvalidCode`];
	/// [`IdentityError::TwoFactorNotSetUp`]; [`IdentityError::SecretProtection`]; or a store error.
	pub async fn disable(
		&self,
		session: &str,
		factor: SecondFactor<'_>,
	) -> Result<SecretToken, TId, TStore> {
		let user = self.sign_in.recent_session(session).await?.user;
		if !user.two_factor_enabled {
			return Err(IdentityError::TwoFactorNotSetUp);
		}
		let methods = self.require_factor(&user.id, factor).await?;
		let token = SecretToken::generate();
		let removal = TwoFactorRemoval {
			user_id: &user.id,
			old_security_stamp: user.security_stamp.as_deref().unwrap_or_default(),
			now: Self::now(),
			security_stamp: &Ulid::generate().to_string(),
			concurrency_stamp: &Ulid::generate().to_string(),
			session: Some(SessionChange {
				old_token_hash: &hash_token(TokenPurpose::Session, session),
				new_token_hash: &hash_token(TokenPurpose::Session, token.expose()),
				auth_methods: &methods,
			}),
		};
		let removed = self.store().remove_two_factor(removal).await;
		if removed.map_err(IdentityError::Store)? {
			Ok(token)
		} else {
			Err(IdentityError::InvalidToken)
		}
	}

	/// Replaces all recovery codes, used or not. Sessions go on, and the token stays the same.
	///
	/// It takes a code from the authenticator: a recovery code must not be good for ten more.
	///
	/// **Recovery codes outlive a new password and `revoke_sessions`.** Someone who had a stolen session
	/// and one unused code may have made some. So after a theft, let the owner call this as well.
	///
	/// # Errors
	/// The same as [`Self::disable`].
	pub async fn regenerate_recovery_codes(
		&self,
		session: &str,
		code: &str,
	) -> Result<Vec<SecretToken>, TId, TStore> {
		let user = self.sign_in.recent_session(session).await?.user;
		if !user.two_factor_enabled {
			return Err(IdentityError::TwoFactorNotSetUp);
		}
		let code = SecondFactor::Code(code);
		self.require_factor(&user.id, code).await?;
		let (recovery_codes, hashes) = new_recovery_codes();
		let codes = NewRecoveryCodes {
			user_id: &user.id,
			security_stamp: user.security_stamp.as_deref().unwrap_or_default(),
			now: Self::now(),
			code_hashes: &hashes,
		};
		let replaced = self.store().replace_recovery_codes(codes).await;
		if replaced.map_err(IdentityError::Store)? {
			Ok(recovery_codes)
		} else {
			Err(IdentityError::InvalidToken)
		}
	}

	/// What is set up for a user. Pass the ID of the signed-in user, and never show it to anyone else.
	///
	/// # Errors
	/// Returns [`IdentityError::UserNotFound`] or a store error.
	pub async fn status(&self, user_id: &TId) -> Result<TwoFactorStatus, TId, TStore> {
		let user = self.store().find_by_id(user_id).await;
		let user = user.map_err(IdentityError::Store)?;
		let user = user.ok_or(IdentityError::UserNotFound)?;
		let authenticator = self.find_authenticator(user_id).await?;
		let left = self.store().count_recovery_codes(user_id).await;
		let left = left.map_err(IdentityError::Store)?;
		Ok(TwoFactorStatus {
			enabled: user.two_factor_enabled,
			authenticator: authenticator.secret.is_some() && !is_disabled(&authenticator),
			paused_until: authenticator.retry_after.filter(|end| *end > Self::now()),
			recovery_codes_left: u64::try_from(left).unwrap_or(0),
		})
	}

	fn store(&self) -> &TStore {
		self.sign_in.store()
	}

	fn now() -> i64 {
		super::IdentityManager::<TId, TStore, H>::seconds_since_epoch()
	}

	async fn find_authenticator(&self, user_id: &TId) -> Result<StoredAuthenticator, TId, TStore> {
		let found = self.store().find_authenticator(user_id).await;
		found
			.map(Option::unwrap_or_default)
			.map_err(IdentityError::Store)
	}

	async fn require_factor(
		&self,
		user_id: &TId,
		factor: SecondFactor<'_>,
	) -> Result<String, TId, TStore> {
		let checked = self.check_factor(user_id, factor, None).await?;
		checked.map_err(|_| IdentityError::InvalidCode)
	}

	/// The only place that accepts a second factor, so that its limits hold everywhere. Returns what
	/// the session then says: the caller has seen proof of the password.
	///
	/// With `challenge`, the attempt also counts there.
	async fn check_factor(
		&self,
		user_id: &TId,
		factor: SecondFactor<'_>,
		challenge: Option<&str>,
	) -> Result<std::result::Result<String, Refusal>, TId, TStore> {
		let authenticator = self.find_authenticator(user_id).await?;
		let Some(stored) = authenticator.secret.as_deref() else {
			return Err(IdentityError::TwoFactorNotSetUp);
		};
		// Before anything is counted: if the key is missing, that is not the user's fault.
		let secret = match factor {
			SecondFactor::Code(_) => totp::without_prefix(self.unprotect(user_id, stored).await?),
			SecondFactor::RecoveryCode(_) => Vec::new(),
		};
		let now = Self::now();
		if let Some(challenge) = challenge {
			let counted = self
				.store()
				.count_challenge_attempt(challenge, now, MAX_CHALLENGE_ATTEMPTS)
				.await;
			if !counted.map_err(IdentityError::Store)? {
				return Ok(Err(Refusal {
					failure: TwoFactorFailure::InvalidChallenge,
					checked: false,
				}));
			}
		}
		let code = match factor {
			SecondFactor::Code(code) => code,
			SecondFactor::RecoveryCode(code) => {
				let hash = hash_recovery_code(code);
				let used = self.store().use_recovery_code(user_id, &hash, now).await;
				return Ok(if used.map_err(IdentityError::Store)? {
					Ok(proof(&[AuthMethod::RecoveryCode]))
				} else {
					Err(Refusal {
						failure: TwoFactorFailure::WrongCode,
						checked: true,
					})
				});
			}
		};
		// Before the check, so that guesses sent at the same moment all count.
		let counted = self.store().count_code_attempt(user_id, now, LIMITS).await;
		let checked = counted.map_err(IdentityError::Store)?;
		if checked && let Some(step) = totp::matching_step(&secret, code, now) {
			let new_secret = if self.protector.is_outdated(stored) {
				// The old value still works, so a failure can wait for the next code.
				self.protect(user_id, &secret).await.ok()
			} else {
				None
			};
			let accepted = AcceptedCode {
				user_id,
				now,
				secret: stored,
				new_secret: new_secret.as_deref().unwrap_or(stored),
				step,
			};
			let accepted = self.store().accept_code(accepted).await;
			if accepted.map_err(IdentityError::Store)? {
				return Ok(Ok(proof(&[])));
			}
		}
		let authenticator = self.find_authenticator(user_id).await?;
		let failure = if is_disabled(&authenticator) {
			TwoFactorFailure::AuthenticatorDisabled
		} else if authenticator.retry_after.is_some_and(|end| end > now) {
			TwoFactorFailure::Paused
		} else {
			TwoFactorFailure::WrongCode
		};
		Ok(Err(Refusal { failure, checked }))
	}

	async fn protect(&self, user_id: &TId, secret: &[u8]) -> Result<String, TId, TStore> {
		let protected = self.protector.protect(&context(user_id), secret).await;
		protected.map_err(|error| IdentityError::SecretProtection(error.to_string()))
	}

	async fn unprotect(&self, user_id: &TId, stored: &str) -> Result<Vec<u8>, TId, TStore> {
		let secret = self.protector.unprotect(&context(user_id), stored).await;
		secret.map_err(|error| IdentityError::SecretProtection(error.to_string()))
	}
}

/// Why [`TwoFactorManager::check_factor`] did not accept a factor.
struct Refusal {
	failure: TwoFactorFailure,
	/// Whether it was looked at. A code is not while the authenticator is paused or disabled.
	checked: bool,
}

/// The user was changed, locked or deleted after the challenge was found, which ends it.
const fn is_changed_user<E>(error: &IdentityError<E>) -> bool {
	matches!(
		error,
		IdentityError::SecurityStampMismatch
			| IdentityError::UserNotFound
			| IdentityError::LockedOut
			| IdentityError::TwoFactorNotSetUp
	)
}

/// Ties an encrypted secret to its use and its owner. Never change it.
fn context(user_id: &impl fmt::Display) -> Vec<u8> {
	format!("axum-identity totp {user_id}").into_bytes()
}

/// Stands in front of the secret of a new authenticator, in the encrypted value. It ties the
/// enrollment to the session and the security stamp with which it was begun. Afterwards it means
/// nothing, and stays until the value is encrypted again.
///
/// `None` for a session from a version without IDs: it cannot be told from another one like that.
fn enrollment_binding<TId>(session: &StoredSession<TId>) -> Option<[u8; totp::PREFIX_LEN]> {
	let mut hasher = Sha256::new();
	hasher.update(b"enrollment\0");
	hasher.update(session.session_id.as_deref()?);
	hasher.update([0]);
	hasher.update(session.user.security_stamp.as_deref().unwrap_or_default());
	Some(hasher.finalize().into())
}

fn is_disabled(authenticator: &StoredAuthenticator) -> bool {
	let recent =
		i64::from(authenticator.previous_failures) + i64::from(authenticator.window_failures);
	authenticator.failed_count >= LIMITS.max_failures || recent >= i64::from(LIMITS.max_failures)
}

/// A password and a second factor, and `more`.
fn proof(more: &[AuthMethod]) -> String {
	let both = [AuthMethod::Password, AuthMethod::SecondFactor];
	format_methods(&[&both[..], more].concat()).unwrap_or_default()
}

/// 128 random bits each, as hexadecimal digits in groups, and their hashes.
fn new_recovery_codes() -> (Vec<SecretToken>, Vec<String>) {
	(0..RECOVERY_CODES)
		.map(|_| {
			let groups: Vec<_> = random_bytes()[..16].chunks(2).map(hex).collect();
			let code = groups.join("-");
			let hash = hash_recovery_code(&code);
			(SecretToken::from_text(code), hash)
		})
		.unzip()
}

/// A fast hash is enough for 128 random bits.
fn hash_recovery_code(code: &str) -> String {
	let code: String = code
		.chars()
		.filter(|c| !c.is_whitespace() && *c != '-')
		.map(|c| c.to_ascii_lowercase())
		.collect();
	let mut hasher = Sha256::new();
	hasher.update(b"recovery-code\0");
	hasher.update(code);
	hex(&hasher.finalize())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn recovery_codes_are_long_unique_and_easy_to_type() {
		let (codes, hashes) = new_recovery_codes();
		assert_eq!(codes.len(), 10);
		let different: std::collections::HashSet<_> = hashes.iter().collect();
		assert_eq!(different.len(), 10);
		for (code, hash) in codes.iter().zip(&hashes) {
			let code = code.expose();
			assert_eq!(code.len(), 39);
			let typed = format!(" {} ", code.replace('-', " ").to_uppercase());
			assert_eq!(hash_recovery_code(&typed), *hash);
			assert_ne!(hash_recovery_code(&code[..38]), *hash);
		}
	}

	#[test]
	fn debug_output_hides_codes() {
		let factors = [
			SecondFactor::Code("123456"),
			SecondFactor::RecoveryCode("ab-cd"),
		];
		let text = format!("{factors:?}");
		assert!(
			!text.contains("123456") && !text.contains("ab-cd"),
			"{text}"
		);
	}
}
