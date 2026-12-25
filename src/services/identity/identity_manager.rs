use ulid::Ulid;

use crate::IdentityError;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::internal::PageRequest;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};
use crate::core::abstractions::security_token_store::{
	NewSecurityToken, PasswordReset, SecurityTokenStore,
};
use crate::core::abstractions::user_account_store::{
	AdministratorLockout, FailedAccess, UserAccountStore,
};
use crate::core::config::IdentityOptions;
use crate::core::entities::UserAccount;
use crate::core::normalization::normalize;
use crate::core::security_token::{SecretToken, TokenPurpose, hash_token};
use crate::infra::security::Argon2PasswordHasher;

use super::UserAccountManager;
use super::hashing::{HashingError, HashingPool, Place};

/// The outcome of [`IdentityManager::renormalize_users`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RenormalizedUsers<TId> {
	/// How many users were saved.
	pub updated: u64,
	/// The users that kept their old values, because another user has the new ones.
	pub collisions: Vec<TId>,
}

/// Default identity manager implementation.
#[derive(Debug, Clone)]
pub struct IdentityManager<TId: IdentityId, TStore, H = Argon2PasswordHasher> {
	manager: UserAccountManager<TId, TStore>,
	hashing: HashingPool<H>,
	options: IdentityOptions,
}

impl<TId: IdentityId, TStore, H> IdentityManager<TId, TStore, H>
where
	TStore: UserAccountStore<TId>,
	H: PasswordHasher + Clone + 'static,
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
		Self::with_options(manager, H::default(), IdentityOptions::default())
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
		Self::with_options(manager, hasher, IdentityOptions::default())
	}

	/// Creates a new identity manager with custom options.
	///
	/// # Arguments
	///
	/// * `manager` - The user account manager used for identity operations.
	/// * `hasher` - The password hasher implementation.
	/// * `options` - The identity options.
	///
	/// # Returns
	///
	/// A new identity manager initialized with the provided password hasher and options.
	///
	/// Its clones share the limit in `options.hashing`; another manager has a limit of its own. So
	/// create one when the application starts, and clone it.
	pub fn with_options(
		manager: UserAccountManager<TId, TStore>,
		hasher: H,
		options: IdentityOptions,
	) -> Self {
		Self {
			manager,
			hashing: HashingPool::new(
				hasher,
				options.hashing.max_concurrent,
				options.hashing.max_waiting,
			),
			options,
		}
	}

	/// Returns a reference to the underlying user account manager.
	pub fn manager(&self) -> &UserAccountManager<TId, TStore> {
		&self.manager
	}

	/// Returns a reference to the configured password hasher.
	pub fn hasher(&self) -> &H {
		self.hashing.hasher()
	}

	/// Returns a reference to the identity options.
	pub fn options(&self) -> &IdentityOptions {
		&self.options
	}

	fn store_error(
		error: <TStore as Repository<UserAccount<TId>>>::Error,
	) -> IdentityError<<TStore as Repository<UserAccount<TId>>>::Error> {
		IdentityError::Store(error)
	}

	fn hashing_error(
		error: HashingError,
	) -> IdentityError<<TStore as Repository<UserAccount<TId>>>::Error> {
		match error {
			HashingError::Busy => IdentityError::Busy,
			HashingError::Failed(reason) => IdentityError::PasswordHash(reason),
		}
	}

	/// Explains why `user` could not be saved: another user may have taken the name or email address
	/// since it was checked, and only the unique index in the database noticed.
	async fn duplicate_or(
		&self,
		user: &UserAccount<TId>,
		error: TStore::Error,
	) -> IdentityError<TStore::Error> {
		let store = self.manager.store();
		let taken = |found: Result<Option<UserAccount<TId>>, _>| matches!(found, Ok(Some(other)) if other.id != user.id);
		if let Some(name) = &user.normalized_user_name
			&& taken(store.find_by_name(name).await)
		{
			return IdentityError::DuplicateUserName;
		}
		if let Some(email) = &user.normalized_email
			&& taken(store.find_by_email(email).await)
		{
			return IdentityError::DuplicateEmail;
		}
		Self::store_error(error)
	}

	/// Whether an administrator's lockout is in force.
	pub(super) fn is_locked_by_administrator(user: &UserAccount<TId>) -> bool {
		user.lockout_end
			.is_some_and(|end| end > Self::seconds_since_epoch())
	}

	async fn password_matches(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<bool, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let Some(hash) = &user.password_hash else {
			return Ok(false);
		};
		let result = self.verify_password_async(password, hash).await?;
		Ok(result != PasswordVerificationResult::Failed)
	}

	/// Like [`TIdentityManager::hash_password`], without blocking the async runtime, and within the
	/// limit of `HashingOptions::max_concurrent`.
	///
	/// # Errors
	/// Returns [`IdentityError::PasswordValidation`] if the password is refused,
	/// [`IdentityError::PasswordHash`] if hashing fails, or [`IdentityError::Busy`] if too many
	/// passwords are waiting.
	pub async fn hash_password_async(
		&self,
		password: &str,
	) -> Result<String, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.validate_password(password)?;
		self.hash_unchecked(password).await
	}

	/// Hashes without applying the password policy.
	pub(super) async fn hash_unchecked(
		&self,
		password: &str,
	) -> Result<String, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let password = password.to_owned();
		self.hashing
			.run(move |hasher| hasher.hash_password(&password))
			.await
			.map_err(Self::hashing_error)
	}

	/// Takes as long as checking a password, for a user who does not exist or has none.
	pub(super) async fn pretend_to_verify(
		&self,
		password: &str,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.hash_unchecked(password).await.map(drop)
	}

	/// Checks a password against a stored hash. If the hash cannot be read, this takes as long as for
	/// one that can, and returns `None`: an error would show that the user exists. If the hasher does
	/// not work at all, it fails, as [`Self::pretend_to_verify`] does.
	///
	/// Both steps take one place in the queue, so a full one refuses every user alike.
	pub(super) async fn verify_or_pretend(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<
		Option<PasswordVerificationResult>,
		IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>,
	> {
		let (password, password_hash) = (password.to_owned(), password_hash.to_owned());
		self.hashing
			.run(
				move |hasher| match hasher.verify_password(&password, &password_hash) {
					Ok(result) => Ok(Some(result)),
					Err(_) => hasher.hash_password(&password).map(|_| None),
				},
			)
			.await
			.map_err(Self::hashing_error)
	}

	/// Takes a place in the queue for [`Self::verify_at`].
	pub(super) fn enter_queue(
		&self,
	) -> Result<Place, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.hashing.enter().map_err(Self::hashing_error)
	}

	/// Like [`TIdentityManager::verify_password`], without blocking the async runtime, and within the
	/// limit of `HashingOptions::max_concurrent`.
	///
	/// # Errors
	/// Returns [`IdentityError::PasswordHash`] if the check cannot be made, or
	/// [`IdentityError::Busy`] if too many passwords are waiting.
	pub async fn verify_password_async(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<
		PasswordVerificationResult,
		IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>,
	> {
		let place = self.enter_queue()?;
		self.verify_at(place, password, password_hash).await
	}

	/// Like [`Self::verify_password_async`], with a place taken before.
	pub(super) async fn verify_at(
		&self,
		place: Place,
		password: &str,
		password_hash: &str,
	) -> Result<
		PasswordVerificationResult,
		IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>,
	> {
		let (password, password_hash) = (password.to_owned(), password_hash.to_owned());
		self.hashing
			.run_at(place, move |hasher| {
				hasher.verify_password(&password, &password_hash)
			})
			.await
			.map_err(Self::hashing_error)
	}

	/// Like [`TIdentityManager::check_password`], without blocking the async runtime, and within the
	/// limit of `HashingOptions::max_concurrent`.
	///
	/// To sign someone in, use [`SignInManager::authenticate`](crate::SignInManager::authenticate)
	/// instead: this neither counts failures nor hides whether the user is locked out.
	///
	/// # Errors
	/// Returns [`IdentityError::LockedOut`] if `user` is locked out,
	/// [`IdentityError::PasswordHash`] if the check cannot be made, or [`IdentityError::Busy`] if
	/// too many passwords are waiting.
	pub async fn check_password_async(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<bool, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		if self.is_locked_out(user) {
			return Err(IdentityError::LockedOut);
		}
		self.password_matches(user, password).await
	}

	/// Computes `normalized_user_name` and `normalized_email` again for every user whose stored values
	/// differ, and saves them.
	///
	/// Run it once after an upgrade from a version with another rule, while nothing else changes users, so
	/// before the application starts: a user who is deleted meanwhile can make it skip another. Until
	/// then, users whose name or address has letters outside ASCII are not found. Running it
	/// again does no harm.
	///
	/// It never merges users. If two of them now have the same name or address, the one that could
	/// not be saved is in [`RenormalizedUsers::collisions`]: give it another one with
	/// `set_user_name` or `set_email`, then run this again.
	///
	/// # Errors
	/// Returns [`IdentityError::ConcurrencyFailure`] if a user kept changing meanwhile, or a store
	/// error. The users saved before stay saved.
	pub async fn renormalize_users(
		&self,
	) -> Result<
		RenormalizedUsers<TId>,
		IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>,
	> {
		let mut result = RenormalizedUsers {
			updated: 0,
			collisions: Vec::new(),
		};
		for page in 1.. {
			let request = PageRequest::new(page, PageRequest::MAX_PER_PAGE);
			let found = self.manager.store().find_page(&request).await;
			let users = found.map_err(Self::store_error)?.items;
			if users.is_empty() {
				break;
			}
			for user in users.iter().filter(|user| self.is_outdated(user)) {
				match self.renormalize(&user.id).await? {
					Renormalized::Saved => result.updated += 1,
					Renormalized::Unneeded => {}
					Renormalized::Collision => result.collisions.push(user.id.clone()),
				}
			}
		}
		// Someone saved later may have given up the value that stood in the way.
		loop {
			let before = result.collisions.len();
			for id in std::mem::take(&mut result.collisions) {
				match self.renormalize(&id).await? {
					Renormalized::Saved => result.updated += 1,
					Renormalized::Unneeded => {}
					Renormalized::Collision => result.collisions.push(id),
				}
			}
			if result.collisions.len() == before {
				return Ok(result);
			}
		}
	}

	fn is_outdated(&self, user: &UserAccount<TId>) -> bool {
		let name = user.user_name.as_deref();
		let email = user.email.as_deref();
		name.is_some_and(|name| {
			user.normalized_user_name.as_ref() != Some(&self.normalize_user_name(name))
		}) || email.is_some_and(|email| {
			user.normalized_email.as_ref() != Some(&self.normalize_email(email))
		})
	}

	async fn renormalize(
		&self,
		id: &TId,
	) -> Result<Renormalized, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		for _ in 0..3 {
			let Some(mut user) = self.find_by_id(id).await? else {
				return Ok(Renormalized::Unneeded);
			};
			if !self.is_outdated(&user) {
				return Ok(Renormalized::Unneeded);
			}
			match self.update(&mut user).await {
				Err(IdentityError::ConcurrencyFailure) => {}
				Err(IdentityError::DuplicateUserName | IdentityError::DuplicateEmail) => {
					return Ok(Renormalized::Collision);
				}
				// Deleted meanwhile.
				Err(IdentityError::UserNotFound) => return Ok(Renormalized::Unneeded),
				saved => return saved.map(|()| Renormalized::Saved),
			}
		}
		Err(IdentityError::ConcurrencyFailure)
	}

	pub(super) fn seconds_since_epoch() -> i64 {
		std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map_or(0, |duration| {
				i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
			})
	}
}

impl<TId, TStore, H> IdentityManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: SecurityTokenStore<TId>,
	H: PasswordHasher + Clone + 'static,
{
	/// Stores a new token for the user and returns it in plain text. Sessions have more to store: see
	/// `SignInManager::create_session_with`.
	pub(super) async fn issue_token(
		&self,
		user: &UserAccount<TId>,
		purpose: TokenPurpose,
		lifetime_secs: u64,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let token = SecretToken::generate();
		let now = Self::seconds_since_epoch();
		let lifetime = i64::try_from(lifetime_secs).unwrap_or(i64::MAX);
		let issued = match user.security_stamp.as_deref() {
			Some(security_stamp) => {
				let token = NewSecurityToken {
					token_hash: &hash_token(purpose, token.expose()),
					user_id: &user.id,
					purpose,
					security_stamp,
					created_at: now,
					expires_at: now.saturating_add(lifetime),
				};
				let store = self.manager.store();
				store.issue_token(token).await.map_err(Self::store_error)?
			}
			None => false,
		};
		if issued {
			Ok(token)
		} else {
			Err(self.why_not_issued(&user.id).await?)
		}
	}

	/// Explains why the store refused a token.
	pub(super) async fn why_not_issued(
		&self,
		user_id: &TId,
	) -> Result<
		IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>,
		IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>,
	> {
		Ok(if self.find_by_id(user_id).await?.is_some() {
			IdentityError::SecurityStampMismatch
		} else {
			IdentityError::UserNotFound
		})
	}

	/// Creates a token that lets whoever holds it set a new password with
	/// [`Self::reset_password`], once, within `TokenOptions::password_reset_lifetime_secs`.
	///
	/// Send it only to the address stored for the user, never to one taken from the request. Answer
	/// a reset request in the same way whether or not the user exists, and limit how often one can
	/// be made: this method does neither.
	///
	/// The token stops working when the password, email address, two-factor setting or security
	/// stamp changes, and when an administrator locks the user. Asking
	/// for another token does not invalidate earlier ones, because anyone can ask.
	///
	/// # Errors
	/// Returns [`IdentityError::SecurityStampMismatch`] if `user` is out of date or has no security
	/// stamp, [`IdentityError::UserNotFound`] if the user is gone, or a store error.
	pub async fn generate_password_reset_token(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let lifetime = self.options.token.password_reset_lifetime_secs;
		self.issue_token(user, TokenPurpose::PasswordReset, lifetime)
			.await
	}

	/// Sets a new password with a token from [`Self::generate_password_reset_token`].
	///
	/// Works once per token, also when requests arrive together, and ends every session and every
	/// other reset token of the user. A password that fails the policy leaves the token usable.
	///
	/// It does not lift a lockout. If the token went to the user's own mailbox, the host may call
	/// `reset_access_failed_count` afterwards.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the token is wrong, expired, used, or belongs to
	/// another user or purpose, or if an administrator has locked the user since;
	/// [`IdentityError::PasswordValidation`] if the password is refused; or a hashing or store error.
	pub async fn reset_password(
		&self,
		user: &mut UserAccount<TId>,
		token: &str,
		new_password: &str,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let store = self.manager.store();
		let token_hash = hash_token(TokenPurpose::PasswordReset, token);
		// Only to answer early, before an expensive hash. The statement below decides.
		let owner = store
			.find_token_owner(
				&token_hash,
				TokenPurpose::PasswordReset,
				Self::seconds_since_epoch(),
			)
			.await
			.map_err(Self::store_error)?;
		let Some(owner) = owner.filter(|owner| owner.id == user.id) else {
			return Err(IdentityError::InvalidToken);
		};
		let password_hash = self.hash_password_async(new_password).await?;
		let security_stamp = Ulid::generate().to_string();
		let concurrency_stamp = Ulid::generate().to_string();
		let reset = PasswordReset {
			token_hash: &token_hash,
			user_id: &user.id,
			now: Self::seconds_since_epoch(),
			password_hash: &password_hash,
			security_stamp: &security_stamp,
			concurrency_stamp: &concurrency_stamp,
		};
		if !store
			.reset_password(reset)
			.await
			.map_err(Self::store_error)?
		{
			return Err(IdentityError::InvalidToken);
		}
		// The token is already unusable, so a failure here only leaves a dead row.
		let _ = store
			.revoke_token(&token_hash, TokenPurpose::PasswordReset)
			.await;
		// If someone changed the password again, this caller has not proved to know that one, so its
		// copy must not look current. Nor may `owner`, where another field may have changed.
		*user = match self.find_by_id(&user.id).await {
			Ok(Some(stored)) if stored.security_stamp.as_ref() == Some(&security_stamp) => stored,
			_ => UserAccount {
				password_hash: Some(password_hash),
				security_stamp: Some(security_stamp),
				..owner
			},
		};
		Ok(())
	}

	/// Deletes expired reset tokens and sessions, and returns how many there were.
	///
	/// They are refused either way. Call this from time to time to keep the table small.
	///
	/// # Errors
	/// Returns an error if the store fails.
	pub async fn delete_expired_tokens(
		&self,
	) -> Result<u64, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.manager
			.store()
			.delete_expired_tokens(Self::seconds_since_epoch())
			.await
			.map_err(Self::store_error)
	}
}

impl<TId, TStore, H> TIdentityManager<TId> for IdentityManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: UserAccountStore<TId>,
	H: PasswordHasher + Clone + 'static,
{
	type StoreError = <TStore as Repository<UserAccount<TId>>>::Error;

	fn verify_password(
		&self,
		password: &str,
		password_hash: &str,
	) -> Result<PasswordVerificationResult, IdentityError<Self::StoreError>> {
		self.hasher()
			.verify_password(password, password_hash)
			.map_err(IdentityError::PasswordHash)
	}

	fn validate_password(&self, password: &str) -> Result<(), IdentityError<Self::StoreError>> {
		let options = &self.options.password;
		let mut failures = Vec::new();
		if password.len() < options.required_length {
			failures.push(format!(
				"password must contain at least {} characters",
				options.required_length
			));
		}
		if options.require_digit && !password.chars().any(char::is_numeric) {
			failures.push("password must contain a digit".to_owned());
		}
		if options.require_lowercase && !password.chars().any(|c| c.is_ascii_lowercase()) {
			failures.push("password must contain a lowercase character".to_owned());
		}
		if options.require_uppercase && !password.chars().any(|c| c.is_ascii_uppercase()) {
			failures.push("password must contain an uppercase character".to_owned());
		}
		if options.require_non_alphanumeric && !password.chars().any(|c| !c.is_alphanumeric()) {
			failures.push("password must contain a non-alphanumeric character".to_owned());
		}
		if failures.is_empty() {
			Ok(())
		} else {
			Err(IdentityError::PasswordValidation(failures))
		}
	}

	fn validate_user_name(&self, user_name: &str) -> Result<(), IdentityError<Self::StoreError>> {
		if user_name.is_empty()
			|| !user_name
				.chars()
				.all(|c| self.options.user.allowed_user_name_characters.contains(c))
		{
			Err(IdentityError::InvalidUserName)
		} else {
			Ok(())
		}
	}

	fn validate_email(&self, email: &str) -> Result<(), IdentityError<Self::StoreError>> {
		let valid = email.len() <= 254
			&& email.contains('@')
			&& !email.starts_with('@')
			&& !email.ends_with('@')
			&& email.split('@').count() == 2
			// A line break could add headers to a mail sent to this address.
			&& !email.contains(|c: char| c.is_whitespace() || c.is_control());
		if valid {
			Ok(())
		} else {
			Err(IdentityError::InvalidEmail)
		}
	}

	fn normalize_user_name(&self, user_name: &str) -> String {
		normalize(user_name)
	}
	fn normalize_email(&self, email: &str) -> String {
		normalize(email)
	}

	fn hash_password(&self, password: &str) -> Result<String, IdentityError<Self::StoreError>> {
		self.validate_password(password)?;
		self.hasher()
			.hash_password(password)
			.map_err(IdentityError::PasswordHash)
	}

	async fn create(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> Result<(), IdentityError<Self::StoreError>> {
		let user_name = user.user_name.clone().unwrap_or_default();
		self.validate_user_name(&user_name)?;
		let normalized_name = self.normalize_user_name(&user_name);
		if self
			.manager
			.store()
			.find_by_name(&normalized_name)
			.await
			.map_err(Self::store_error)?
			.is_some()
		{
			return Err(IdentityError::DuplicateUserName);
		}
		if let Some(email) = &user.email {
			self.validate_email(email)?;
			let normalized_email = self.normalize_email(email);
			if self.options.user.require_unique_email
				&& self
					.manager
					.store()
					.find_by_email(&normalized_email)
					.await
					.map_err(Self::store_error)?
					.is_some()
			{
				return Err(IdentityError::DuplicateEmail);
			}
			user.normalized_email = Some(normalized_email);
		}
		let password_hash = self.hash_password_async(password).await?;
		user.normalized_user_name = Some(normalized_name);
		user.password_hash = Some(password_hash);
		user.security_stamp = Some(Ulid::generate().to_string());
		user.concurrency_stamp = Some(Ulid::generate().to_string());
		if self.options.lockout.allowed_for_new_users {
			user.lockout_enabled = true;
		}
		match self.manager.store().create(user).await {
			Ok(()) => Ok(()),
			Err(error) => Err(self.duplicate_or(user, error).await),
		}
	}

	fn check_password(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<bool, IdentityError<Self::StoreError>> {
		if self.is_locked_out(user) {
			return Err(IdentityError::LockedOut);
		}
		let Some(hash) = &user.password_hash else {
			return Ok(false);
		};
		Ok(self.verify_password(password, hash)? != PasswordVerificationResult::Failed)
	}

	fn has_password(&self, user: &UserAccount<TId>) -> bool {
		user.password_hash.is_some()
	}

	async fn add_password(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> Result<(), IdentityError<Self::StoreError>> {
		if self.has_password(user) {
			return Err(IdentityError::ConcurrencyFailure);
		}
		self.set_password(user, password).await
	}

	async fn set_user_name(
		&self,
		user: &mut UserAccount<TId>,
		user_name: Option<&str>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		match user_name {
			None => {
				user.user_name = None;
				user.normalized_user_name = None;
			}
			Some(user_name) => {
				self.validate_user_name(user_name)?;
				let normalized = self.normalize_user_name(user_name);
				if self
					.manager
					.store()
					.find_by_name(&normalized)
					.await
					.map_err(Self::store_error)?
					.is_some_and(|other| other.id != user.id)
				{
					return Err(IdentityError::DuplicateUserName);
				}
				user.user_name = Some(user_name.to_owned());
				user.normalized_user_name = Some(normalized);
			}
		}
		self.update(user).await
	}

	async fn change_password(
		&self,
		user: &mut UserAccount<TId>,
		current_password: &str,
		new_password: &str,
	) -> Result<(), IdentityError<Self::StoreError>> {
		let matches = self.password_matches(user, current_password).await?;
		// Read again, to report a lockout that the caller's copy does not show. Only an
		// administrator's counts: anyone can cause an automatic one, and it must not stop the
		// owner from changing a password that is under attack.
		let Some(stored) = self.find_by_id(&user.id).await? else {
			return Err(IdentityError::UserNotFound);
		};
		if Self::is_locked_by_administrator(&stored) {
			return Err(IdentityError::LockedOut);
		}
		if !matches {
			return Err(IdentityError::PasswordMismatch);
		}
		self.set_password(user, new_password).await
	}

	async fn set_password(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.password_hash = Some(self.hash_password_async(password).await?);
		self.update_security_stamp(user).await
	}

	async fn remove_password(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.password_hash = None;
		self.update_security_stamp(user).await
	}

	async fn find_by_name(
		&self,
		user_name: &str,
	) -> Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>> {
		let normalized = self.normalize_user_name(user_name);
		let found = self.manager.store().find_by_name(&normalized).await;
		// A row that `renormalize_users` has not reached yet may belong to another name.
		Ok(found.map_err(Self::store_error)?.filter(|user| {
			let name = user.user_name.as_deref();
			name.is_none_or(|name| self.normalize_user_name(name) == normalized)
		}))
	}

	async fn find_by_email(
		&self,
		email: &str,
	) -> Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>> {
		let normalized = self.normalize_email(email);
		let found = self.manager.store().find_by_email(&normalized).await;
		Ok(found.map_err(Self::store_error)?.filter(|user| {
			let email = user.email.as_deref();
			email.is_none_or(|email| self.normalize_email(email) == normalized)
		}))
	}

	async fn find_by_id(
		&self,
		user_id: &TId,
	) -> Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>> {
		self.manager
			.store()
			.find_by_id(user_id)
			.await
			.map_err(Self::store_error)
	}

	async fn update(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		let Some(stored) = self.find_by_id(&user.id).await? else {
			return Err(IdentityError::UserNotFound);
		};
		if stored.concurrency_stamp != user.concurrency_stamp {
			return Err(IdentityError::ConcurrencyFailure);
		}
		// A sign-in can upgrade the hash without renewing the concurrency stamp. Saving would bring
		// the old hash back. The methods that set a password also set a new security stamp.
		if stored.password_hash != user.password_hash
			&& stored.security_stamp == user.security_stamp
		{
			return Err(IdentityError::ConcurrencyFailure);
		}
		let new_email = user.email != stored.email;
		if new_email {
			if let Some(email) = &user.email {
				self.validate_email(email)?;
			}
			user.normalized_email = None;
			user.email_confirmed = false;
		}
		if user.user_name != stored.user_name {
			if let Some(name) = &user.user_name {
				self.validate_user_name(name)?;
			}
			user.normalized_user_name = None;
		}
		let new_two_factor = user.two_factor_enabled != stored.two_factor_enabled;
		if (new_email || new_two_factor) && user.security_stamp == stored.security_stamp {
			user.security_stamp = Some(Ulid::generate().to_string());
		}
		let read_stamp = user.concurrency_stamp.replace(Ulid::generate().to_string());
		if let Some(name) = &user.user_name {
			user.normalized_user_name = Some(self.normalize_user_name(name));
		}
		if let Some(email) = &user.email {
			user.normalized_email = Some(self.normalize_email(email));
		}
		let store = self.manager.store();
		let result = store.update_if_unchanged(user, read_stamp.as_deref()).await;
		if matches!(result, Ok(true)) {
			return Ok(());
		}
		// Not written, so the caller's copy must not look current.
		user.concurrency_stamp = read_stamp;
		if let Err(error) = result {
			return Err(self.duplicate_or(user, error).await);
		}
		if self.find_by_id(&user.id).await?.is_some() {
			Err(IdentityError::ConcurrencyFailure)
		} else {
			Err(IdentityError::UserNotFound)
		}
	}

	async fn delete(
		&self,
		user: &UserAccount<TId>,
	) -> Result<bool, IdentityError<Self::StoreError>> {
		self.manager
			.store()
			.delete(&user.id)
			.await
			.map_err(Self::store_error)
	}

	async fn set_email(
		&self,
		user: &mut UserAccount<TId>,
		email: Option<&str>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		match email {
			None => {
				user.email = None;
				user.normalized_email = None;
				user.email_confirmed = false;
			}
			Some(email) => {
				self.validate_email(email)?;
				let normalized = self.normalize_email(email);
				if self.options.user.require_unique_email
					&& self
						.manager
						.store()
						.find_by_email(&normalized)
						.await
						.map_err(Self::store_error)?
						.is_some_and(|other| other.id != user.id)
				{
					return Err(IdentityError::DuplicateEmail);
				}
				user.email = Some(email.to_owned());
				user.normalized_email = Some(normalized);
				user.email_confirmed = false;
			}
		}
		// This also renews the security stamp: a pending reset token may be in the old mailbox.
		self.update(user).await
	}

	async fn confirm_email(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.email_confirmed = true;
		self.update(user).await
	}

	async fn set_phone_number(
		&self,
		user: &mut UserAccount<TId>,
		phone_number: Option<&str>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.phone_number = phone_number.map(ToOwned::to_owned);
		user.phone_number_confirmed = false;
		self.update(user).await
	}

	async fn confirm_phone_number(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.phone_number_confirmed = true;
		self.update(user).await
	}

	async fn set_two_factor_enabled(
		&self,
		user: &mut UserAccount<TId>,
		enabled: bool,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.two_factor_enabled = enabled;
		self.update(user).await
	}

	async fn update_security_stamp(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.security_stamp = Some(Ulid::generate().to_string());
		self.update(user).await
	}

	async fn access_failed(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<bool, IdentityError<Self::StoreError>> {
		let options = &self.options.lockout;
		if options.enabled {
			let now = Self::seconds_since_epoch();
			let seconds = i64::try_from(options.default_lockout_secs).unwrap_or(i64::MAX);
			let failure = FailedAccess {
				now,
				max_attempts: i32::try_from(options.max_failed_attempts).unwrap_or(i32::MAX),
				lockout_end: now.saturating_add(seconds),
			};
			self.manager
				.store()
				.record_failed_access(&user.id, failure)
				.await
				.map_err(Self::store_error)?;
		}
		let Some(stored) = self.find_by_id(&user.id).await? else {
			return Err(IdentityError::UserNotFound);
		};
		user.access_failed_count = stored.access_failed_count;
		user.auto_lockout_end = stored.auto_lockout_end;
		Ok(self.is_locked_out(&stored))
	}

	async fn reset_access_failed_count(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		let store = self.manager.store();
		if !store
			.reset_failed_access(&user.id)
			.await
			.map_err(Self::store_error)?
		{
			return Err(IdentityError::UserNotFound);
		}
		user.access_failed_count = 0;
		user.auto_lockout_end = None;
		Ok(())
	}

	fn is_locked_out(&self, user: &UserAccount<TId>) -> bool {
		Self::is_locked_by_administrator(user)
			|| (self.options.lockout.enabled
				&& user.lockout_enabled
				&& user
					.auto_lockout_end
					.is_some_and(|end| end > Self::seconds_since_epoch()))
	}

	async fn set_lockout_enabled(
		&self,
		user: &mut UserAccount<TId>,
		enabled: bool,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.lockout_enabled = enabled;
		self.update(user).await
	}

	async fn set_lockout_end(
		&self,
		user: &mut UserAccount<TId>,
		lockout_end: Option<i64>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		let security_stamp = Ulid::generate().to_string();
		let concurrency_stamp = Ulid::generate().to_string();
		let lockout = lockout_end.map(|end| AdministratorLockout {
			end,
			security_stamp: &security_stamp,
			concurrency_stamp: &concurrency_stamp,
		});
		let store = self.manager.store();
		if !store
			.set_lockout_end(&user.id, lockout)
			.await
			.map_err(Self::store_error)?
		{
			return Err(IdentityError::UserNotFound);
		}
		user.lockout_end = lockout_end;
		if lockout_end.is_none() {
			user.access_failed_count = 0;
			user.auto_lockout_end = None;
		} else if let Ok(Some(stored)) = self.find_by_id(&user.id).await {
			// Take the new stamps only if the copy is otherwise current. If not, saving it has to
			// fail.
			let renewed = UserAccount {
				security_stamp: stored.security_stamp.clone(),
				concurrency_stamp: stored.concurrency_stamp.clone(),
				lockout_end: stored.lockout_end,
				auto_lockout_end: stored.auto_lockout_end,
				access_failed_count: stored.access_failed_count,
				..user.clone()
			};
			if renewed == stored {
				*user = stored;
			}
		}
		Ok(())
	}
}

/// What [`IdentityManager::renormalize`] did with a user.
enum Renormalized {
	Saved,
	/// The user is gone or up to date.
	Unneeded,
	/// Another user has the name or address.
	Collision,
}
