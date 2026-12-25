use ulid::Ulid;

use crate::IdentityError;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};
use crate::core::abstractions::user_account_store::{FailedAccess, UserAccountStore};
use crate::core::config::IdentityOptions;
use crate::core::entities::UserAccount;
use crate::infra::security::Argon2PasswordHasher;

use super::UserAccountManager;

/// Default identity manager implementation.
#[derive(Debug, Clone)]
pub struct IdentityManager<TId: IdentityId, TStore, H = Argon2PasswordHasher> {
	manager: UserAccountManager<TId, TStore>,
	hasher: H,
	options: IdentityOptions,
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
	pub fn with_options(
		manager: UserAccountManager<TId, TStore>,
		hasher: H,
		options: IdentityOptions,
	) -> Self {
		Self {
			manager,
			hasher,
			options,
		}
	}

	/// Returns a reference to the underlying user account manager.
	pub fn manager(&self) -> &UserAccountManager<TId, TStore> {
		&self.manager
	}

	/// Returns a reference to the configured password hasher.
	pub fn hasher(&self) -> &H {
		&self.hasher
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

	/// Whether an administrator's lockout is in force.
	pub(super) fn is_locked_by_administrator(user: &UserAccount<TId>) -> bool {
		user.lockout_end
			.is_some_and(|end| end > Self::seconds_since_epoch())
	}

	fn password_matches(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<bool, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let Some(hash) = &user.password_hash else {
			return Ok(false);
		};
		Ok(self.verify_password(password, hash)? != PasswordVerificationResult::Failed)
	}

	pub(super) fn seconds_since_epoch() -> i64 {
		std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map_or(0, |duration| {
				i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
			})
	}
}

impl<TId, TStore, H> TIdentityManager<TId> for IdentityManager<TId, TStore, H>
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
	) -> Result<PasswordVerificationResult, IdentityError<Self::StoreError>> {
		self.hasher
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
			&& email.split('@').count() == 2;
		if valid {
			Ok(())
		} else {
			Err(IdentityError::InvalidEmail)
		}
	}

	fn normalize_user_name(&self, user_name: &str) -> String {
		user_name.trim().to_uppercase()
	}
	fn normalize_email(&self, email: &str) -> String {
		email.trim().to_uppercase()
	}

	fn hash_password(&self, password: &str) -> Result<String, IdentityError<Self::StoreError>> {
		self.validate_password(password)?;
		self.hasher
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
		let password_hash = self.hash_password(password)?;
		user.normalized_user_name = Some(normalized_name);
		user.password_hash = Some(password_hash);
		user.security_stamp = Some(Ulid::generate().to_string());
		user.concurrency_stamp = Some(Ulid::generate().to_string());
		if self.options.lockout.allowed_for_new_users {
			user.lockout_enabled = true;
		}
		self.manager
			.store()
			.create(user)
			.await
			.map_err(Self::store_error)
	}

	fn check_password(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<bool, IdentityError<Self::StoreError>> {
		if self.is_locked_out(user) {
			return Err(IdentityError::LockedOut);
		}
		self.password_matches(user, password)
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
		let matches = self.password_matches(user, current_password)?;
		// Read again, because a lockout does not renew the concurrency stamp. Only an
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

	async fn reset_password(
		&self,
		user: &mut UserAccount<TId>,
		token: &str,
		new_password: &str,
	) -> Result<(), IdentityError<Self::StoreError>> {
		let stamp_matches = user
			.security_stamp
			.as_deref()
			.is_some_and(|stamp| stamp == token);
		if !stamp_matches {
			return Err(IdentityError::InvalidToken);
		}
		self.set_password(user, new_password).await
	}

	async fn set_password(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> Result<(), IdentityError<Self::StoreError>> {
		user.password_hash = Some(self.hash_password(password)?);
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
		self.manager
			.store()
			.find_by_name(&normalized)
			.await
			.map_err(Self::store_error)
	}

	async fn find_by_email(
		&self,
		email: &str,
	) -> Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>> {
		let normalized = self.normalize_email(email);
		self.manager
			.store()
			.find_by_email(&normalized)
			.await
			.map_err(Self::store_error)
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
		result.map_err(Self::store_error)?;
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
		let store = self.manager.store();
		if !store
			.set_lockout_end(&user.id, lockout_end)
			.await
			.map_err(Self::store_error)?
		{
			return Err(IdentityError::UserNotFound);
		}
		user.lockout_end = lockout_end;
		if lockout_end.is_none() {
			user.access_failed_count = 0;
			user.auto_lockout_end = None;
		}
		Ok(())
	}
}
