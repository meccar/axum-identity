use std::fmt;
use std::sync::Arc;

use ulid::Ulid;

use crate::IdentityError;
use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::identity_manager::TIdentityManager;
use crate::core::abstractions::internal::PageRequest;
use crate::core::abstractions::repository::Repository;
use crate::core::abstractions::security::{
	DefaultPasswordValidator, PasswordHasher, PasswordOwner, PasswordValidator,
	PasswordVerificationResult,
};
use crate::core::abstractions::security_token_store::{
	Contact, ContactConfirmation, NewSecurityToken, PasswordReset, SecurityTokenStore,
};
use crate::core::abstractions::sql_entity::TextLimit;
use crate::core::abstractions::two_factor_store::{TwoFactorRemoval, TwoFactorStore};
use crate::core::abstractions::user_account_store::{
	AdministratorLockout, FailedAccess, UserAccountStore,
};
use crate::core::config::IdentityOptions;
use crate::core::entities::UserAccount;
use crate::core::normalization::{LONGEST_LOOKUP, normalize};
use crate::core::security_token::{SecretToken, TokenPurpose, hash_token, hash_token_about};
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
	validators: Vec<Validator>,
}

/// No longer password is hashed to check it, in bytes, unless `PasswordOptions::max_length` allows new
/// ones that are longer. Far more than anybody types, but copies of megabytes would wait in the queue.
const LONGEST_PASSWORD: usize = 64 * 1024;

/// What is hashed instead of a password that cannot be used, only to take the usual time.
const STAND_IN: &str = "any password that will do";

#[derive(Clone)]
struct Validator(Arc<dyn PasswordValidator>);

impl fmt::Debug for Validator {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("PasswordValidator")
	}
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
	/// create one when the application starts, and clone it. To sign users in with the same rules and
	/// the same limit, pass a clone to
	/// [`SignInManager::from_identity_manager`](crate::SignInManager::from_identity_manager).
	///
	/// This does not check the options. Call [`IdentityOptions::validate`] when the application starts.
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
			validators: Vec::new(),
		}
	}

	/// Adds a check of new passwords, for example against a list of common ones. It applies
	/// wherever `IdentityOptions::password` does, and in addition to it: registration, a changed, set
	/// or added password, and a reset. It never applies to signing in.
	///
	/// Call it again to add another one: all of them apply. A password over
	/// `PasswordOptions::max_length` is refused before any of them sees it. Only this manager and later
	/// clones have the check, not a `SignInManager` that was made separately.
	///
	/// ```
	/// use axum_identity::core::abstractions::security::PasswordValidator;
	/// use axum_identity::PasswordOptions;
	/// use std::collections::HashSet;
	///
	/// /// Lower case, from a file that the application reads when it starts.
	/// struct CommonPasswords(HashSet<String>);
	///
	/// impl PasswordValidator for CommonPasswords {
	///     fn validate(&self, password: &str, _: &PasswordOptions) -> Vec<String> {
	///         if self.0.contains(&password.to_lowercase()) {
	///             vec!["this password is too common".to_owned()]
	///         } else {
	///             Vec::new()
	///         }
	///     }
	/// }
	/// ```
	///
	/// A check that needs the user name or email address implements
	/// [`PasswordValidator::validate_for`] as well.
	///
	/// To ask a remote service, do so in your handler, before you call the manager.
	#[must_use]
	pub fn with_password_validator(mut self, validator: impl PasswordValidator + 'static) -> Self {
		self.validators.push(Validator(Arc::new(validator)));
		self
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
	pub(super) async fn duplicate_or(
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

	/// The email address or phone number that is to be confirmed.
	fn address(
		user: &UserAccount<TId>,
		contact: Contact,
	) -> Result<&str, IdentityError<TStore::Error>> {
		let (address, missing) = match contact {
			Contact::Email => (&user.email, IdentityError::InvalidEmail),
			Contact::Phone => (&user.phone_number, IdentityError::InvalidPhoneNumber),
		};
		let address = address.as_deref().filter(|text| !text.trim().is_empty());
		address.ok_or(missing)
	}

	/// Refuses what no message can be sent to and the database would not take. Which numbers there are
	/// is for the host to know.
	fn validate_phone_number(number: &str) -> Result<(), IdentityError<TStore::Error>> {
		// A line break could add headers to a message. Unicode has two that are no control characters.
		let breaks = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
		if number.contains(breaks) || !TextLimit::NAME.allows(number) {
			Err(IdentityError::InvalidPhoneNumber)
		} else {
			Ok(())
		}
	}

	/// Marks the user's email address as confirmed **without any proof**.
	///
	/// Only for an address that is known to be the user's in another way: an administrator's decision,
	/// an import, or an identity provider that has verified it. Never call it because of a request from
	/// the user: that is what [`Self::confirm_email`] is for.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidEmail`] if the user has no email address, or the errors of
	/// [`TIdentityManager::update`].
	pub async fn confirm_email_without_proof(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<TStore::Error>> {
		self.confirm_without_proof(user, Contact::Email).await
	}

	/// Marks the user's phone number as confirmed **without any proof**. See
	/// [`Self::confirm_email_without_proof`].
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidPhoneNumber`] if the user has no phone number, or the errors of
	/// [`TIdentityManager::update`].
	pub async fn confirm_phone_number_without_proof(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<TStore::Error>> {
		self.confirm_without_proof(user, Contact::Phone).await
	}

	async fn confirm_without_proof(
		&self,
		user: &mut UserAccount<TId>,
		contact: Contact,
	) -> Result<(), IdentityError<TStore::Error>> {
		Self::address(user, contact)?;
		self.save(user, Some(contact)).await
	}

	/// Makes a change and saves it. If that fails, or is given up, the caller's copy stays as it was:
	/// otherwise the next save would store what the caller believes has failed.
	async fn change(
		&self,
		user: &mut UserAccount<TId>,
		change: impl FnOnce(&mut UserAccount<TId>) + Send,
	) -> Result<(), IdentityError<TStore::Error>> {
		let mut changed = user.clone();
		change(&mut changed);
		self.save(&mut changed, None).await?;
		*user = changed;
		Ok(())
	}

	/// Saves the user as [`TIdentityManager::update`] describes, and confirms `confirm`. Changes the
	/// caller's copy only on success.
	async fn save(
		&self,
		caller: &mut UserAccount<TId>,
		confirm: Option<Contact>,
	) -> Result<(), IdentityError<TStore::Error>> {
		let mut user = caller.clone();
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
		// A new address is unconfirmed below, whatever the caller says about it.
		let new_email = user.email != stored.email;
		let new_phone = user.phone_number != stored.phone_number;
		if (user.email_confirmed && !stored.email_confirmed && !new_email)
			|| (user.phone_number_confirmed && !stored.phone_number_confirmed && !new_phone)
			// Only `TwoFactorManager` may, after checking a code.
			|| user.two_factor_enabled != stored.two_factor_enabled
		{
			return Err(IdentityError::NotAllowed);
		}
		if new_email {
			if let Some(email) = &user.email {
				self.validate_email(email)?;
			}
			user.normalized_email = None;
			user.email_confirmed = false;
		}
		if new_phone {
			if let Some(number) = &user.phone_number {
				Self::validate_phone_number(number)?;
			}
			user.phone_number_confirmed = false;
		}
		let new_name = user.user_name != stored.user_name;
		if new_name {
			if let Some(name) = &user.user_name {
				self.validate_user_name(name)?;
			}
			user.normalized_user_name = None;
		}
		if (new_name || new_email || new_phone) && user.security_stamp == stored.security_stamp {
			user.security_stamp = Some(Ulid::generate().to_string());
		}
		let read_stamp = user.concurrency_stamp.replace(Ulid::generate().to_string());
		if let Some(name) = &user.user_name {
			user.normalized_user_name = Some(self.normalize_user_name(name));
		}
		if let Some(email) = &user.email {
			user.normalized_email = Some(self.normalize_email(email));
		}
		match confirm {
			Some(Contact::Email) => user.email_confirmed = true,
			Some(Contact::Phone) => user.phone_number_confirmed = true,
			None => {}
		}
		let store = self.manager.store();
		let result = store.update_if_unchanged(&user, read_stamp.as_deref());
		match result.await {
			Ok(true) => {
				*caller = user;
				return Ok(());
			}
			Ok(false) => {}
			Err(error) => return Err(self.duplicate_or(&user, error).await),
		}
		if self.find_by_id(&user.id).await?.is_some() {
			Err(IdentityError::ConcurrencyFailure)
		} else {
			Err(IdentityError::UserNotFound)
		}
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

	/// Checks a new password against the policy and hashes it, on a blocking thread and within the
	/// limit of `HashingOptions::max_concurrent`.
	///
	/// It does not know the user, so it accepts a password that is the user name or email address.
	/// Methods that take the user refuse that.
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

	async fn hash_password_of(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<String, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.validate_password_of(user, password)?;
		self.hash_unchecked(password).await
	}

	/// Like `validate_password`, and refuses the user's own name and address. Only for a caller who may
	/// know them: the answer tells whether they were guessed.
	pub(super) fn validate_password_of(
		&self,
		user: &UserAccount<TId>,
		password: &str,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.validate_password_for(
			password,
			PasswordOwner {
				user_name: user.user_name.as_deref(),
				email: user.email.as_deref(),
			},
		)
	}

	fn validate_password_for(
		&self,
		password: &str,
		owner: PasswordOwner<'_>,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let options = &self.options.password;
		let mut failures = DefaultPasswordValidator.validate_for(password, options, owner);
		if options.is_too_long(password) {
			return Err(IdentityError::PasswordValidation(failures));
		}
		for Validator(validator) in &self.validators {
			failures.extend(validator.validate_for(password, options, owner));
		}
		failures.extend(self.hasher().check_input(password).err());
		if failures.is_empty() {
			Ok(())
		} else {
			Err(IdentityError::PasswordValidation(failures))
		}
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

	/// Computes a hash for nothing. A password that the hasher refuses must not be answered sooner or
	/// with an error, because checking it against a stored hash works, and takes the usual time.
	fn imitate(hasher: &H, password: &str) -> Result<(), String> {
		let password = match hasher.check_input(password) {
			Ok(()) => password,
			Err(_) => STAND_IN,
		};
		hasher.hash_password(password).map(drop)
	}

	/// The password to check, and whether it can be right. One that is too long cannot, but takes the
	/// time of any other all the same, with something short in its place.
	fn bounded<'a>(&self, password: &'a str) -> (&'a str, bool) {
		// Four bytes are the most that a character takes.
		let own = self.options.password.max_length.saturating_mul(4);
		if password.len() > LONGEST_PASSWORD.max(own) {
			(STAND_IN, false)
		} else {
			(password, true)
		}
	}

	/// Takes as long as checking a password, for a user who does not exist or has none.
	pub(super) async fn pretend_to_verify(
		&self,
		place: Place,
		password: &str,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let password = self.bounded(password).0.to_owned();
		self.hashing
			.run_at(place, move |hasher| Self::imitate(hasher, &password))
			.await
			.map_err(Self::hashing_error)
	}

	/// Checks a password against a stored hash. If the hash cannot be read, this takes as long as for
	/// one that can, and returns `None`: an error would show that the user exists. If the hasher does
	/// not work at all, it fails, as [`Self::pretend_to_verify`] does.
	///
	/// Both steps take one place in the queue, so a full one refuses every user alike.
	pub(super) async fn verify_or_pretend(
		&self,
		place: Place,
		password: &str,
		password_hash: &str,
	) -> Result<
		Option<PasswordVerificationResult>,
		IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>,
	> {
		let (password, possible) = self.bounded(password);
		let (password, password_hash) = (password.to_owned(), password_hash.to_owned());
		self.hashing
			.run_at(place, move |hasher| {
				match hasher.verify_password(&password, &password_hash) {
					Ok(_) if !possible => Ok(Some(PasswordVerificationResult::Failed)),
					Ok(result) => Ok(Some(result)),
					Err(_) => Self::imitate(hasher, &password).map(|()| None),
				}
			})
			.await
			.map_err(Self::hashing_error)
	}

	/// Takes a place in the queue, for the methods that need one.
	pub(super) fn enter_queue(
		&self,
	) -> Result<Place, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.hashing.enter().map_err(Self::hashing_error)
	}

	/// Checks a password against a hash, without blocking the async runtime, and within the limit of
	/// `HashingOptions::max_concurrent`. A password of more than 64 KiB is wrong, unless
	/// `PasswordOptions::max_length` allows so many characters.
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
		let (password, possible) = self.bounded(password);
		let (password, password_hash) = (password.to_owned(), password_hash.to_owned());
		let result = self.hashing.run_at(place, move |hasher| {
			hasher.verify_password(&password, &password_hash)
		});
		let result = result.await.map_err(Self::hashing_error)?;
		Ok(if possible {
			result
		} else {
			PasswordVerificationResult::Failed
		})
	}

	/// Whether this is the password of the user, without blocking the async runtime, and within the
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
	/// Stores a new token for the user and returns it in plain text. It may be valid only for one email
	/// address or phone number. Sessions have more to store: see
	/// `SignInManager::create_session_with`.
	pub(super) async fn issue_token(
		&self,
		user: &UserAccount<TId>,
		purpose: TokenPurpose,
		about: Option<&str>,
		lifetime_secs: u64,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.store_token(SecretToken::generate(), user, purpose, about, lifetime_secs)
			.await
	}

	/// [`Self::issue_token`] for a token that was just made.
	pub(super) async fn store_token(
		&self,
		token: SecretToken,
		user: &UserAccount<TId>,
		purpose: TokenPurpose,
		about: Option<&str>,
		lifetime_secs: u64,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let token_hash = match about {
			Some(address) => hash_token_about(purpose, address, token.expose()),
			None => hash_token(purpose, token.expose()),
		};
		let now = Self::seconds_since_epoch();
		let lifetime = i64::try_from(lifetime_secs).unwrap_or(i64::MAX);
		let issued = match user.security_stamp.as_deref() {
			Some(security_stamp) => {
				let token = NewSecurityToken {
					token_hash: &token_hash,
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
	/// The token stops working when the password, user name, email address, phone number, two-factor
	/// setting or security stamp changes, and when an administrator locks the user. Asking for another
	/// token does not invalidate earlier ones, because anyone can ask.
	///
	/// # Errors
	/// Returns [`IdentityError::SecurityStampMismatch`] if `user` is out of date or has no security
	/// stamp, [`IdentityError::UserNotFound`] if the user is gone, or a store error.
	pub async fn generate_password_reset_token(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let lifetime = self.options.token.password_reset_lifetime_secs;
		self.issue_token(user, TokenPurpose::PasswordReset, None, lifetime)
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
		let password_hash = self.hash_password_of(&owner, new_password).await?;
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

	/// Creates a token that confirms the user's email address with [`Self::confirm_email`], once,
	/// within `TokenOptions::email_confirmation_lifetime_secs`.
	///
	/// Send it to `user.email` and nowhere else: whoever holds it can confirm. It is worthless for any
	/// other address, user or purpose. It also stops working when the password, user name, email
	/// address, phone number, two-factor setting or security stamp changes, and when an administrator
	/// locks the user. Asking for another token does not invalidate earlier ones, because anyone may be
	/// able to ask. Limit how often: this method does not.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidEmail`] if the user has no email address,
	/// [`IdentityError::SecurityStampMismatch`] if `user` is out of date or has no security stamp,
	/// [`IdentityError::UserNotFound`] if the user is gone, or a store error.
	pub async fn generate_email_confirmation_token(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.generate_confirmation_token(user, Contact::Email).await
	}

	/// Like [`Self::generate_email_confirmation_token`], for the phone number. The token lasts
	/// `TokenOptions::phone_confirmation_lifetime_secs`, and is confirmed with
	/// [`Self::confirm_phone_number`].
	///
	/// It is meant for a link in a text message. Do not shorten it to a code to be typed: nothing
	/// here limits guesses.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidPhoneNumber`] if the user has no phone number, or the other
	/// errors of [`Self::generate_email_confirmation_token`].
	pub async fn generate_phone_confirmation_token(
		&self,
		user: &UserAccount<TId>,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.generate_confirmation_token(user, Contact::Phone).await
	}

	async fn generate_confirmation_token(
		&self,
		user: &UserAccount<TId>,
		contact: Contact,
	) -> Result<SecretToken, IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let address = Self::address(user, contact)?;
		let lifetime = match contact {
			Contact::Email => self.options.token.email_confirmation_lifetime_secs,
			Contact::Phone => self.options.token.phone_confirmation_lifetime_secs,
		};
		self.issue_token(user, contact.purpose(), Some(address), lifetime)
			.await
	}

	/// Confirms the user's email address with a token from
	/// [`Self::generate_email_confirmation_token`].
	///
	/// Works once per token, also when requests arrive together, and makes the user's other tokens for
	/// it useless. It ends no sessions. `user` is replaced by the stored user, so changes that are not
	/// saved are lost.
	///
	/// Only the token decides, so the user can be looked up with an ID from the request. An address from
	/// the request works too, but then the response time may tell whether it is registered.
	///
	/// # Errors
	/// Returns [`IdentityError::InvalidToken`] if the token is wrong, expired, used, or belongs to
	/// another user, address or purpose, if the user is gone or changed since, or if an administrator
	/// has locked the user. Nothing is changed then. May also return a store error.
	pub async fn confirm_email(
		&self,
		user: &mut UserAccount<TId>,
		token: &str,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.confirm_contact(user, Contact::Email, token).await
	}

	/// Like [`Self::confirm_email`], for the phone number and a token from
	/// [`Self::generate_phone_confirmation_token`].
	///
	/// # Errors
	/// See [`Self::confirm_email`].
	pub async fn confirm_phone_number(
		&self,
		user: &mut UserAccount<TId>,
		token: &str,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		self.confirm_contact(user, Contact::Phone, token).await
	}

	async fn confirm_contact(
		&self,
		user: &mut UserAccount<TId>,
		contact: Contact,
		token: &str,
	) -> Result<(), IdentityError<<TStore as Repository<UserAccount<TId>>>::Error>> {
		let stored = self.find_by_id(&user.id).await?;
		let mut stored = stored.ok_or(IdentityError::InvalidToken)?;
		let address = Self::address(&stored, contact).map_err(|_| IdentityError::InvalidToken)?;
		let security_stamp = stored.security_stamp.as_deref();
		let security_stamp = security_stamp.ok_or(IdentityError::InvalidToken)?;
		let token_hash = hash_token_about(contact.purpose(), address, token);
		let now = Self::seconds_since_epoch();
		let store = self.manager.store();
		// Only so that a wrong token locks nothing. The transaction below decides.
		let owner = store
			.find_token_owner(&token_hash, contact.purpose(), now)
			.await
			.map_err(Self::store_error)?;
		if owner.is_none_or(|owner| owner.id != stored.id) {
			return Err(IdentityError::InvalidToken);
		}
		let concurrency_stamp = Ulid::generate().to_string();
		let confirmation = ContactConfirmation {
			contact,
			address,
			token_hash: &token_hash,
			user_id: &stored.id,
			security_stamp,
			now,
			concurrency_stamp: &concurrency_stamp,
		};
		let confirmed = store.confirm_contact(confirmation).await;
		if !confirmed.map_err(Self::store_error)? {
			return Err(IdentityError::InvalidToken);
		}
		// If the user changed again since, a copy with this stamp is not current, and cannot be saved.
		*user = match self.find_by_id(&stored.id).await {
			Ok(Some(current)) if current.concurrency_stamp.as_ref() == Some(&concurrency_stamp) => {
				current
			}
			_ => {
				match contact {
					Contact::Email => stored.email_confirmed = true,
					Contact::Phone => stored.phone_number_confirmed = true,
				}
				stored.concurrency_stamp = Some(concurrency_stamp);
				stored
			}
		};
		Ok(())
	}

	/// Deletes expired tokens and sessions, and returns how many there were.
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

impl<TId, TStore, H> IdentityManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: TwoFactorStore<TId>,
	H: PasswordHasher + Clone + 'static,
{
	/// Turns two-factor off **without any proof**, and deletes the authenticator and the recovery
	/// codes. The password alone is enough afterwards. Ends every session of the user.
	///
	/// Only for an administrator who has made sure who is asking, for example when a user has lost both
	/// the authenticator and the recovery codes. Log it, and tell the user. If the password may be
	/// known to someone else, set a new one first. Never offer it by mail: that would turn two factors
	/// into one mailbox.
	///
	/// It works without the feature `mfa`, and also for a user whose two-factor setting comes from an
	/// older version of this crate, which had no authenticators.
	///
	/// # Errors
	/// Returns [`IdentityError::SecurityStampMismatch`] if `user` is out of date,
	/// [`IdentityError::UserNotFound`], or a store error.
	pub async fn disable_two_factor_without_proof(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<TStore::Error>> {
		let old = user.security_stamp.clone();
		let old = old.ok_or(IdentityError::SecurityStampMismatch)?;
		let (security, concurrency) = (Ulid::generate(), Ulid::generate());
		let (security, concurrency) = (security.to_string(), concurrency.to_string());
		let removal = TwoFactorRemoval {
			user_id: &user.id,
			old_security_stamp: &old,
			now: Self::seconds_since_epoch(),
			security_stamp: &security,
			concurrency_stamp: &concurrency,
			session: None,
		};
		let removed = self.manager.store().remove_two_factor(removal).await;
		if !removed.map_err(Self::store_error)? {
			return Err(self.why_not_issued(&user.id).await?);
		}
		user.two_factor_enabled = false;
		user.security_stamp = Some(security);
		user.concurrency_stamp = Some(concurrency);
		Ok(())
	}
}

impl<TId, TStore, H> TIdentityManager<TId> for IdentityManager<TId, TStore, H>
where
	TId: IdentityId,
	TStore: UserAccountStore<TId>,
	H: PasswordHasher + Clone + 'static,
{
	type StoreError = <TStore as Repository<UserAccount<TId>>>::Error;

	fn validate_password(&self, password: &str) -> Result<(), IdentityError<Self::StoreError>> {
		self.validate_password_for(password, PasswordOwner::default())
	}

	fn validate_user_name(&self, user_name: &str) -> Result<(), IdentityError<Self::StoreError>> {
		// The length first: the rest takes longer for longer names.
		if user_name.is_empty()
			|| !TextLimit::NAME.allows(user_name)
			|| !user_name
				.chars()
				.all(|c| self.options.user.allowed_user_name_characters.contains(c))
			|| !TextLimit::NAME.allows(&self.normalize_user_name(user_name))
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
			&& !email.contains(|c: char| c.is_whitespace() || c.is_control())
			// Whoever mails to this text would read a list, or another address, unless it is quoted.
			&& !email.contains(['"', '(', ')', ',', ':', ';', '<', '>', '[', '\\', ']']);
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

	async fn create(
		&self,
		user: &mut UserAccount<TId>,
		password: &str,
	) -> Result<(), IdentityError<Self::StoreError>> {
		if user.email_confirmed || user.phone_number_confirmed || user.two_factor_enabled {
			return Err(IdentityError::NotAllowed);
		}
		let user_name = user.user_name.clone().unwrap_or_default();
		self.validate_user_name(&user_name)?;
		if let Some(email) = &user.email {
			self.validate_email(email)?;
		}
		if let Some(number) = &user.phone_number {
			Self::validate_phone_number(number)?;
		}
		// Before looking who exists: see the documentation of the trait.
		let password_hash = self.hash_password_of(user, password).await?;
		let normalized_name = self.normalize_user_name(&user_name);
		let store = self.manager.store();
		let found = store.find_by_name(&normalized_name).await;
		if found.map_err(Self::store_error)?.is_some() {
			return Err(IdentityError::DuplicateUserName);
		}
		if let Some(email) = &user.email {
			let normalized_email = self.normalize_email(email);
			let found = store.find_by_email(&normalized_email).await;
			if found.map_err(Self::store_error)?.is_some() {
				return Err(IdentityError::DuplicateEmail);
			}
			user.normalized_email = Some(normalized_email);
		}
		user.normalized_user_name = Some(normalized_name);
		user.password_hash = Some(password_hash);
		user.security_stamp = Some(Ulid::generate().to_string());
		user.concurrency_stamp = Some(Ulid::generate().to_string());
		user.lockout_enabled = self.options.lockout.allowed_for_new_users;
		match self.manager.store().create(user).await {
			Ok(()) => Ok(()),
			Err(error) => Err(self.duplicate_or(user, error).await),
		}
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
		let normalized = match user_name {
			None => None,
			Some(user_name) => {
				self.validate_user_name(user_name)?;
				let normalized = self.normalize_user_name(user_name);
				let found = self.manager.store().find_by_name(&normalized).await;
				if found
					.map_err(Self::store_error)?
					.is_some_and(|other| other.id != user.id)
				{
					return Err(IdentityError::DuplicateUserName);
				}
				Some(normalized)
			}
		};
		self.change(user, |user| {
			user.user_name = user_name.map(ToOwned::to_owned);
			user.normalized_user_name = normalized;
		})
		.await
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
		let hash = self.hash_password_of(user, password).await?;
		self.change(user, |user| {
			user.password_hash = Some(hash);
			user.security_stamp = Some(Ulid::generate().to_string());
		})
		.await
	}

	async fn remove_password(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		self.change(user, |user| {
			user.password_hash = None;
			user.security_stamp = Some(Ulid::generate().to_string());
		})
		.await
	}

	async fn find_by_name(
		&self,
		user_name: &str,
	) -> Result<Option<UserAccount<TId>>, IdentityError<Self::StoreError>> {
		if user_name.len() > LONGEST_LOOKUP {
			return Ok(None);
		}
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
		if email.len() > LONGEST_LOOKUP {
			return Ok(None);
		}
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
		// No ID has one. PostgreSQL would fail, and the ID can come from a request.
		if user_id.to_string().contains('\0') {
			return Ok(None);
		}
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
		self.save(user, None).await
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
		let normalized = match email {
			None => None,
			Some(email) => {
				self.validate_email(email)?;
				let normalized = self.normalize_email(email);
				let found = self.manager.store().find_by_email(&normalized).await;
				if found
					.map_err(Self::store_error)?
					.is_some_and(|other| other.id != user.id)
				{
					return Err(IdentityError::DuplicateEmail);
				}
				Some(normalized)
			}
		};
		// This also renews the security stamp: a pending reset token may be in the old mailbox.
		self.change(user, |user| {
			user.email = email.map(ToOwned::to_owned);
			user.normalized_email = normalized;
			user.email_confirmed = false;
		})
		.await
	}

	async fn set_phone_number(
		&self,
		user: &mut UserAccount<TId>,
		phone_number: Option<&str>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		self.change(user, |user| {
			user.phone_number = phone_number.map(ToOwned::to_owned);
			user.phone_number_confirmed = false;
		})
		.await
	}

	async fn update_security_stamp(
		&self,
		user: &mut UserAccount<TId>,
	) -> Result<(), IdentityError<Self::StoreError>> {
		self.change(user, |user| {
			user.security_stamp = Some(Ulid::generate().to_string());
		})
		.await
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
		self.change(user, |user| user.lockout_enabled = enabled)
			.await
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
