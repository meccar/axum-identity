use crate::core::abstractions::identity_id::IdentityId;
use crate::core::abstractions::repository::Repository;
use crate::core::entities::UserAccount;

/// Stores users, and counts their failed sign-ins.
pub trait UserAccountStore<TId: IdentityId>: Repository<UserAccount<TId>> {
	fn find_by_email(
		&self,
		email: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserAccount<TId>>, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;

	fn find_by_name(
		&self,
		name: &str,
	) -> impl std::future::Future<
		Output = Result<Option<UserAccount<TId>>, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;

	/// Writes the user if its stored concurrency stamp is still `expected_stamp`, in one atomic
	/// statement. `user` carries the new stamp.
	///
	/// The failure count, `auto_lockout_end` and `lockout_end` are left alone: they change without
	/// a new stamp, so the values in `user` may be out of date.
	///
	/// Returns `false` if the user changed or no longer exists.
	fn update_if_unchanged(
		&self,
		user: &UserAccount<TId>,
		expected_stamp: Option<&str>,
	) -> impl std::future::Future<
		Output = Result<bool, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;

	/// Counts one failed sign-in and locks the user when the limit is reached, in one atomic
	/// statement.
	///
	/// Does nothing if lockout is off for the user, or while an earlier automatic lockout lasts.
	/// Starting a lockout sets the count back to zero. Never changes `lockout_end`.
	fn record_failed_access(
		&self,
		user_id: &TId,
		failure: FailedAccess,
	) -> impl std::future::Future<Output = Result<(), <Self as Repository<UserAccount<TId>>>::Error>>
	+ Send;

	/// Clears the failure count and the automatic lockout. Never changes `lockout_end`.
	///
	/// Returns `false` if the user does not exist.
	fn reset_failed_access(
		&self,
		user_id: &TId,
	) -> impl std::future::Future<
		Output = Result<bool, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;

	/// Sets the administrator's lockout, whatever else changed. `None` lifts it, and clears the
	/// failure count and the automatic lockout in the same statement.
	///
	/// `Some` also has to write both stamps in that statement. Otherwise a stolen session would work again once the lockout ends, or a copy of
	/// the user read before could be saved and bring the old security stamp back.
	///
	/// Returns `false` if the user does not exist.
	fn set_lockout_end(
		&self,
		user_id: &TId,
		lockout: Option<AdministratorLockout<'_>>,
	) -> impl std::future::Future<
		Output = Result<bool, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;

	/// Replaces the password hash in `verified` with a stronger hash of the same password, if the
	/// hash and the security stamp are still those in `verified`.
	///
	/// Must not renew the concurrency stamp: a sign-in would then make other changes fail.
	/// Returns `false`, changing nothing, if the user changed.
	fn upgrade_password_hash(
		&self,
		verified: &UserAccount<TId>,
		password_hash: &str,
	) -> impl std::future::Future<
		Output = Result<bool, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;

	/// Accepts a sign-in if the user is still as it was when the password was checked, in one
	/// atomic statement.
	///
	/// The security stamp and concurrency stamp must equal those in `verified`, and the user must
	/// not be locked out. Returns `false`, changing nothing, otherwise. The password hash is not
	/// compared: a new password always comes with a new security stamp, while an upgraded hash of
	/// the same password must not refuse a sign-in.
	fn complete_sign_in(
		&self,
		verified: &UserAccount<TId>,
		completion: SignInCompletion,
	) -> impl std::future::Future<
		Output = Result<bool, <Self as Repository<UserAccount<TId>>>::Error>,
	> + Send;
}

/// A lockout for [`UserAccountStore::set_lockout_end`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AdministratorLockout<'a> {
	/// Unix seconds.
	pub end: i64,
	/// The new security stamp.
	pub security_stamp: &'a str,
	/// The new concurrency stamp.
	pub concurrency_stamp: &'a str,
}

/// Leaves out the stamps.
impl std::fmt::Debug for AdministratorLockout<'_> {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		f.debug_struct("AdministratorLockout")
			.field("end", &self.end)
			.finish_non_exhaustive()
	}
}

/// A failed sign-in, for [`UserAccountStore::record_failed_access`]. Times are Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct FailedAccess {
	pub now: i64,
	/// The number of failures that starts a lockout.
	pub max_attempts: i32,
	/// When a lockout that starts now ends.
	pub lockout_end: i64,
}

/// What to check and write for [`UserAccountStore::complete_sign_in`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInCompletion {
	/// Unix seconds.
	pub now: i64,
	/// Whether `auto_lockout_end` counts, for users with `lockout_enabled`. `lockout_end` always
	/// does.
	pub check_auto_lockout: bool,
	/// Whether to clear the failure count and the expired automatic lockout.
	pub reset_failures: bool,
}
