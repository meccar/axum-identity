//! Names what code written against 0.1.0-rc.1 can import from `core::abstractions` and from the root
//! of the crate. If this does not compile, an update breaks the code of users.
#![allow(unused_imports, reason = "importing them is the test")]

mod abstractions {
	use axum_identity::core::abstractions::internal::{Page as _, PageRequest as _};
	use axum_identity::core::abstractions::public::Dialect as _;
	use axum_identity::core::abstractions::{
		DefaultPasswordValidator as _, IdentityKey as _, PasswordHasher as _,
		PasswordValidator as _, PasswordVerificationResult as _,
	};

	use axum_identity::core::abstractions::authorization_store::{
		AuthorizationStore as _, AuthorizedSession as _,
	};
	use axum_identity::core::abstractions::identity_id::IdentityId as _;
	use axum_identity::core::abstractions::identity_key::IdentityKey as _;
	use axum_identity::core::abstractions::identity_manager::TIdentityManager as _;
	use axum_identity::core::abstractions::repository::{Entity as _, Repository as _};
	use axum_identity::core::abstractions::role_manager::TRoleManager as _;
	use axum_identity::core::abstractions::role_store::RoleStore as _;
	use axum_identity::core::abstractions::rows_affected::RowsAffected as _;
	use axum_identity::core::abstractions::secret_protector::SecretProtector as _;
	use axum_identity::core::abstractions::security::password_hasher::{
		PasswordHasher as _, PasswordVerificationResult as _,
	};
	use axum_identity::core::abstractions::security::password_validator::{
		DefaultPasswordValidator as _, PasswordOwner as _, PasswordValidator as _,
	};
	use axum_identity::core::abstractions::security::{
		DefaultPasswordValidator as _, PasswordHasher as _, PasswordOwner as _,
		PasswordValidator as _, PasswordVerificationResult as _,
	};
	use axum_identity::core::abstractions::security_token_store::{
		Contact as _, ContactConfirmation as _, NewSecurityToken as _, PasswordReset as _,
		SecurityTokenStore as _,
	};
	use axum_identity::core::abstractions::session_authenticator::SessionAuthenticator as _;
	use axum_identity::core::abstractions::session_store::{
		IdleExtension as _, MAX_LISTED_SESSIONS as _, NewSession as _, SessionEmailChange as _,
		SessionPasswordChange as _, SessionRenewal as _, SessionStore as _, StoredSession as _,
	};
	use axum_identity::core::abstractions::sign_in_manager::{
		SignInResult as _, TSignInManager as _,
	};
	use axum_identity::core::abstractions::sql_entity::{
		SqlEntity as _, SqlKey as _, TextColumn as _, TextLimit as _,
	};
	use axum_identity::core::abstractions::two_factor_store::{
		AcceptedCode as _, AuthenticatorConfirmation as _, ChallengeCompletion as _,
		CodeLimits as _, NewRecoveryCodes as _, PendingSecret as _, SessionChange as _,
		StoredAuthenticator as _, TwoFactorRemoval as _, TwoFactorStore as _,
	};
	use axum_identity::core::abstractions::user_account_manager::TUserAccountManager as _;
	use axum_identity::core::abstractions::user_account_store::{
		AdministratorLockout as _, FailedAccess as _, SignInCompletion as _, UserAccountStore as _,
	};
	use axum_identity::core::abstractions::user_claim_manager::TUserClaimManager as _;
	use axum_identity::core::abstractions::user_claim_store::UserClaimStore as _;
	use axum_identity::core::abstractions::user_login_manager::TUserLoginManager as _;
	use axum_identity::core::abstractions::user_login_store::UserLoginStore as _;
	use axum_identity::core::abstractions::user_role_manager::TUserRoleManager as _;
	use axum_identity::core::abstractions::user_role_store::UserRoleStore as _;
	use axum_identity::core::abstractions::user_token_manager::TUserTokenManager as _;
	use axum_identity::core::abstractions::user_token_store::UserTokenStore as _;
}

mod root {
	use axum_identity::{
		ActionLimits as _, Argon2Options as _, Argon2PasswordHasher as _, AuthMethod as _,
		Decision as _, HashingOptions as _, IdentityBuilder as _, IdentityError as _,
		IdentityManager as _, IdentityOptions as _, InMemoryRateLimiter as _, LimitKey as _,
		LimitedAction as _, LockoutOptions as _, MigrationError as _, PasswordHasher as _,
		PasswordOptions as _, PasswordOwner as _, PasswordValidator as _,
		PasswordVerificationResult as _, Policy as _, Principal as _, Quota as _, RateLimiter as _,
		RenormalizedUsers as _, Role as _, RoleManager as _, SecretProtector as _,
		SecretToken as _, SessionAuthenticator as _, SessionInfo as _, SessionStart as _,
		SignInAttempt as _, SignInFailure as _, SignInManager as _, SignInOptions as _,
		SignInResult as _, SqlRoleStore as _, SqlUserAccountStore as _, SqlUserClaimStore as _,
		SqlUserLoginStore as _, SqlUserRoleStore as _, SqlUserTokenStore as _,
		TIdentityManager as _, TRoleManager as _, TSignInManager as _, TUserAccountManager as _,
		TUserClaimManager as _, TUserLoginManager as _, TUserRoleManager as _,
		TUserTokenManager as _, TokenOptions as _, TokenPurpose as _, UserAccount as _,
		UserAccountManager as _, UserClaim as _, UserClaimManager as _, UserLogin as _,
		UserLoginKey as _, UserLoginManager as _, UserOptions as _, UserProfile as _,
		UserRole as _, UserRoleKey as _, UserRoleManager as _, UserToken as _, UserTokenKey as _,
		UserTokenManager as _, export_migrations as _, migrate as _, normalize_role_name as _,
	};

	#[cfg(feature = "bcrypt")]
	use axum_identity::BcryptPasswordHasher as _;
	#[cfg(feature = "mfa")]
	use axum_identity::{
		Enrollment as _, SecondFactor as _, SecretKeyError as _, SecretKeys as _,
		TwoFactorAttempt as _, TwoFactorEnabled as _, TwoFactorFailure as _, TwoFactorManager as _,
		TwoFactorStatus as _,
	};
	#[cfg(feature = "web")]
	use axum_identity::{web::auth as _, web::limit as _};
}

/// A store that names the old path still implements `Repository::find_page`.
#[test]
fn the_old_path_of_a_page_is_the_same_type() {
	use axum_identity::core::abstractions::{internal, public};

	let request: public::PageRequest = internal::PageRequest::new(2, 10);
	let page: internal::Page<u8> = public::Page::new(vec![1], 11, &request);
	assert_eq!((page.page, page.total_pages()), (2, 2));
}
