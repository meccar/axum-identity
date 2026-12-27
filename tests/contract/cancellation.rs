//! Axum drops the handler when a client hangs up, at any `.await`. A transaction that this cuts short
//! must leave nothing behind for the next user of its connection.

use std::time::Duration;

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::infra::stores::role_store::SqlRoleStore;
use axum_identity::infra::stores::{SqlUserClaimStore, SqlUserRoleStore};
use axum_identity::{
	AuthMethod, Role, RoleManager, SecretToken, SessionAuthenticator, SessionStart, SignInResult,
	TIdentityManager, TUserClaimManager, TUserRoleManager, UserAccount, UserClaim,
	UserClaimManager, UserRole, UserRoleManager,
};
use sqlx::pool::PoolOptions;

use crate::backend::Db;
use crate::common::{
	OTHER_PASSWORD, PASSWORD, SignIn, TestDb, db, give_up_after, migrated, sign_in,
};

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.email = Some(format!("{name}@example.com"));
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

/// A new user each time, for calls that change one.
async fn someone(sign_in: &SignIn) -> UserAccount<String> {
	register(sign_in, &uuid::Uuid::new_v4().to_string()).await
}

async fn start(sign_in: &SignIn, user: &UserAccount<String>) -> SecretToken {
	let start = SessionStart::new([AuthMethod::Password]);
	sign_in.create_session_with(user, start).await.unwrap()
}

/// Gives up `call` at each point where it waits, on an application instance with one new connection.
/// Whoever uses that connection next has to see what others store, and others what they store.
async fn cancel_everywhere<T>(
	db: &TestDb,
	name: &str,
	prepare: impl AsyncFn(&SignIn) -> T,
	call: impl AsyncFn(&SignIn, T),
) {
	let elsewhere = sign_in(&db.pool);
	let bob = register(&elsewhere, &format!("bob-{name}")).await;
	// A thread of this process answers for SQLite, sometimes before anyone has to wait.
	// So a few calls in a row have to finish before the end.
	let (enough, least) = match <Db as sqlx::Database>::NAME {
		"SQLite" => (5, 2),
		_ => (1, 5),
	};
	let mut finished = 0;
	let mut waits = 0;
	while finished < enough {
		let argument = prepare(&elsewhere).await;
		let revoked = elsewhere.create_session(&bob).await.unwrap();
		let signed_out = elsewhere.create_session(&bob).await.unwrap();
		let pool = PoolOptions::<Db>::new()
			.max_connections(1)
			.acquire_timeout(Duration::from_secs(5))
			.connect_with(db.pool.connect_options().as_ref().clone())
			.await
			.unwrap();
		let here = sign_in(&pool);
		let done = give_up_after(waits, call(&here, argument)).await;

		let check = async {
			let user = here.authenticate_session(revoked.expose()).await;
			assert!(user.expect("the pool has its connection").is_some());
			assert!(elsewhere.revoke_session(revoked.expose()).await.unwrap());
			let user = here.authenticate_session(revoked.expose()).await.unwrap();
			assert!(user.is_none(), "a revoked session is accepted");
			assert!(here.revoke_session(signed_out.expose()).await.unwrap());
			let user = elsewhere.authenticate_session(signed_out.expose()).await;
			assert!(user.unwrap().is_none(), "a sign-out is not stored");
			pool.close().await;
		};
		println!("{name}, given up after waiting {waits} times");
		let checked = tokio::time::timeout(Duration::from_secs(10), check).await;
		checked.expect("nobody waits for the abandoned call");
		if done {
			finished += 1;
		} else {
			finished = 0;
			waits += 1;
		}
	}
	assert!(waits >= least, "{name} finished after {waits}");
}

#[tokio::test]
async fn a_cancelled_password_confirmation_leaves_nothing_behind() {
	let db = db!(migrated());
	let alice = register(&sign_in(&db.pool), "alice").await;
	cancel_everywhere(
		&db,
		"confirm_password",
		async |elsewhere| elsewhere.create_session(&alice).await.unwrap(),
		async |here, session| {
			let session = here.confirm_password(session.expose(), PASSWORD).await;
			session.unwrap();
		},
	)
	.await;
}

#[tokio::test]
async fn a_cancelled_email_confirmation_leaves_nothing_behind() {
	let db = db!(migrated());
	cancel_everywhere(
		&db,
		"confirm_email",
		async |elsewhere| {
			let alice = register(elsewhere, &uuid::Uuid::new_v4().to_string()).await;
			let users = elsewhere.identity_manager();
			let token = users.generate_email_confirmation_token(&alice).await;
			(alice, token.unwrap())
		},
		async |here, (mut alice, token)| {
			let users = here.identity_manager();
			let confirmed = users.confirm_email(&mut alice, token.expose()).await;
			confirmed.unwrap();
		},
	)
	.await;
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn a_cancelled_enrollment_leaves_nothing_behind() {
	use axum_identity::{SecretKeys, TwoFactorManager};

	let db = db!(migrated());
	let alice = register(&sign_in(&db.pool), "alice").await;
	cancel_everywhere(
		&db,
		"begin_enrollment",
		async |elsewhere| {
			let start = SessionStart::new([AuthMethod::Password]);
			elsewhere.create_session_with(&alice, start).await.unwrap()
		},
		async |here, session| {
			let keys = SecretKeys::new("1", b"0123456789abcdefghijklmnopqrstuv").unwrap();
			let two_factor = TwoFactorManager::new(here.clone(), keys, "Example");
			let enrollment = two_factor.begin_enrollment(session.expose(), None).await;
			enrollment.unwrap();
		},
	)
	.await;
}

#[tokio::test]
async fn a_cancelled_batch_leaves_nothing_behind() {
	let db = db!(migrated());
	let roles: Vec<_> = (0..3)
		.map(|i| Role::new(i.to_string(), format!("role {i}")))
		.collect();
	cancel_everywhere(
		&db,
		"bulk_update",
		async |_| {
			let store = SqlRoleStore::<Db, String>::new(db.pool.clone());
			store.bulk_upsert(&roles, &["id"]).await.unwrap();
		},
		async |here, ()| {
			let pool = here.identity_manager().manager().store().pool();
			let store = SqlRoleStore::<Db, String>::new(pool.clone());
			assert_eq!(store.bulk_update(&roles).await.unwrap(), 3);
		},
	)
	.await;
}

/// RT-708: every other kind of change to a user or their sessions.
#[tokio::test]
async fn a_cancelled_sign_in_leaves_nothing_behind() {
	let db = db!(migrated());
	register(&sign_in(&db.pool), "alice").await;
	for (name, password, result) in [
		("sign-in", PASSWORD, SignInResult::Success),
		("wrong", "wrong", SignInResult::InvalidCredentials),
	] {
		cancel_everywhere(
			&db,
			name,
			async |elsewhere| {
				let users = elsewhere.identity_manager();
				let mut alice = users.find_by_name("alice").await.unwrap().unwrap();
				users.reset_access_failed_count(&mut alice).await.unwrap();
			},
			async |here, ()| {
				let attempt = here.authenticate("alice", password, true).await;
				assert_eq!(attempt.unwrap().result, result);
			},
		)
		.await;
	}
}

#[tokio::test]
async fn a_cancelled_password_change_leaves_nothing_behind() {
	let db = db!(migrated());
	cancel_everywhere(
		&db,
		"change_password",
		async |elsewhere| start(elsewhere, &someone(elsewhere).await).await,
		async |here, session| {
			let session = session.expose();
			let changed = here.change_password(session, PASSWORD, OTHER_PASSWORD);
			changed.await.unwrap();
		},
	)
	.await;
	cancel_everywhere(
		&db,
		"reset_password",
		async |elsewhere| {
			let user = someone(elsewhere).await;
			let users = elsewhere.identity_manager();
			let token = users.generate_password_reset_token(&user).await.unwrap();
			(user, token)
		},
		async |here, (mut user, token)| {
			let users = here.identity_manager();
			let reset = users.reset_password(&mut user, token.expose(), OTHER_PASSWORD);
			reset.await.unwrap();
		},
	)
	.await;
}

#[tokio::test]
async fn a_cancelled_change_of_the_address_leaves_nothing_behind() {
	let db = db!(migrated());
	cancel_everywhere(
		&db,
		"confirm_email_change",
		async |elsewhere| {
			let user = someone(elsewhere).await;
			let (asking, session) = (start(elsewhere, &user).await, start(elsewhere, &user).await);
			let email = format!("new-{}", user.email.unwrap());
			let token = elsewhere
				.generate_email_change_token(asking.expose(), &email)
				.await;
			(session, email, token.unwrap())
		},
		async |here, (session, email, token)| {
			here.confirm_email_change(session.expose(), &email, token.expose())
				.await
				.unwrap();
		},
	)
	.await;
}

#[tokio::test]
async fn a_cancelled_sign_out_leaves_nothing_behind() {
	let db = db!(migrated());
	cancel_everywhere(
		&db,
		"revoke_sessions",
		async |elsewhere| {
			let user = someone(elsewhere).await;
			start(elsewhere, &user).await;
			user.id
		},
		async |here, id| assert_eq!(here.revoke_sessions(&id).await.unwrap(), 1),
	)
	.await;
	cancel_everywhere(
		&db,
		"delete_expired_tokens",
		async |elsewhere| {
			// Exactly one, or there would be more to wait for each time.
			let sql = "DELETE FROM security_tokens";
			sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
			start(elsewhere, &someone(elsewhere).await).await;
			let sql = "UPDATE security_tokens SET expires_at = 1";
			sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
		},
		async |here, ()| {
			let users = here.identity_manager();
			assert_eq!(users.delete_expired_tokens().await.unwrap(), 1);
		},
	)
	.await;
}

#[tokio::test]
async fn a_cancelled_change_of_roles_or_claims_leaves_nothing_behind() {
	let db = db!(migrated());
	cancel_everywhere(
		&db,
		"roles-and-claims",
		async |elsewhere| someone(elsewhere).await.id,
		async |here, user_id| {
			let pool = here.identity_manager().manager().store().pool();
			let roles = RoleManager::new(SqlRoleStore::<Db, String>::new(pool.clone()));
			let members = UserRoleManager::new(SqlUserRoleStore::<Db, String>::new(pool.clone()));
			let claims = UserClaimManager::new(SqlUserClaimStore::<Db, String>::new(pool.clone()));
			let role = Role::<String>::create(&user_id);
			roles.create(&role).await.unwrap();
			let member = UserRole::new(user_id.clone(), role.id.clone());
			members.add_to_role(&member).await.unwrap();
			let mut claim = UserClaim::create(user_id.clone());
			claim.claim_type = Some("plan".into());
			claims.add_claim(&claim).await.unwrap();
			assert!(claims.remove_claim(&user_id, &claim.id).await.unwrap());
			let removed = members.remove_from_role(&user_id, &role.id).await;
			assert!(removed.unwrap());
		},
	)
	.await;
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn a_cancelled_second_step_leaves_nothing_behind() {
	use super::two_factor::{challenge, enroll, two_factor};
	use axum_identity::SecondFactor;

	let db = db!(migrated());
	for recovery in [false, true] {
		cancel_everywhere(
			&db,
			if recovery { "recovery-code" } else { "code" },
			async |elsewhere| {
				let name = uuid::Uuid::new_v4().to_string();
				let (_, device, _) = enroll(&db, elsewhere, &name).await;
				(challenge(elsewhere, &name).await, device)
			},
			async |here, (challenge, device)| {
				let code = device.code();
				let factor = if recovery {
					SecondFactor::RecoveryCode(device.recovery_codes[0].expose())
				} else {
					SecondFactor::Code(&code)
				};
				let two_factor = two_factor(here);
				let attempt = two_factor.complete_sign_in(challenge.expose(), factor, false);
				assert!(attempt.await.unwrap().session.is_some());
			},
		)
		.await;
	}
}

#[cfg(feature = "mfa")]
#[tokio::test]
async fn a_cancelled_change_of_two_factor_leaves_nothing_behind() {
	use super::two_factor::{Device, enroll, two_factor};
	use axum_identity::SecondFactor;

	let db = db!(migrated());
	cancel_everywhere(
		&db,
		"confirm_enrollment",
		async |elsewhere| {
			let session = start(elsewhere, &someone(elsewhere).await).await;
			let two_factor = two_factor(elsewhere);
			let begun = two_factor.begin_enrollment(session.expose(), None).await;
			(session, Device::new(&begun.unwrap()))
		},
		async |here, (session, device)| {
			let (two_factor, code) = (two_factor(here), device.code());
			let enabled = two_factor.confirm_enrollment(session.expose(), &code);
			enabled.await.unwrap();
		},
	)
	.await;
	for name in ["disable", "regenerate_recovery_codes"] {
		cancel_everywhere(
			&db,
			name,
			async |elsewhere| enroll(&db, elsewhere, &uuid::Uuid::new_v4().to_string()).await,
			async |here, (_, device, session)| {
				let (two_factor, code) = (two_factor(here), device.code());
				if name == "disable" {
					let factor = SecondFactor::Code(&code);
					let session = two_factor.disable(session.expose(), factor).await;
					session.unwrap();
				} else {
					let codes = two_factor
						.regenerate_recovery_codes(session.expose(), &code)
						.await;
					assert_eq!(codes.unwrap().len(), 10);
				}
			},
		)
		.await;
	}
}
