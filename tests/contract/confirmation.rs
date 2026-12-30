//! Confirming an email address or phone number needs a token that was sent to it (SEC-7).

use axum_identity::core::abstractions::repository::Repository;
use axum_identity::core::abstractions::security_token_store::{
	Contact, ContactConfirmation, SecurityTokenStore,
};
use axum_identity::{IdentityError, IdentityOptions, SecretToken, TIdentityManager, UserAccount};
use tokio::task::JoinSet;

use crate::common::{
	OTHER_PASSWORD, PASSWORD, SignIn, TestDb, Users, db, migrated, sign_in, sign_in_with,
};

const BOTH: [Contact; 2] = [Contact::Email, Contact::Phone];

async fn register(sign_in: &SignIn, name: &str) -> UserAccount<String> {
	let mut user = UserAccount::<String>::create(name);
	user.email = Some(format!("{name}@example.com"));
	user.phone_number = Some(format!("555-{name}"));
	let users = sign_in.identity_manager();
	users.create(&mut user, PASSWORD).await.unwrap();
	user
}

async fn token(sign_in: &SignIn, user: &UserAccount<String>, contact: Contact) -> SecretToken {
	let users = sign_in.identity_manager();
	match contact {
		Contact::Email => users.generate_email_confirmation_token(user).await,
		Contact::Phone => users.generate_phone_confirmation_token(user).await,
		_ => unreachable!(),
	}
	.unwrap()
}

async fn confirm(
	sign_in: &SignIn,
	user: &mut UserAccount<String>,
	contact: Contact,
	token: &str,
) -> Result<(), IdentityError<sqlx::Error>> {
	let users = sign_in.identity_manager();
	match contact {
		Contact::Email => users.confirm_email(user, token).await,
		Contact::Phone => users.confirm_phone_number(user, token).await,
		_ => unreachable!(),
	}
}

async fn stored(sign_in: &SignIn, user: &UserAccount<String>) -> UserAccount<String> {
	let users = sign_in.identity_manager();
	users.find_by_id(&user.id).await.unwrap().unwrap()
}

fn confirmed(user: &UserAccount<String>) -> (bool, bool) {
	(user.email_confirmed, user.phone_number_confirmed)
}

fn only(contact: Contact) -> (bool, bool) {
	(contact == Contact::Email, contact == Contact::Phone)
}

/// The token must be refused, and nothing about the user may change.
async fn assert_refused(
	sign_in: &SignIn,
	user: &UserAccount<String>,
	contact: Contact,
	token: &str,
	why: &str,
) {
	let before = stored(sign_in, user).await;
	let mut copy = before.clone();
	let error = confirm(sign_in, &mut copy, contact, token).await;
	let error = error.expect_err(why);
	assert!(
		matches!(error, IdentityError::InvalidToken),
		"{why}: {error}"
	);
	assert_eq!(copy, before, "{why}");
	assert_eq!(stored(sign_in, user).await, before, "{why}");
}

async fn run(db: &TestDb, sql: &str) {
	let sql = sqlx::AssertSqlSafe(sql.to_owned());
	sqlx::raw_sql(sql).execute(&db.pool).await.unwrap();
}

async fn count(db: &TestDb) -> i64 {
	sqlx::query_scalar("SELECT COUNT(*) FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap()
}

#[tokio::test]
async fn a_token_confirms_one_address_once() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for contact in BOTH {
		let mut alice = register(&sign_in, &format!("alice{contact:?}")).await;
		assert_eq!(confirmed(&alice), (false, false));
		let session = sign_in.create_session(&alice).await.unwrap();
		let earlier = token(&sign_in, &alice, contact).await;
		let used = token(&sign_in, &alice, contact).await;
		let mut stale = alice.clone();
		confirm(&sign_in, &mut alice, contact, used.expose())
			.await
			.unwrap();
		assert_eq!(confirmed(&alice), only(contact));
		assert_eq!(alice, stored(&sign_in, &alice).await);
		for (token, why) in [(&used, "used"), (&earlier, "made useless")] {
			assert_refused(&sign_in, &alice, contact, token.expose(), why).await;
		}
		// Nobody is signed out.
		let owner = sign_in.find_session_user(session.expose()).await.unwrap();
		assert_eq!(owner.unwrap().id, alice.id);
		// A copy from before cannot take it back.
		let users = sign_in.identity_manager();
		let error = users.update(&mut stale).await;
		assert!(
			matches!(error, Err(IdentityError::ConcurrencyFailure)),
			"{error:?}"
		);
		assert_eq!(confirmed(&stored(&sign_in, &alice).await), only(contact));
	}
}

/// The flag can become false again without a new address. An old token must not bring it back.
#[tokio::test]
async fn a_used_token_stays_used() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let token = token(&sign_in, &alice, Contact::Email).await;
	users
		.confirm_email(&mut alice, token.expose())
		.await
		.unwrap();
	users
		.set_email(&mut alice, Some("alice@example.com"))
		.await
		.unwrap();
	assert!(!alice.email_confirmed);
	assert_refused(&sign_in, &alice, Contact::Email, token.expose(), "replay").await;
}

#[tokio::test]
async fn a_token_is_worthless_for_anything_else() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let mut alice = register(&sign_in, "alice").await;
	let bob = register(&sign_in, "bob").await;
	let email = token(&sign_in, &alice, Contact::Email).await;
	let phone = token(&sign_in, &alice, Contact::Phone).await;
	let users = sign_in.identity_manager();
	let reset = users.generate_password_reset_token(&alice).await.unwrap();
	let session = sign_in.create_session(&alice).await.unwrap();
	let hash: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM security_tokens")
		.fetch_all(&db.pool)
		.await
		.unwrap();
	assert!(
		hash.iter()
			.all(|hash| hash != email.expose() && hash != phone.expose())
	);
	for (contact, wrong) in [
		(Contact::Email, phone.expose()),
		(Contact::Phone, email.expose()),
	] {
		for wrong in [
			wrong,
			reset.expose(),
			session.expose(),
			&hash[0],
			alice.security_stamp.as_deref().unwrap(),
			&email.expose().to_uppercase(),
			"",
		] {
			assert_refused(&sign_in, &alice, contact, wrong, wrong).await;
		}
	}
	assert_refused(&sign_in, &bob, Contact::Email, email.expose(), "bob").await;
	assert_eq!(
		sign_in.find_session_user(email.expose()).await.unwrap(),
		None
	);
	let error = users
		.reset_password(&mut alice, email.expose(), OTHER_PASSWORD)
		.await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
	// All that has not used up the real one.
	users
		.confirm_email(&mut alice, email.expose())
		.await
		.unwrap();
}

#[tokio::test]
async fn whatever_ends_a_session_ends_a_token_too() {
	type Change = fn(&mut UserAccount<String>);
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let changes: [(&str, Change); 3] = [
		("name", |user| user.user_name.as_mut().unwrap().push('2')),
		("email", |user| {
			user.email = Some(format!("new{}", user.email.as_ref().unwrap()));
		}),
		("phone", |user| {
			user.phone_number.as_mut().unwrap().push('2');
		}),
	];
	for contact in BOTH {
		let mut alice = register(&sign_in, &format!("alice{contact:?}")).await;
		for (why, change) in changes {
			let token = token(&sign_in, &alice, contact).await;
			change(&mut alice);
			users.update(&mut alice).await.unwrap();
			assert_refused(&sign_in, &alice, contact, token.expose(), why).await;
		}
		let token = token(&sign_in, &alice, contact).await;
		users
			.set_password(&mut alice, OTHER_PASSWORD)
			.await
			.unwrap();
		assert_refused(&sign_in, &alice, contact, token.expose(), "password").await;
	}
	let bob = register(&sign_in, "bob").await;
	let token = token(&sign_in, &bob, Contact::Email).await;
	users
		.set_lockout_end(&mut bob.clone(), Some(i64::MAX))
		.await
		.unwrap();
	assert_refused(&sign_in, &bob, Contact::Email, token.expose(), "locked").await;
}

#[tokio::test]
async fn an_expired_token_is_refused() {
	let db = db!(migrated());
	let mut options = IdentityOptions::default();
	options.token.phone_confirmation_lifetime_secs = 0;
	let sign_in = sign_in_with(&db.pool, options);
	let alice = register(&sign_in, "alice").await;
	let email = token(&sign_in, &alice, Contact::Email).await;
	let lifetime: i64 = sqlx::query_scalar("SELECT expires_at - created_at FROM security_tokens")
		.fetch_one(&db.pool)
		.await
		.unwrap();
	assert_eq!(lifetime, 24 * 3600);
	run(&db, "UPDATE security_tokens SET expires_at = created_at").await;
	assert_refused(&sign_in, &alice, Contact::Email, email.expose(), "expired").await;
	let phone = token(&sign_in, &alice, Contact::Phone).await;
	assert_refused(
		&sign_in,
		&alice,
		Contact::Phone,
		phone.expose(),
		"no lifetime",
	)
	.await;
	let users = sign_in.identity_manager();
	assert_eq!(users.delete_expired_tokens().await.unwrap(), 2);
}

#[tokio::test]
async fn of_parallel_confirmations_exactly_one_succeeds() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..8 {
		let contact = BOTH[round % 2];
		let alice = register(&sign_in, &format!("alice{round}")).await;
		let same = token(&sign_in, &alice, contact).await;
		let other = token(&sign_in, &alice, contact).await;
		let mut requests = JoinSet::new();
		for request in 0..6 {
			let (sign_in, mut alice) = (sign_in.clone(), alice.clone());
			// Two tokens must not both work either: the first use ends the other.
			let token = if round < 4 || request % 2 == 0 {
				same.clone()
			} else {
				other.clone()
			};
			requests
				.spawn(async move { confirm(&sign_in, &mut alice, contact, token.expose()).await });
		}
		let results = requests.join_all().await;
		let won = results.iter().filter(|result| result.is_ok()).count();
		assert_eq!(won, 1, "{results:?}");
		for error in results.into_iter().filter_map(Result::err) {
			assert!(matches!(error, IdentityError::InvalidToken), "{error}");
		}
		assert_eq!(confirmed(&stored(&sign_in, &alice).await), only(contact));
		assert_eq!(count(&db).await, 0);
	}
}

/// More than one transaction of the clean-up, and it must neither stop early nor go too far.
#[tokio::test]
async fn the_clean_up_deletes_all_expired_tokens_and_no_others() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let alice = register(&sign_in, "alice").await;
	let live = token(&sign_in, &alice, Contact::Email).await;
	let row = |n| {
		let (expires, idle) = if n % 2 == 0 {
			(5, "NULL")
		} else {
			(9_999_999_999_i64, "5")
		};
		format!(
			"('{n}', '{}', 'session', 's', 1, {expires}, {idle})",
			alice.id
		)
	};
	let rows = (0..1001).map(row).collect::<Vec<_>>().join(",");
	let columns =
		"token_hash, user_id, purpose, security_stamp, created_at, expires_at, idle_expires_at";
	run(
		&db,
		&format!("INSERT INTO security_tokens ({columns}) VALUES {rows}"),
	)
	.await;
	let users = sign_in.identity_manager();
	assert_eq!(users.delete_expired_tokens().await.unwrap(), 1001);
	assert_eq!(users.delete_expired_tokens().await.unwrap(), 0);
	assert_eq!(count(&db).await, 1);
	users
		.confirm_email(&mut alice.clone(), live.expose())
		.await
		.unwrap();
}

/// Sign-outs and the clean-up lock the same rows. They must not deadlock.
#[tokio::test(flavor = "multi_thread")]
async fn confirmations_sign_outs_and_clean_up_can_run_together() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..40 {
		let alice = register(&sign_in, &format!("alice{round}")).await;
		let mut requests = JoinSet::new();
		for contact in BOTH {
			for _ in 0..3 {
				token(&sign_in, &alice, contact).await;
			}
			let token = token(&sign_in, &alice, contact).await;
			let (sign_in, mut alice) = (sign_in.clone(), alice.clone());
			requests.spawn(async move {
				confirm(&sign_in, &mut alice, contact, token.expose())
					.await
					.unwrap();
			});
		}
		for _ in 0..4 {
			let session = sign_in.create_session(&alice).await.unwrap();
			let sign_in = sign_in.clone();
			requests.spawn(async move {
				assert!(sign_in.revoke_session(session.expose()).await.unwrap());
				let users = sign_in.identity_manager();
				users.delete_expired_tokens().await.unwrap();
			});
		}
		requests.join_all().await;
		assert_eq!(confirmed(&stored(&sign_in, &alice).await), (true, true));
		assert_eq!(count(&db).await, 0);
	}
}

/// A changed address and its confirmation can arrive together. Only the address that the token was
/// sent to may end up confirmed.
#[tokio::test]
async fn a_new_address_is_never_confirmed_by_a_token_for_the_old_one() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	for round in 0..12 {
		let contact = BOTH[round % 2];
		let alice = register(&sign_in, &format!("alice{round}")).await;
		let token = token(&sign_in, &alice, contact).await;
		let mut changed = alice.clone();
		let users = sign_in.identity_manager();
		let change = async {
			match contact {
				Contact::Email => {
					let new = format!("new{round}@example.com");
					users.set_email(&mut changed, Some(&new)).await
				}
				Contact::Phone => users.set_phone_number(&mut changed, Some("555-new")).await,
				_ => unreachable!(),
			}
		};
		let mut copy = alice.clone();
		let (change, confirmation) = tokio::join!(
			change,
			confirm(&sign_in, &mut copy, contact, token.expose())
		);
		let after = stored(&sign_in, &alice).await;
		let same = after.email == alice.email && after.phone_number == alice.phone_number;
		assert_eq!(same, change.is_err(), "{change:?}");
		if same {
			assert!(confirmation.is_ok(), "{confirmation:?}");
			assert_eq!(confirmed(&after), only(contact));
		} else {
			assert_eq!(confirmed(&after), (false, false));
		}
	}
}

/// The manager checks some of this before. Between its check and the write, things can change.
#[tokio::test]
#[allow(clippy::too_many_lines)] // one condition after the other
async fn the_store_checks_everything_itself() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let store = Users::new(db.pool.clone());
	let bob = register(&sign_in, "bob").await;
	for contact in BOTH {
		let alice = register(&sign_in, &format!("alice{contact:?}")).await;
		run(&db, "DELETE FROM security_tokens").await;
		token(&sign_in, &alice, contact).await;
		let hash: String = sqlx::query_scalar("SELECT token_hash FROM security_tokens")
			.fetch_one(&db.pool)
			.await
			.unwrap();
		let address = match contact {
			Contact::Email => alice.email.as_deref(),
			Contact::Phone => alice.phone_number.as_deref(),
			_ => unreachable!(),
		};
		let stamp = alice.security_stamp.as_deref().unwrap();
		let good = || {
			let mut good = ContactConfirmation::new(contact, &alice.id, 1000);
			good.address = address.unwrap();
			good.token_hash = &hash;
			good.security_stamp = stamp;
			good.concurrency_stamp = "new";
			good
		};
		let refused = async |confirmation: ContactConfirmation<'_, String>, why: &str| {
			let before = store.find_by_id(&alice.id).await.unwrap();
			assert!(!store.confirm_contact(confirmation).await.unwrap(), "{why}");
			assert_eq!(store.find_by_id(&alice.id).await.unwrap(), before, "{why}");
			assert_eq!(count(&db).await, 1, "{why}");
		};
		let mut wrong = good();
		wrong.address = "other";
		refused(wrong, "address").await;
		let mut wrong = good();
		wrong.token_hash = "other";
		refused(wrong, "token").await;
		let mut wrong = good();
		wrong.security_stamp = "other";
		refused(wrong, "stamp").await;
		let bobs = bob.security_stamp.as_deref().unwrap();
		let mut wrong = good();
		wrong.user_id = &bob.id;
		wrong.security_stamp = bobs;
		refused(wrong, "user").await;
		let live = [
			format!("security_tokens SET expires_at = 1001, security_stamp = '{stamp}'"),
			format!(
				"security_tokens SET purpose = '{}'",
				contact.purpose().as_str()
			),
			format!("security_tokens SET user_id = '{}'", alice.id),
			"user_accounts SET lockout_end = NULL".to_owned(),
		];
		for (state, why) in [
			(
				"security_tokens SET expires_at = 1000".to_owned(),
				"expired",
			),
			(
				"security_tokens SET security_stamp = 'old'".to_owned(),
				"old token",
			),
			(
				"security_tokens SET purpose = 'session'".to_owned(),
				"purpose",
			),
			(
				format!("security_tokens SET user_id = '{}'", bob.id),
				"bob's token",
			),
			("user_accounts SET lockout_end = 1001".to_owned(), "locked"),
		] {
			for state in &live {
				run(&db, &format!("UPDATE {state}")).await;
			}
			run(&db, &format!("UPDATE {state}")).await;
			refused(good(), why).await;
		}
		for state in &live {
			run(&db, &format!("UPDATE {state}")).await;
		}
		assert!(store.confirm_contact(good()).await.unwrap());
		let after = store.find_by_id(&alice.id).await.unwrap().unwrap();
		assert_eq!(confirmed(&after), only(contact));
		assert_eq!(after.concurrency_stamp.as_deref(), Some("new"));
	}
}

/// Neither saving nor creating a user may confirm what nobody has proved.
#[tokio::test]
async fn nothing_else_confirms_an_address() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut alice = register(&sign_in, "alice").await;
	let set: [fn(&mut UserAccount<String>); 2] = [
		|user| user.email_confirmed = true,
		|user| user.phone_number_confirmed = true,
	];
	for set in set {
		let mut copy = alice.clone();
		set(&mut copy);
		let error = users.update(&mut copy).await;
		assert!(matches!(error, Err(IdentityError::NotAllowed)), "{error:?}");
		let mut new = UserAccount::<String>::create("new");
		new.email = Some("new@example.com".into());
		new.phone_number = Some("1".into());
		set(&mut new);
		let error = users.create(&mut new, PASSWORD).await;
		assert!(matches!(error, Err(IdentityError::NotAllowed)), "{error:?}");
		assert_eq!(users.find_by_id(&new.id).await.unwrap(), None);
	}
	assert_eq!(stored(&sign_in, &alice).await, alice);

	// With proof given in another way, there are methods that say so.
	users.confirm_email_without_proof(&mut alice).await.unwrap();
	users
		.confirm_phone_number_without_proof(&mut alice)
		.await
		.unwrap();
	assert_eq!(confirmed(&stored(&sign_in, &alice).await), (true, true));
	// A new address or number is unconfirmed again, however it is changed.
	alice.phone_number = Some("555-new".into());
	users.update(&mut alice).await.unwrap();
	assert_eq!(confirmed(&stored(&sign_in, &alice).await), (true, false));
	alice.email = Some("new@example.com".into());
	users.update(&mut alice).await.unwrap();
	assert_eq!(confirmed(&stored(&sign_in, &alice).await), (false, false));
	// A failed save does not leave a confirmed copy behind.
	let mut stale = register(&sign_in, "carol").await;
	users.update(&mut stale.clone()).await.unwrap();
	let error = users.confirm_email_without_proof(&mut stale).await;
	assert!(
		matches!(error, Err(IdentityError::ConcurrencyFailure)),
		"{error:?}"
	);
	assert!(!stale.email_confirmed);
	// The same if the database refuses it.
	let mut taken = stored(&sign_in, &stale).await;
	taken.email = Some("new@example.com".into());
	let error = users.confirm_email_without_proof(&mut taken).await;
	assert!(
		matches!(error, Err(IdentityError::DuplicateEmail)),
		"{error:?}"
	);
	assert!(!taken.email_confirmed);
}

#[tokio::test]
async fn there_is_nothing_to_confirm_without_an_address() {
	let db = db!(migrated());
	let sign_in = sign_in(&db.pool);
	let users = sign_in.identity_manager();
	let mut nobody = UserAccount::<String>::create("nobody");
	users.create(&mut nobody, PASSWORD).await.unwrap();
	for phone in [None, Some(" ")] {
		users.set_phone_number(&mut nobody, phone).await.unwrap();
		let error = users.generate_phone_confirmation_token(&nobody).await;
		assert!(
			matches!(error, Err(IdentityError::InvalidPhoneNumber)),
			"{error:?}"
		);
		let error = users.confirm_phone_number_without_proof(&mut nobody).await;
		assert!(
			matches!(error, Err(IdentityError::InvalidPhoneNumber)),
			"{error:?}"
		);
	}
	let error = users.generate_email_confirmation_token(&nobody).await;
	assert!(
		matches!(error, Err(IdentityError::InvalidEmail)),
		"{error:?}"
	);
	for contact in BOTH {
		assert_refused(&sign_in, &nobody, contact, "", "no address").await;
	}
	// A copy that was not saved: the token is for an address that is not the user's.
	let mut alice = register(&sign_in, "alice").await;
	let mut unsaved = alice.clone();
	unsaved.email = Some("victim@example.com".into());
	let token = token(&sign_in, &unsaved, Contact::Email).await;
	assert_refused(&sign_in, &alice, Contact::Email, token.expose(), "unsaved").await;
	users
		.set_email(&mut alice, Some("victim@example.com"))
		.await
		.unwrap();
	assert_refused(
		&sign_in,
		&alice,
		Contact::Email,
		token.expose(),
		"saved later",
	)
	.await;
	users.delete(&alice).await.unwrap();
	let error = users.confirm_email(&mut alice, token.expose()).await;
	assert!(
		matches!(error, Err(IdentityError::InvalidToken)),
		"{error:?}"
	);
}
