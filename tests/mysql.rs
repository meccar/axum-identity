#![cfg(feature = "mysql")]

mod common;
mod contract;

mod backend {
	use std::str::FromStr;

	use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
	use sqlx::{AssertSqlSafe, Connection};

	use crate::common::{TestDb, server_url};

	pub(crate) type Db = sqlx::MySql;

	pub(crate) async fn empty() -> Option<TestDb> {
		let server =
			MySqlConnectOptions::from_str(&server_url("TEST_MYSQL_URL")?).expect("TEST_MYSQL_URL");
		let name = format!("axum_identity_{}", uuid::Uuid::new_v4().simple());
		run(&server, format!("CREATE DATABASE {name}")).await;
		let options = server.clone().database(&name);
		// After a failed test a connection can still hold a lock on the database, and it cannot be
		// closed while cleanup blocks the runtime. Rather leave the database than wait forever.
		let drop = format!("SET lock_wait_timeout = 10; DROP DATABASE {name}");
		let cleanup = move || {
			tokio::runtime::Runtime::new()
				.expect("start the cleanup runtime")
				.block_on(run(&server, drop));
		};
		Some(TestDb::new(options, cleanup).await)
	}

	async fn run(server: &MySqlConnectOptions, sql: String) {
		let mut connection = MySqlConnection::connect_with(server)
			.await
			.expect("connect to the server");
		sqlx::raw_sql(AssertSqlSafe(sql))
			.execute(&mut connection)
			.await
			.expect("manage the test database");
	}
}

/// Without this flag, `MySQL` reports no row for an update that changes nothing.
#[tokio::test]
async fn an_unchanged_row_is_found_without_the_found_rows_flag() {
	use axum_identity::Role;
	use axum_identity::core::abstractions::repository::Repository;
	use axum_identity::infra::stores::role_store::SqlRoleStore;

	let db = common::db!(common::migrated());
	let options = db.pool.connect_options().as_ref().clone().found_rows(false);
	let pool = sqlx::MySqlPool::connect_with(options).await.unwrap();
	let roles = SqlRoleStore::<sqlx::MySql, String>::new(pool.clone());
	let role = Role::new("1".to_owned(), "admin");
	roles.create(&role).await.unwrap();
	roles.update(&role).await.unwrap();
	assert!(roles.delete(&role.id).await.unwrap());
	let gone = roles.update(&role).await.unwrap_err();
	assert!(matches!(gone, sqlx::Error::RowNotFound), "{gone}");
	pool.close().await;
}

/// Only an abandoned transaction costs a connection, not one that changes nothing.
#[tokio::test]
async fn a_refused_change_is_undone_and_keeps_its_connection() {
	use axum_identity::core::abstractions::repository::Repository;
	use axum_identity::core::abstractions::security_token_store::{
		Contact, ContactConfirmation, SecurityTokenStore,
	};

	let db = common::db!(common::migrated());
	let options = db.pool.connect_options().as_ref().clone();
	let pool = sqlx::mysql::MySqlPoolOptions::new().max_connections(1);
	let pool = pool.connect_with(options).await.unwrap();
	let connection = async || {
		let id = sqlx::query_scalar::<_, u64>("SELECT CONNECTION_ID()");
		id.fetch_one(&pool).await.unwrap()
	};
	let users = common::Users::new(pool.clone());
	let mut alice = common::full_user("alice");
	alice.email_confirmed = false;
	users.create(&alice).await.unwrap();
	let before = connection().await;
	let mut unknown = ContactConfirmation::new(Contact::Email, &alice.id, 1);
	unknown.address = "alice@example.com";
	unknown.token_hash = "unknown";
	unknown.security_stamp = "security";
	unknown.concurrency_stamp = "new";
	let refused = users.confirm_contact(unknown);
	assert!(!refused.await.unwrap());
	assert_eq!(connection().await, before);
	let elsewhere = common::Users::new(db.pool.clone());
	let stored = elsewhere.find_by_id(&alice.id).await.unwrap().unwrap();
	assert_eq!(stored, alice);
	elsewhere.update(&alice).await.unwrap(); // Nobody holds the lock any more
	pool.close().await;
}

/// RT-708: an error in the middle of a transaction, here because someone else holds the lock too long.
/// `MySQL` then undoes only the statement, and the transaction stays open.
#[tokio::test]
async fn a_lock_timeout_in_a_transaction_ends_it() {
	use axum_identity::{SessionAuthenticator, TIdentityManager, UserAccount};

	let db = common::db!(common::migrated());
	let elsewhere = common::sign_in(&db.pool);
	let mut alice = UserAccount::<String>::create("alice");
	let users = elsewhere.identity_manager();
	users.create(&mut alice, common::PASSWORD).await.unwrap();
	let session = elsewhere.create_session(&alice).await.unwrap();
	let options = db.pool.connect_options().as_ref().clone();
	let pool = sqlx::mysql::MySqlPoolOptions::new()
		.max_connections(1)
		.after_connect(|connection, _| {
			Box::pin(async move {
				let limit = sqlx::raw_sql("SET SESSION innodb_lock_wait_timeout = 1");
				limit.execute(connection).await.map(drop)
			})
		})
		.connect_with(options)
		.await
		.unwrap();
	let here = common::sign_in(&pool);
	let connection = async || {
		let id = sqlx::query_scalar::<_, u64>("SELECT CONNECTION_ID()");
		id.fetch_one(&pool).await.unwrap()
	};
	// Once the first statement waits, for the user, and once the second, for the session.
	for table in ["user_accounts", "security_tokens"] {
		let before = connection().await;
		let mut blocker = db.pool.begin().await.unwrap();
		let lock = format!("SELECT * FROM {table} FOR UPDATE");
		sqlx::raw_sql(sqlx::AssertSqlSafe(lock))
			.execute(&mut *blocker)
			.await
			.unwrap();
		let stamp = alice.security_stamp.as_deref().unwrap();
		let hash = "SELECT token_hash FROM security_tokens";
		let hash: String = sqlx::query_scalar(hash)
			.fetch_one(&mut *blocker)
			.await
			.unwrap();
		let store = here.identity_manager().manager().store();
		let error = {
			use axum_identity::core::abstractions::session_store::{SessionRenewal, SessionStore};
			let mut renewal = SessionRenewal::new(&alice.id, 1);
			renewal.security_stamp = stamp;
			renewal.old_token_hash = &hash;
			renewal.new_token_hash = "new";
			store.renew_session(renewal).await.unwrap_err()
		};
		let code = error
			.as_database_error()
			.and_then(sqlx::error::DatabaseError::code);
		assert_eq!(code.as_deref(), Some("HY000"), "{table}: {error}");
		blocker.rollback().await.unwrap();
		assert_ne!(connection().await, before, "{table}");
		// Nobody holds a lock, and nothing was changed.
		let user = elsewhere.authenticate_session(session.expose()).await;
		assert!(user.unwrap().is_some());
		let locked = elsewhere.confirm_password(session.expose(), "wrong").await;
		assert!(matches!(
			locked,
			Err(axum_identity::IdentityError::PasswordMismatch)
		));
	}
	pool.close().await;
}

/// The pool setting that the documents recommend to hosts (DB-18): `SQLx` alone leaves the connection in a
/// transaction, or never gets it back, if a transaction of the host is given up.
#[tokio::test]
async fn the_documented_pool_setting_ends_abandoned_transactions_of_the_host() {
	use std::time::Duration;

	let db = common::db!(common::migrated());
	let options = db.pool.connect_options().as_ref().clone();
	let count = "SELECT COUNT(*) FROM roles WHERE id = ?";
	let mut give_ups = common::GiveUps::default();
	while !give_ups.done() {
		let waits = give_ups.waits;
		let pool = sqlx::mysql::MySqlPoolOptions::new()
			.max_connections(1)
			.acquire_timeout(Duration::from_secs(5))
			.after_release(|connection, _| {
				Box::pin(async move {
					let undo = sqlx::raw_sql("ROLLBACK").execute(connection);
					let undone = tokio::time::timeout(Duration::from_secs(1), undo).await;
					Ok(matches!(undone, Ok(Ok(_))))
				})
			})
			.connect_with(options.clone())
			.await
			.unwrap();
		let transaction = async {
			let mut tx = pool.begin().await.unwrap();
			let found = sqlx::query_scalar::<_, i64>(count).bind("none");
			assert_eq!(found.fetch_one(&mut *tx).await.unwrap(), 0);
			tx.commit().await.unwrap();
		};
		give_ups.run(transaction).await;

		let id = uuid::Uuid::new_v4().to_string();
		sqlx::query("INSERT INTO roles (id, name, normalized_name) VALUES (?, ?, ?)")
			.bind(&id)
			.bind(&id)
			.bind(&id)
			.execute(&pool)
			.await
			.unwrap();
		let stored = sqlx::query_scalar::<_, i64>(count).bind(&id);
		let stored = stored.fetch_one(&db.pool).await.unwrap();
		assert_eq!(stored, 1, "given up after waiting {waits} times");
		pool.close().await;
	}
	assert!(give_ups.waits > 1);
}

/// Passes on what the server says, but stops after a number of bytes until told to go on.
struct Gate {
	left: std::sync::Mutex<Option<usize>>,
	stopped: tokio::sync::Notify,
	opened: tokio::sync::Notify,
}

impl Gate {
	/// How many of `wanted` bytes may pass now.
	async fn pass(&self, wanted: usize) -> usize {
		loop {
			match &mut *self.left.lock().unwrap() {
				None => return wanted,
				Some(0) => self.stopped.notify_one(),
				Some(left) => {
					let now = wanted.min(*left);
					*left -= now;
					return now;
				}
			}
			self.opened.notified().await;
		}
	}

	fn stop_after(&self, bytes: usize) {
		*self.left.lock().unwrap() = Some(bytes);
	}

	fn open(&self) {
		*self.left.lock().unwrap() = None;
		self.opened.notify_one();
	}
}

/// A way to the server for one connection at a time, and its port.
async fn gated(server: String) -> (std::sync::Arc<Gate>, u16) {
	use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};

	let gate = std::sync::Arc::new(Gate {
		left: std::sync::Mutex::new(None),
		stopped: tokio::sync::Notify::new(),
		opened: tokio::sync::Notify::new(),
	});
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let port = listener.local_addr().unwrap().port();
	let answers = gate.clone();
	tokio::spawn(async move {
		while let Ok((client, _)) = listener.accept().await {
			let server = tokio::net::TcpStream::connect(&server).await.unwrap();
			let (mut from_client, mut to_client) = client.into_split();
			let (mut from_server, mut to_server) = server.into_split();
			tokio::spawn(async move {
				let _ = copy(&mut from_client, &mut to_server).await;
				let _ = to_server.shutdown().await;
			});
			let gate = answers.clone();
			tokio::spawn(async move {
				let mut buffer = [0; 4096];
				while let Ok(read @ 1..) = from_server.read(&mut buffer).await {
					let mut rest = &buffer[..read];
					while !rest.is_empty() {
						let now = gate.pass(rest.len()).await;
						if to_client.write_all(&rest[..now]).await.is_err() {
							return;
						}
						rest = &rest[now..];
					}
				}
				let _ = to_client.shutdown().await;
			});
		}
	});
	(gate, port)
}

/// Over a network an answer can arrive in pieces. `SQLx` alone never gets a connection back whose
/// request was given up between two pieces of the answer to a new statement.
///
/// So this looks at the place in the pool, and not at how soon the next request succeeds: that one has
/// to log in again, which can take seconds on a busy server although nothing is lost.
#[tokio::test]
async fn a_request_given_up_in_the_middle_of_an_answer_does_not_cost_the_pool_a_connection() {
	use std::time::{Duration, Instant};

	use axum_identity::{SessionAuthenticator, SignInResult, TIdentityManager, UserAccount};

	let db = common::db!(common::migrated());
	let options = db.pool.connect_options().as_ref().clone();
	let server = format!("{}:{}", options.get_host(), options.get_port());
	let elsewhere = common::sign_in(&db.pool);
	let mut alice = UserAccount::<String>::create("alice");
	let users = elsewhere.identity_manager();
	users.create(&mut alice, common::PASSWORD).await.unwrap();
	let session = elsewhere.create_session(&alice).await.unwrap();

	for call in ["session", "unknown user"] {
		let mut cuts = 0;
		for bytes in (1..).step_by(150) {
			let (gate, port) = gated(server.clone()).await;
			let options = options.clone().host("127.0.0.1").port(port);
			let pool = sqlx::mysql::MySqlPoolOptions::new()
				.max_connections(1)
				.connect_with(options.ssl_mode(sqlx::mysql::MySqlSslMode::Disabled))
				.await
				.unwrap();
			let here = common::sign_in(&pool);
			gate.stop_after(bytes);
			let request = async {
				if call == "session" {
					let user = here.authenticate_session(session.expose()).await;
					assert!(user.unwrap().is_some());
				} else {
					let attempt = here.authenticate("nobody", "wrong", true).await;
					assert_eq!(attempt.unwrap().result, SignInResult::InvalidCredentials);
				}
			};
			let finished = tokio::select! {
				() = request => true,
				() = gate.stopped.notified() => false,
			};
			gate.open();
			// The request is gone, so its connection is closed, which needs no answer of the server, or
			// goes back after a ping, which does. A lost one keeps its place for good.
			let given_up = Instant::now();
			let returned = async {
				while pool.size() as usize != pool.num_idle() {
					tokio::time::sleep(Duration::from_millis(1)).await;
				}
			};
			let returned = tokio::time::timeout(Duration::from_secs(30), returned).await;
			assert!(
				returned.is_ok(),
				"{call}, after {bytes} bytes: not back after 30 s"
			);
			// `SQLx` gives up a close that hangs after 5 s. Until then it takes a place.
			let closed_in_time = pool.size() > 0 || given_up.elapsed() < Duration::from_secs(5);
			assert!(closed_in_time, "{call}, after {bytes} bytes: closing hung");
			let user = here.authenticate_session(session.expose()).await;
			let user = user.unwrap_or_else(|error| panic!("{call}, after {bytes} bytes: {error}"));
			assert!(user.is_some());
			pool.close().await;
			if finished {
				break;
			}
			cuts += 1;
		}
		assert!(cuts > 5, "{call}: {cuts}");
	}
}

/// Anyone can provoke one, for example with a name that is taken.
#[tokio::test]
async fn an_error_of_the_database_does_not_cost_a_connection() {
	use axum_identity::core::abstractions::repository::Repository;

	let db = common::db!(common::migrated());
	let options = db.pool.connect_options().as_ref().clone();
	let pool = sqlx::mysql::MySqlPoolOptions::new().max_connections(1);
	let pool = pool.connect_with(options).await.unwrap();
	let connection = async || {
		let id = sqlx::query_scalar::<_, u64>("SELECT CONNECTION_ID()");
		id.fetch_one(&pool).await.unwrap()
	};
	let before = connection().await;
	let users = common::Users::new(pool.clone());
	let alice = common::full_user("alice");
	users.create(&alice).await.unwrap();
	let error = users.create(&alice).await.unwrap_err();
	assert!(
		error.as_database_error().unwrap().is_unique_violation(),
		"{error}"
	);
	assert_eq!(connection().await, before);
	pool.close().await;
}

/// Sessions that started at the same time are neighbours in the index on `session_id`. If that index is
/// unique, a new token for one of them locks the gap that the other one needs, and two at once deadlock.
#[tokio::test]
async fn a_new_token_does_not_lock_the_sessions_of_other_users() {
	use axum_identity::core::abstractions::repository::Repository;
	use axum_identity::core::abstractions::session_store::{
		NewSession, SessionRenewal, SessionStore,
	};

	let db = common::db!(common::migrated());
	let users = common::Users::new(db.pool.clone());
	let (alice, bob) = (common::full_user("alice"), common::full_user("bob"));
	for (user, token, session) in [(&alice, "m-alice", "1"), (&bob, "m-bob", "2")] {
		users.create(user).await.unwrap();
		let mut new = NewSession::new(&user.id, 1, 100);
		new.token_hash = token;
		new.security_stamp = "security";
		new.session_id = session;
		assert!(users.issue_session(new).await.unwrap());
	}
	let mut busy = db.pool.begin().await.unwrap();
	let renewed = "UPDATE security_tokens SET token_hash = 'n-alice' WHERE token_hash = 'm-alice'";
	let renewed = sqlx::query(renewed).execute(&mut *busy).await.unwrap();
	assert_eq!(renewed.rows_affected(), 1);
	// The new entry of Bob's session comes before the old one, so next to Alice's.
	let mut renewal = SessionRenewal::new(&bob.id, 1);
	renewal.security_stamp = "security";
	renewal.old_token_hash = "m-bob";
	renewal.new_token_hash = "a-bob";
	let renewal = users.renew_session(renewal);
	let renewal = tokio::time::timeout(std::time::Duration::from_secs(10), renewal).await;
	busy.rollback().await.unwrap();
	assert!(renewal.expect("waits for a lock of Alice").unwrap());
}
