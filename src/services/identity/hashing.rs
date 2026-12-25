use std::panic::resume_unwind;
use std::sync::Arc;

use tokio::runtime::Handle;
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;

use crate::core::abstractions::security::PasswordHasher;

/// Runs a password hasher on Tokio's blocking threads, a limited number of calls at a time.
///
/// Clones share the limit.
#[derive(Debug, Clone)]
pub(super) struct HashingPool<H> {
	hasher: H,
	permits: Arc<Semaphore>,
}

impl<H> HashingPool<H> {
	pub(super) fn new(hasher: H, max_concurrent: usize) -> Self {
		let permits = max_concurrent.clamp(1, Semaphore::MAX_PERMITS);
		Self {
			hasher,
			permits: Arc::new(Semaphore::new(permits)),
		}
	}

	pub(super) fn hasher(&self) -> &H {
		&self.hasher
	}
}

impl<H: PasswordHasher + Clone + 'static> HashingPool<H> {
	/// Waits for a free place, then runs `work` where it does not hold up other tasks.
	///
	/// Dropping the future gives up a place in the queue. Work that has started cannot be stopped:
	/// it runs to the end and keeps its place until then, so abandoned requests count too.
	pub(super) async fn run<T: Send + 'static>(
		&self,
		work: impl FnOnce(&H) -> Result<T, String> + Send + 'static,
	) -> Result<T, String> {
		let permit = Arc::clone(&self.permits).acquire_owned().await;
		let permit = permit.map_err(|error| error.to_string())?;
		let hasher = self.hasher.clone();
		let job = move || {
			let _permit = permit;
			work(&hasher)
		};
		if Handle::try_current().is_err() {
			// A store without SQLx may run on another runtime, which has no such threads.
			return job();
		}
		match spawn_blocking(job).await {
			Ok(result) => result,
			Err(error) => match error.try_into_panic() {
				Ok(panic) => resume_unwind(panic),
				Err(error) => Err(error.to_string()),
			},
		}
	}
}

#[cfg(test)]
mod tests {
	use std::future::Future;
	use std::panic::AssertUnwindSafe;
	use std::pin::pin;
	use std::task::{Context, Poll, Waker};

	use super::HashingPool;
	use crate::core::abstractions::security::{PasswordHasher, PasswordVerificationResult};

	#[derive(Clone)]
	struct Plain;

	impl PasswordHasher for Plain {
		fn hash_password(&self, password: &str) -> Result<String, String> {
			Ok(password.to_owned())
		}

		fn verify_password(&self, _: &str, _: &str) -> Result<PasswordVerificationResult, String> {
			Err("not used".to_owned())
		}
	}

	#[test]
	fn works_without_a_tokio_runtime() {
		let pool = HashingPool::new(Plain, 1);
		for _ in 0..2 {
			let mut hash = pin!(pool.run(|hasher| hasher.hash_password("a")));
			let result = hash.as_mut().poll(&mut Context::from_waker(Waker::noop()));
			assert_eq!(result, Poll::Ready(Ok("a".to_owned())));
		}
	}

	#[tokio::test]
	async fn a_panic_reaches_the_caller_and_frees_the_place() {
		let pool = HashingPool::new(Plain, 1);
		let task = tokio::spawn({
			let pool = pool.clone();
			async move { pool.run::<()>(|_| panic!("broken hasher")).await }
		});
		let panic = task.await.unwrap_err().into_panic();
		let message = AssertUnwindSafe(&panic).downcast_ref::<&str>().copied();
		assert_eq!(message, Some("broken hasher"));
		let hash = pool.run(|hasher| hasher.hash_password("a")).await;
		assert_eq!(hash, Ok("a".to_owned()));
	}

	#[tokio::test]
	async fn zero_and_huge_limits_work() {
		for limit in [0, usize::MAX] {
			let pool = HashingPool::new(Plain, limit);
			let hash = pool.run(|hasher| hasher.hash_password("a")).await;
			assert_eq!(hash, Ok("a".to_owned()));
		}
	}
}
