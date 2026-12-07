/// A structured identity operation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityResult {
	/// Whether the operation succeeded.
	succeeded: bool,
	/// Ordered validation or operation failures.
	errors: Vec<IdentityError>,
}

/// A structured, redacted identity error description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityError {
	/// Stable machine-readable error code.
	pub code: &'static str,
	/// Safe description that does not contain secrets.
	pub description: String,
}

impl IdentityError {
	/// Creates a redacted identity error.
	#[must_use]
	pub fn new(code: &'static str, description: impl Into<String>) -> Self {
		Self {
			code,
			description: description.into(),
		}
	}
}

impl IdentityResult {
	/// Creates a successful identity result.
	#[must_use]
	pub fn success() -> Self {
		Self {
			succeeded: true,
			errors: Vec::new(),
		}
	}

	/// Creates a failed identity result.
	#[must_use]
	pub fn failed(errors: Vec<IdentityError>) -> Self {
		Self {
			succeeded: false,
			errors,
		}
	}

	/// Reports whether the operation succeeded.
	#[must_use]
	pub fn succeeded(&self) -> bool {
		self.succeeded
	}

	/// Returns the structured errors.
	#[must_use]
	pub fn errors(&self) -> &[IdentityError] {
		&self.errors
	}
}
