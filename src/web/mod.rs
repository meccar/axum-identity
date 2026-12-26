pub mod auth;
pub mod cookie;
pub mod csrf;
pub mod error;
pub mod identity;
pub mod limit;

/// A setting that cannot be used. Nothing is corrected silently.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {setting}: {value:?}")]
pub struct InvalidSetting {
	setting: &'static str,
	value: String,
}

impl InvalidSetting {
	fn new(setting: &'static str, value: &str) -> Self {
		Self {
			setting,
			value: value.to_owned(),
		}
	}
}
