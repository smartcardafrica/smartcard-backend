use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::config::settings::Config;

/// Shared application state available to HTTP handlers.
#[derive(Clone)]
pub struct AppContext {
    inner: Arc<AppContextInner>,
}

struct AppContextInner {
    config: Config,
    ready: AtomicBool,
}

impl AppContext {
    /// Creates application state in the not-ready state.
    pub fn new(config: Config) -> Self {
        Self {
            inner: Arc::new(AppContextInner {
                config,
                ready: AtomicBool::new(false),
            }),
        }
    }

    /// Returns immutable application configuration.
    pub fn config(&self) -> &Config {
        &self.inner.config
    }

    /// Reports whether the application is ready to accept traffic.
    pub fn is_ready(&self) -> bool {
        self.inner.ready.load(Ordering::Acquire)
    }

    /// Updates the shared application readiness state.
    pub fn set_ready(&self, ready: bool) {
        self.inner.ready.store(ready, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_in_not_ready_state() {
        let context = AppContext::new(Config::for_testing());

        assert!(!context.is_ready());
    }

    #[test]
    fn shares_readiness_across_clones() {
        let context = AppContext::new(Config::for_testing());

        let cloned = context.clone();

        context.set_ready(true);

        assert!(cloned.is_ready());

        cloned.set_ready(false);

        assert!(!context.is_ready());
    }

    #[test]
    fn exposes_application_configuration() {
        let context = AppContext::new(Config::for_testing());

        assert_eq!(context.config().app.name, "smartcard-api");
    }
}
