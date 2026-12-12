//! Stand-in for `usage` in builds without the `argvio` feature.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use baffao_backend::baffao_core::events::AuditSink;
use clap::{ArgMatches, Command};

use crate::config::ServerConfig;
use crate::failure::Failure;

pub struct Usage {
    root: Command,
}

impl Usage {
    pub fn new(root: Command) -> Self {
        Self { root }
    }

    pub fn parse(&self) -> ArgMatches {
        self.root.clone().get_matches()
    }

    pub fn run(
        &self,
        _: &ArgMatches,
        _: Option<&ServerConfig>,
        handler: impl FnOnce() -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        handler()
    }

    pub fn serve(&self, _: &ServerConfig) -> ServeUsage {
        ServeUsage
    }

    pub fn finish(self) {}
}

#[derive(Clone)]
pub struct ServeUsage;

impl ServeUsage {
    pub fn sink(&self) -> Option<Arc<dyn AuditSink>> {
        None
    }

    pub fn layer(&self, app: Router) -> Router {
        app
    }

    pub fn started(&self, _: Duration) {}

    pub fn stopped(&self) {}
}
