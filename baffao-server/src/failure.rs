use std::fmt::Display;

#[derive(Debug)]
pub struct Failure {
    #[cfg_attr(not(feature = "argvio"), allow(dead_code))]
    pub reason: &'static str,
    pub message: String,
}

impl Failure {
    pub fn new(reason: &'static str, message: impl Display) -> Self {
        Self { reason, message: message.to_string() }
    }
}

pub fn fail<E: Display>(reason: &'static str) -> impl FnOnce(E) -> Failure {
    move |e| Failure::new(reason, e)
}
