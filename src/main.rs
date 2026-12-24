// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! `cmlk-certs-apply`: declares the internal certificate object of a Stalwart server.
//!
//! Environment: `STALWART_URL`, `CERT_SANS`, `STALWART_RECOVERY_ADMIN` (`user:password`), `STALWART_CA`
//! (default `/ca/ca.crt`). Exit code 1 on any error.

#![forbid(unsafe_code)]

use cmlk::{FILES, Jmap, Settings, run, sans};
use cmll::{Call, Client, Login, Secret};
use serde_json::Value;
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

struct Live(Client);

impl Jmap for Live {
    fn call(&mut self, method: &str, args: Value) -> Result<Value, String> {
        const USING: [&str; 2] = [cmll::capability::CORE, cmll::capability::STALWART];
        let failed = |e: cmll::Error| match e {
            cmll::Error::Method(m) => format!(
                "certs: {method} failed: {} {}",
                m.kind,
                m.description().unwrap_or_default()
            ),
            other => format!("certs: {method} failed: {other}"),
        };
        let mut answers = self
            .0
            .call(&USING, &[Call::new(method, args, "0")])
            .map_err(failed)?;
        answers.swap_remove(0).into_result().map_err(failed)
    }
}

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("certs: {name} is not set"))
}

fn connect(url: &str, admin: &str) -> Result<Client, String> {
    let (user, password) = admin.split_once(':').unwrap_or((admin, ""));
    let session = format!("{}/.well-known/jmap", url.trim_end_matches('/'));
    // The server names its public address in the session; the requests stay on the one given here.
    let mut login = Login::basic(&session, user, Secret::new(password))
        .keep_origin()
        .timeout(Duration::from_secs(30))
        .retry(0, Duration::ZERO);
    let ca = std::env::var("STALWART_CA").unwrap_or_else(|_| "/ca/ca.crt".into());
    if !ca.is_empty() {
        let pem = std::fs::read(&ca)
            .map_err(|e| format!("certs: cannot read the CA file {ca}: {}", e.kind()))?;
        login = login.ca_pem(pem);
    }
    Client::connect(&login).map_err(|e| format!("certs: cannot sign in: {e}"))
}

fn apply() -> Result<(), String> {
    let url = var("STALWART_URL")?;
    let want_sans = sans(&var("CERT_SANS")?);
    let admin = var("STALWART_RECOVERY_ADMIN")?;
    if admin.is_empty() {
        return Err("certs: a credential is empty".into());
    }
    let settings = Settings {
        want_sans,
        files: FILES.iter().map(Into::into).collect(),
    };
    let mut server = Live(connect(&url, &admin)?);
    run(
        &mut server,
        &settings,
        SystemTime::now(),
        &mut std::io::stdout(),
    )
}

fn main() -> ExitCode {
    match apply() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
