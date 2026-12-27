// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! Declares the internal certificate object of a Stalwart server (registry type `x:Certificate`). The public
//! certificate object is never read for change, updated or deleted: only the object whose certificate file is
//! [`CRT`] is looked for and created when missing. ReloadSettings and ReloadTlsCertificates follow a create or other
//! names than declared. A renewed certificate file is read when the server restarts, which is the deployment's work.

#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Write;

pub const CRT: &str = "/tls-internal/tls.crt";
pub const KEY: &str = "/tls-internal/tls.key";
/// One method call on the server; a refused call is an error.
pub trait Jmap {
    fn call(&mut self, method: &str, args: Value) -> Result<Value, String>;
}

/// The names of `CERT_SANS` (comma separated).
pub fn sans(list: &str) -> BTreeSet<String> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn action(jmap: &mut dyn Jmap, id: &str, name: &str) -> Result<(), String> {
    let res = jmap.call(
        "x:Action/set",
        json!({ "create": { id: { "@type": name } } }),
    )?;
    if res["created"].get(id).is_none() {
        return Err(format!("certs: {name} refused: {}", res["notCreated"][id]));
    }
    Ok(())
}

fn reload_settings(jmap: &mut dyn Jmap) -> Result<(), String> {
    action(jmap, "r", "ReloadSettings")
}

/// ReloadSettings alone leaves the running listeners on the old certificate set.
fn reload_tls(jmap: &mut dyn Jmap) -> Result<(), String> {
    action(jmap, "t", "ReloadTlsCertificates")
}

fn list<'a>(answer: &'a Value, key: &str, method: &str) -> Result<&'a Vec<Value>, String> {
    answer[key]
        .as_array()
        .ok_or_else(|| format!("certs: {method} answered without {key}"))
}

pub fn run(
    jmap: &mut dyn Jmap,
    want_sans: &BTreeSet<String>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let say = |out: &mut dyn Write, line: String| {
        writeln!(out, "{line}").map_err(|e| format!("certs: cannot write: {}", e.kind()))
    };
    let query = jmap.call("x:Certificate/query", json!({}))?;
    let ids = list(&query, "ids", "x:Certificate/query")?.clone();
    let mut mine = None;
    if !ids.is_empty() {
        let got = jmap.call("x:Certificate/get", json!({ "ids": ids }))?;
        for c in list(&got, "list", "x:Certificate/get")? {
            if c["certificate"]["filePath"] == CRT {
                mine = Some(c.clone());
            }
        }
    }
    let Some(mine) = mine else {
        let res = jmap.call(
            "x:Certificate/set",
            json!({ "create": { "internal": {
                "certificate": { "@type": "File", "filePath": CRT },
                "privateKey": { "@type": "File", "filePath": KEY },
            } } }),
        )?;
        if res["created"].get("internal").is_none() {
            return Err(format!(
                "certs: not created: {}",
                res["notCreated"]["internal"]
            ));
        }
        reload_settings(jmap)?;
        reload_tls(jmap)?;
        return say(out, "certs: created".into());
    };
    let have: BTreeSet<String> = mine["subjectAlternativeNames"]
        .as_object()
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    if have != *want_sans {
        reload_settings(jmap)?;
        reload_tls(jmap)?;
        let have: Vec<String> = have.iter().map(|s| format!("'{s}'")).collect();
        return say(
            out,
            format!("certs: reloaded (SANs were [{}])", have.join(", ")),
        );
    }
    // No reload here: the server drops a certificate it serves when the file under it has become unusable.
    say(out, "certs: unchanged".into())
}
