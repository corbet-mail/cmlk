// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! Declares the internal certificate object of a Stalwart server (registry type `x:Certificate`). The public
//! certificate object is never read for change, updated or deleted: only the object whose certificate file is
//! [`CRT`] is looked for and created when missing. ReloadSettings follows a create or other names than declared;
//! ReloadTlsCertificates ends every run, so a renewed certificate file and a reload refused before are picked up.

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

/// A value as the earlier program printed it: text as it is, anything else in Python's notation.
fn shown(value: Option<&Value>, absent: &str) -> String {
    match value {
        None => absent.to_owned(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => repr(other),
    }
}

fn quoted(s: &str) -> String {
    let q = if s.contains('\'') && !s.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(q);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == q => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push(q);
    out
}

fn repr(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => quoted(s),
        Value::Array(a) => format!("[{}]", a.iter().map(repr).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => format!(
            "{{{}}}",
            o.iter()
                .map(|(k, v)| format!("{}: {}", quoted(k), repr(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn action(jmap: &mut dyn Jmap, id: &str, name: &str) -> Result<(), String> {
    let res = jmap.call(
        "x:Action/set",
        json!({ "create": { id: { "@type": name } } }),
    )?;
    if res["created"].get(id).is_none() {
        let kind = shown(res["notCreated"][id].get("type"), "None");
        return Err(format!("certs: {name} refused: {kind}"));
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
            let err = &res["notCreated"]["internal"];
            return Err(format!(
                "certs: not created: {} {} {}",
                shown(err.get("type"), "None"),
                shown(err.get("description"), ""),
                shown(err.get("properties"), ""),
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
        let have: Vec<String> = have.iter().map(|s| quoted(s)).collect();
        return say(
            out,
            format!("certs: reloaded (SANs were [{}])", have.join(", ")),
        );
    }
    reload_tls(jmap)?;
    say(out, "certs: unchanged".into())
}
