// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The decisions against a stub of the server's answers (invented names).

use cmlk::{CRT, Jmap, Settings, run, sans};
use serde_json::{Value, json};
use std::time::SystemTime;

struct Stub {
    certificates: Vec<Value>,
    refuse_create: bool,
    log: Vec<String>,
}

impl Jmap for Stub {
    fn call(&mut self, method: &str, args: Value) -> Result<Value, String> {
        Ok(match method {
            "x:Certificate/query" => {
                self.log.push(method.into());
                json!({ "ids": (0..self.certificates.len()).collect::<Vec<_>>() })
            }
            "x:Certificate/get" => {
                self.log.push(method.into());
                json!({ "list": self.certificates })
            }
            "x:Certificate/set" => {
                self.log.push(method.into());
                if self.refuse_create {
                    json!({ "notCreated": { "internal": { "type": "invalid" } } })
                } else {
                    json!({ "created": { "internal": {} } })
                }
            }
            "x:Action/set" => {
                let (id, object) = args["create"].as_object().unwrap().iter().next().unwrap();
                self.log.push(object["@type"].as_str().unwrap().into());
                json!({ "created": { id: {} } })
            }
            other => panic!("unexpected {other}"),
        })
    }
}

fn check(
    certificates: Vec<Value>,
    refuse_create: bool,
) -> (Result<(), String>, String, Vec<String>) {
    let settings = Settings {
        want_sans: sans("a.example.invalid, b.example.invalid,,"),
        files: Vec::new(),
    };
    let mut stub = Stub {
        certificates,
        refuse_create,
        log: Vec::new(),
    };
    let mut out = Vec::new();
    let result = run(&mut stub, &settings, SystemTime::now(), &mut out);
    (result, String::from_utf8(out).unwrap(), stub.log)
}

fn mine(names: &[&str]) -> Value {
    let names: serde_json::Map<_, _> = names.iter().map(|n| (n.to_string(), json!(true))).collect();
    json!({ "certificate": { "filePath": CRT }, "subjectAlternativeNames": names })
}

#[test]
fn a_matching_object_is_left_alone() {
    let (result, out, log) = check(
        vec![mine(&["a.example.invalid", "b.example.invalid"])],
        false,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(out, "certs: unchanged\n");
    assert_eq!(log, ["x:Certificate/query", "x:Certificate/get"]);
}

#[test]
fn other_names_reload() {
    let (_, out, log) = check(vec![mine(&["old.example.invalid"])], false);
    assert_eq!(out, "certs: reloaded (SANs were ['old.example.invalid'])\n");
    assert!(log.ends_with(&["ReloadSettings".into(), "ReloadTlsCertificates".into()]));
}

#[test]
fn a_missing_object_is_created() {
    let (_, out, log) = check(
        vec![json!({ "certificate": { "filePath": "/elsewhere" } })],
        false,
    );
    assert_eq!(out, "certs: created\n");
    assert!(log.contains(&"x:Certificate/set".into()));
}

#[test]
fn a_refused_create_fails() {
    let (result, out, _) = check(Vec::new(), true);
    assert_eq!(result, Err("certs: not created: invalid  ".into()));
    assert!(out.is_empty());
}
