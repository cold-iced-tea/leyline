//! Honest abstain in `find` (Exp 70 priority 2).
//!
//! The relaxed (any-word) fallback used to answer every prose query with the owners of its
//! most common word. A description of something the repository does not do must now come back
//! as `not_found`, in JSON and in Marain, while descriptions that the code does cover, and prose
//! around a real identifier, are still answered.
use leyline_core::Engine;
use serde_json::{Value as V, json};
use std::fs;
use tempfile::{TempDir, tempdir};

/// The `TempDir` is held only to keep the fixture alive.
struct Repo(#[allow(dead_code)] TempDir, Engine);
impl Repo {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = tempdir().unwrap();
        for (path, src) in files {
            let p = dir.path().join(path);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, src).unwrap();
        }
        let e = Engine::open(dir.path(), &dir.path().join("db")).unwrap();
        Self(dir, e)
    }
    fn find(&mut self, q: &str) -> V {
        self.1
            .run("find", &json!({"query": q, "limit": 5}))
            .unwrap()
    }
}

const FIXTURE: &[(&str, &str)] = &[
    (
        "src/render.rs",
        "/// Render one frame of the terminal view.\npub fn render(frame: &mut Vec<u8>) -> usize { frame.len() }\npub fn compute(x: u32) -> u32 { x + 1 }\n",
    ),
    (
        "src/config.rs",
        "use std::fs;\n/// Read the config file from disk and return its text.\npub fn load_config_file(path: &str) -> String {\n    fs::read_to_string(path).unwrap_or_default()\n}\n",
    ),
    (
        "app/keys.py",
        "def rotate_keys(store):\n    \"\"\"Rotate the signing keys in the key store.\"\"\"\n    return store.rotate()\n",
    ),
];

fn ids(v: &V) -> Vec<String> {
    v["matches"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|m| m["symbol_id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn off_topic_descriptions_abstain() {
    let mut r = Repo::new(FIXTURE);
    // Each query shares one common word with the code ("render", "compute", "frame", "keys"),
    // which the any-word fallback used to return as a hit.
    for q in [
        "render the quaternion skybox with a deferred shading pass",
        "compute the payroll tax withholding for an employee",
        "decode an mp3 frame header and its sample rate",
        "rotate the bitcoin wallet private keys",
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "not_found", "{q}: {res}");
        assert_eq!(res["do_not_infer"], true, "{q}: {res}");
        let (_, marain) = r.1.run_marain("find", &json!({"query": q})).unwrap();
        assert!(marain.contains("@not_found"), "{q}: {marain}");
        let (_, v1) = r.1.run_marain_v1("find", &json!({"query": q})).unwrap();
        assert!(v1.contains("not_found"), "{q}: {v1}");
    }
}

#[test]
fn covered_descriptions_are_still_answered() {
    let mut r = Repo::new(FIXTURE);
    for (q, want) in [
        // Meta words ("function", "helper") are not held against a candidate.
        (
            "the function that reads the config file from disk",
            "src/config.rs:load_config_file",
        ),
        (
            "helper to rotate signing keys in a store",
            "app/keys.py:rotate_keys",
        ),
        ("render one terminal frame", "src/render.rs:render"),
    ] {
        let res = r.find(q);
        assert_eq!(res["status"], "ok", "{q}: {res}");
        assert_eq!(ids(&res)[0], want, "{q}: {res}");
        // A prose hit is a candidate, never an exact identity.
        assert!(res["matches"][0].get("match_kind").is_some(), "{q}: {res}");
    }
}

#[test]
fn prose_around_a_code_identifier_is_answered() {
    let mut r = Repo::new(FIXTURE);
    // One verbatim snake_case identifier is evidence on its own, whatever the English around it.
    let res = r.find("load_config_file crashes on unexpected unicode garbage");
    assert_eq!(res["status"], "ok", "{res}");
    assert_eq!(ids(&res)[0], "src/config.rs:load_config_file", "{res}");
    assert_eq!(res["matches"][0]["match_kind"], "relaxed", "{res}");
}
