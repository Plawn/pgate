//! What a command prints: text for a person, or with `--json` one JSON
//! document for a program (docs/usage/cli-json.md).

use serde_json::Value;

/// The version of every JSON document the CLI prints. Raised only when a
/// field changes meaning or goes away; new fields do not raise it.
pub const VERSION: u32 = 1;

/// For whom the output is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Human,
    Json,
}

impl Format {
    pub fn new(json: bool) -> Self {
        if json { Self::Json } else { Self::Human }
    }

    /// Whether `--json` is on a command line clap could not read.
    pub fn of_arguments(arguments: impl IntoIterator<Item = String>) -> Self {
        // What follows `--` is for psql.
        let ours = arguments
            .into_iter()
            .take_while(|argument| argument != "--");
        Self::new(ours.into_iter().any(|argument| argument == "--json"))
    }
}

/// The result of a command, both ways.
pub trait Render {
    /// The text printed for a person, lines ended by `\n`.
    fn human(&self) -> String;
    /// The JSON document, without its `version`.
    fn json(&self) -> Value;
}

/// The JSON document of `result`, with its version.
pub fn document(result: &impl Render) -> Value {
    versioned(result.json())
}

/// `document` with its `"version"`.
pub fn versioned(document: Value) -> Value {
    let mut fields = serde_json::Map::new();
    fields.insert("version".into(), Value::from(VERSION));
    if let Value::Object(rest) = document {
        fields.extend(rest);
    }
    Value::Object(fields)
}

/// Prints on stdout the text of `human`, or the document of `json`.
pub fn show(format: Format, human: impl FnOnce() -> String, json: impl FnOnce() -> Value) {
    match format {
        Format::Human => print!("{}", human()),
        Format::Json => println!("{}", versioned(json())),
    }
}

/// Prints `result` on stdout as `format` asks.
pub fn emit(result: &impl Render, format: Format) {
    match format {
        Format::Human => print!("{}", result.human()),
        Format::Json => println!("{}", document(result)),
    }
}
