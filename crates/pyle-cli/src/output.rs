//! What a command prints: text for a person, or with `--json` one JSON
//! document for a program (docs/usage/cli-json.md).

use serde::Serialize;
use std::fmt;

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
    fn json(&self) -> impl Serialize;
}

/// Keep the body typed until the final write. Every command supplies a
/// struct or a struct variant with its own fields.
#[derive(Serialize)]
pub struct Document<T> {
    version: u32,
    #[serde(flatten)]
    body: T,
}

impl<T: Serialize> fmt::Display for Document<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&serde_json::to_string(self).map_err(|_| fmt::Error)?)
    }
}

pub fn versioned<T: Serialize>(body: T) -> Document<T> {
    Document {
        version: VERSION,
        body,
    }
}

/// Prints on stdout the text of `human`, or the document of `json`.
pub fn show<T: Serialize>(
    format: Format,
    human: impl FnOnce() -> String,
    json: impl FnOnce() -> T,
) {
    match format {
        Format::Human => print!("{}", human()),
        Format::Json => println!("{}", versioned(json())),
    }
}

/// Prints `result` on stdout as `format` asks.
pub fn emit(result: &impl Render, format: Format) {
    match format {
        Format::Human => print!("{}", result.human()),
        Format::Json => println!("{}", versioned(result.json())),
    }
}
