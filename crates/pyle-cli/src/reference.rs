//! Generate the CLI reference without launching the client or reading a profile.
use clap::{Command, CommandFactory};

fn render(command: &mut Command, path: &str, text: &mut String) {
    text.push_str(&format!(
        "\n## `{path}`\n\n```text\n{}\n```\n",
        command
            .render_long_help()
            .to_string()
            .trim_end()
            .lines()
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n")
    ));
    for sub in command
        .get_subcommands_mut()
        .filter(|c| !c.is_hide_set() && c.get_name() != "help")
    {
        render(sub, &format!("{path} {}", sub.get_name()), text);
    }
}

#[test]
fn cli_reference_is_current() {
    let mut root = crate::cli::Cli::command()
        .term_width(96)
        .disable_colored_help(true);
    root.build();
    let mut doc = String::from(
        "# Référence des commandes Pyle\n\n<!-- Généré par Clap. PYLE_UPDATE_REFERENCE=1 cargo test -p pyle-cli --bin pyle cli_reference_is_current -->\n",
    );
    render(&mut root, "pyle", &mut doc);
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/reference/cli.md");
    if std::env::var("PYLE_UPDATE_REFERENCE").as_deref() == Ok("1") {
        std::fs::write(path, &doc).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap().replace("\r\n", "\n"),
        doc,
        "regenerate docs/reference/cli.md"
    );
}
