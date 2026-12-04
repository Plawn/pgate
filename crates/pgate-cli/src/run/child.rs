//! The command `pgate run` starts: its environment, the signals passed on
//! to it while it runs, and the exit code `pgate` takes from it.

use std::process::{Command, ExitStatus};
use std::sync::{Arc, OnceLock};

use super::env::STALE;
use crate::error::{CliError, fail};

/// How long a signal waits for a command that is being started.
const STARTING: std::time::Duration = std::time::Duration::from_millis(200);

/// The process id of the command, once it is started.
pub type Running = Arc<OnceLock<u32>>;

/// `words` as a command with `variables` set and the stale `PG*` removed.
pub fn command(words: &[String], variables: Vec<(String, String)>) -> Option<Command> {
    let (program, arguments) = words.split_first()?;
    let mut command = Command::new(program);
    command.args(arguments);
    for stale in STALE {
        command.env_remove(stale);
    }
    command.envs(variables);
    Some(command)
}

pub fn launch_error(program: &str, error: &std::io::Error) -> CliError {
    if error.kind() == std::io::ErrorKind::NotFound {
        fail(format!("`{program}` was not found in your PATH"))
    } else {
        fail(format!("cannot run `{program}`: {error}"))
    }
}

/// What `pgate run` exits with: the code of the command, and 128 plus the
/// signal for one a signal ended, as a shell says it.
pub fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(1)
}

/// Takes over the signals that would end `pgate` under the command, so that
/// the tunnels last as long as it does. To be called inside the runtime of
/// the tunnels, before the command is started.
///
/// SIGTERM and SIGHUP are passed on. Ctrl-C is not: the terminal sends it
/// to the command itself, which is in the same foreground group, and a
/// second one would read as "stop at once" to many programs.
#[cfg(unix)]
pub fn take_signals(running: &Running) -> std::io::Result<()> {
    use rustix::process::{Pid, Signal, kill_process};
    use tokio::signal::unix::{SignalKind, signal};

    let kinds = [
        (SignalKind::terminate(), Some(Signal::TERM)),
        (SignalKind::hangup(), Some(Signal::HUP)),
        (SignalKind::interrupt(), None),
    ];
    for (kind, passed_on) in kinds {
        let mut received = signal(kind)?;
        let running = running.clone();
        tokio::spawn(async move {
            while received.recv().await.is_some() {
                if running.get().is_none() {
                    // The command may be starting this instant.
                    tokio::time::sleep(STARTING).await;
                }
                let pid = running.get().and_then(|&pid| i32::try_from(pid).ok());
                match (pid.and_then(Pid::from_raw), passed_on) {
                    (Some(pid), Some(signal)) => {
                        // Gone already: its exit is being collected.
                        let _ = kill_process(pid, signal);
                    }
                    (Some(_), None) => {}
                    // Nothing started yet: the signal is for pgate.
                    (None, _) => std::process::exit(128 + kind.as_raw_value()),
                }
            }
        });
    }
    Ok(())
}

/// On Windows the console sends Ctrl-C to the command as well: `pgate` only
/// has to outlive it.
#[cfg(not(unix))]
pub fn take_signals(running: &Running) -> std::io::Result<()> {
    let running = running.clone();
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() {
            if running.get().is_none() {
                std::process::exit(130);
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_gets_the_variables_and_loses_the_stale_ones() {
        let words = ["env".to_owned(), "-0".to_owned()];
        let variables = vec![("DATABASE_URL".to_owned(), "postgresql://x".to_owned())];
        let command = command(&words, variables).unwrap();
        assert_eq!(command.get_program(), "env");
        let set = |name: &str| {
            let mut envs = command.get_envs();
            envs.find(|(key, _)| *key == name).map(|(_, value)| value)
        };
        assert_eq!(set("DATABASE_URL").unwrap().unwrap(), "postgresql://x");
        // Removed: present, without a value.
        assert_eq!(set("PGPASSWORD"), Some(None));
        assert_eq!(set("PGSSLCERT"), Some(None));
        assert_eq!(set("PATH"), None);
        assert!(super::command(&[], Vec::new()).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn the_exit_code_is_the_one_of_the_command_or_of_its_signal() {
        let status = |script: &str| {
            let mut shell = Command::new("sh");
            shell.args(["-c", script]).status().unwrap()
        };
        assert_eq!(exit_code(status("exit 0")), 0);
        assert_eq!(exit_code(status("exit 42")), 42);
        assert_eq!(exit_code(status("kill -TERM $$")), 143);
    }
}
