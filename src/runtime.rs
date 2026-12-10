//! Side-effect execution for [`crate::app::Command`]s. Functions take their I/O as
//! parameters (executors, senders) so they can be tested in isolation.

use anyhow::Result;

use crate::app::AppEvent;
use crate::dnf::{Operation, Privilege};

/// How privileged operations are executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecMode {
    /// Run the dnf command as-is (already root, or no escalation tool available).
    Direct,
    /// Prefix with doas/sudo `-n` and stream output into the TUI.
    Streamed,
    /// Suspend the TUI and run in the terminal so a password can be entered.
    Interactive,
}

/// Chooses the execution mode. `can_escalate_silently` is the result of `Privilege::check_argv`.
pub fn plan_execution(privilege: Privilege, can_escalate_silently: bool) -> ExecMode {
    match privilege {
        Privilege::Root | Privilege::Unavailable => ExecMode::Direct,
        Privilege::Doas | Privilege::Sudo if can_escalate_silently => ExecMode::Streamed,
        Privilege::Doas | Privilege::Sudo => ExecMode::Interactive,
    }
}

/// Runs operations sequentially, streaming output through `send`.
/// `exec` runs one argv, calling the line callback for each output line.
pub fn run_operations<E, S>(
    operations: &[Operation],
    wrap: impl Fn(Vec<String>) -> Vec<String>,
    mut exec: E,
    mut send: S,
) where
    E: FnMut(&[String], &mut dyn FnMut(String)) -> Result<()>,
    S: FnMut(AppEvent),
{
    let total = operations.len();
    let mut failed = 0;
    for (i, operation) in operations.iter().enumerate() {
        send(AppEvent::OperationStarted {
            index: i + 1,
            total,
            operation: operation.clone(),
        });
        let argv = wrap(operation.argv());
        let result = exec(&argv, &mut |line| send(AppEvent::OutputLine(line)));
        let error = result.err().map(|e| e.to_string());
        failed += usize::from(error.is_some());
        send(AppEvent::OperationFinished {
            operation: operation.clone(),
            error,
        });
    }
    send(AppEvent::BatchFinished { total, failed });
}

#[cfg(test)]
mod tests {
    use super::*;

    use anyhow::bail;

    #[test]
    fn plan_execution_modes() {
        assert_eq!(plan_execution(Privilege::Root, false), ExecMode::Direct);
        assert_eq!(
            plan_execution(Privilege::Unavailable, false),
            ExecMode::Direct
        );
        assert_eq!(plan_execution(Privilege::Doas, true), ExecMode::Streamed);
        assert_eq!(plan_execution(Privilege::Sudo, true), ExecMode::Streamed);
        assert_eq!(
            plan_execution(Privilege::Doas, false),
            ExecMode::Interactive
        );
        assert_eq!(
            plan_execution(Privilege::Sudo, false),
            ExecMode::Interactive
        );
    }

    fn wrap(argv: Vec<String>) -> Vec<String> {
        Privilege::Sudo.wrap(argv, false)
    }

    #[test]
    fn run_operations_streams_events_in_order() {
        let ops = vec![
            Operation::Install("a".into()),
            Operation::Install("b".into()),
        ];
        let mut events = Vec::new();
        let mut argvs = Vec::new();
        run_operations(
            &ops,
            wrap,
            |argv, on_line| {
                argvs.push(argv.to_vec());
                on_line(format!("output for {}", argv.last().unwrap()));
                Ok(())
            },
            |e| events.push(e),
        );
        assert_eq!(argvs[0], vec!["sudo", "-n", "dnf", "install", "-y", "a"]);
        assert_eq!(argvs.len(), 2);
        assert_eq!(
            events,
            vec![
                AppEvent::OperationStarted {
                    index: 1,
                    total: 2,
                    operation: ops[0].clone()
                },
                AppEvent::OutputLine("output for a".into()),
                AppEvent::OperationFinished {
                    operation: ops[0].clone(),
                    error: None
                },
                AppEvent::OperationStarted {
                    index: 2,
                    total: 2,
                    operation: ops[1].clone()
                },
                AppEvent::OutputLine("output for b".into()),
                AppEvent::OperationFinished {
                    operation: ops[1].clone(),
                    error: None
                },
                AppEvent::BatchFinished {
                    total: 2,
                    failed: 0
                },
            ]
        );
    }

    #[test]
    fn run_operations_continues_after_failure() {
        let ops = vec![Operation::Remove("a".into()), Operation::Remove("b".into())];
        let mut events = Vec::new();
        run_operations(
            &ops,
            |a| a,
            |argv, _| {
                if argv.last().unwrap() == "a" {
                    bail!("permission denied")
                } else {
                    Ok(())
                }
            },
            |e| events.push(e),
        );
        assert!(events.contains(&AppEvent::OperationFinished {
            operation: ops[0].clone(),
            error: Some("permission denied".into())
        }));
        assert!(events.contains(&AppEvent::OperationFinished {
            operation: ops[1].clone(),
            error: None
        }));
        assert_eq!(
            events.last(),
            Some(&AppEvent::BatchFinished {
                total: 2,
                failed: 1
            })
        );
    }
}
