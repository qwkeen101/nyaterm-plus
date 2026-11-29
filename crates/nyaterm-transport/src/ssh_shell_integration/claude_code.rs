//! Claude Code tracks its own working directory and never reports it to the
//! terminal, so the file browser cannot follow a `claude` session into the
//! project it works in. Its `SessionStart` and `CwdChanged` hooks run inside
//! that directory, so the integration wraps `claude` to pass one hook through
//! `--settings` that emits the same OSC 7 the shell prompt emits. Nothing is
//! written to the user's Claude configuration, an existing user `claude`
//! function is never replaced, and outside an activated NyaTerm shell the
//! wrapper is a plain pass-through.
//!
//! Claude Code starts POSIX hooks in a new session without a controlling
//! terminal, so `/dev/tty` is unavailable to them; the wrapper hands them the
//! terminal device of the interactive shell in `NYATERM_CLAUDE_TTY`.

use super::{ShellKind, sh_single_quote};

/// Runs under Claude Code's POSIX hook shell. `%` is escaped like the prompt
/// emitters so literal percent signs round-trip through `parse_osc7_payload`.
const OSC7_HOOK_COMMAND: &str = r#"[ -w "$NYATERM_CLAUDE_TTY" ] && printf '\033]7;file://%s%s\007' "$(hostname 2>/dev/null)" "$(printf %s "$PWD" | sed 's/%/%25/g')" > "$NYATERM_CLAUDE_TTY"; exit 0"#;

/// Appends the `claude` wrapper to an integration script. Shells without an
/// integration script never reach this, so the script is returned unchanged.
pub(crate) fn with_cwd_bridge(shell: ShellKind, script: &str) -> String {
    let bridge = match shell {
        ShellKind::Bash | ShellKind::Zsh => posix_wrapper(&settings_json()),
        ShellKind::Fish => fish_wrapper(&settings_json()),
        ShellKind::PosixSh | ShellKind::Unknown => return script.to_string(),
    };
    let separator = if script.ends_with('\n') { "" } else { "\n" };
    format!("{script}{separator}{bridge}")
}

/// Pretty-printed so no physical line of the injected script grows past a
/// canonical-mode line limit; JSON whitespace is insignificant.
fn settings_json() -> String {
    let hook = serde_json::json!([{
        "hooks": [{ "type": "command", "command": OSC7_HOOK_COMMAND }]
    }]);
    serde_json::to_string_pretty(&serde_json::json!({
        "hooks": { "SessionStart": hook, "CwdChanged": hook }
    }))
    .expect("static Claude Code settings serialize")
}

/// `function name` keeps a user alias from being expanded into the definition.
/// The READY variables are set only by NyaTerm's `__nyaterm_install_prompt`.
fn posix_wrapper(settings: &str) -> String {
    format!(
        r#"typeset -f claude >/dev/null 2>&1 || function claude {{
  local __nyaterm_tty
  if [ -n "${{NYATERM_BASH_CWD_READY:-}}${{NYATERM_BASH_HOOKS_READY:-}}${{NYATERM_ZSH_CWD_READY:-}}${{NYATERM_ZSH_HOOKS_READY:-}}" ] && __nyaterm_tty=$(command tty 2>/dev/null); then
    NYATERM_CLAUDE_TTY="$__nyaterm_tty" command claude --settings {settings} "$@"
  else
    command claude "$@"
  fi
}}
"#,
        settings = sh_single_quote(settings)
    )
}

fn fish_wrapper(settings: &str) -> String {
    format!(
        r#"if not functions -q claude
  function claude
    if begin; set -q NYATERM_FISH_CWD_READY; or set -q NYATERM_FISH_HOOKS_READY; end; and test -t 0
      env NYATERM_CLAUDE_TTY=(command tty) claude --settings {settings} $argv
    else
      command claude $argv
    end
  end
end
"#,
        settings = fish_single_quote(settings)
    )
}

/// Fish single quotes still interpret `\\` and `\'`.
fn fish_single_quote(value: &str) -> String {
    format!("'{}'", value.replace('\\', "\\\\").replace('\'', "\\'"))
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use crate::ssh_shell_integration::{ShellKind, parse_osc7_payload};
    use super::{OSC7_HOOK_COMMAND, fish_single_quote, settings_json, with_cwd_bridge};

    #[test]
    fn claude_settings_register_the_osc7_hook_for_session_start_and_cwd_changes() {
        let settings: serde_json::Value =
            serde_json::from_str(&settings_json()).expect("settings are valid JSON");
        for event in ["SessionStart", "CwdChanged"] {
            assert_eq!(
                settings["hooks"][event][0]["hooks"][0]["command"],
                OSC7_HOOK_COMMAND,
                "{event}"
            );
        }
    }

    #[test]
    fn claude_wrapper_is_appended_only_for_shells_with_an_integration_script() {
        for shell in [ShellKind::Bash, ShellKind::Zsh, ShellKind::Fish] {
            let script = with_cwd_bridge(shell, "true");
            assert!(script.starts_with("true\n"), "{shell:?}");
            assert!(script.contains("--settings"), "{shell:?}");
            assert!(script.contains("NYATERM_CLAUDE_TTY"), "{shell:?}");
            assert!(
                script.lines().all(|line| line.len() < 512),
                "{shell:?} has an overlong physical line"
            );
        }
        assert_eq!(with_cwd_bridge(ShellKind::PosixSh, "true"), "true");
    }

    #[test]
    fn fish_quoting_preserves_backslashes_and_single_quotes() {
        assert_eq!(fish_single_quote(r"a\0'b"), r"'a\\0\'b'");
    }

    #[cfg(unix)]
    #[test]
    fn claude_hook_writes_a_percent_escaped_osc7_for_its_working_directory() {
        let root = tempfile::tempdir().expect("temp dir");
        let cwd = root.path().join("my 50% project");
        std::fs::create_dir(&cwd).expect("project dir");
        let cwd = cwd.canonicalize().expect("canonical project dir");
        let sink = root.path().join("tty");
        std::fs::write(&sink, b"").expect("tty sink");

        let status = Command::new("/bin/sh")
            .arg("-c")
            .arg(OSC7_HOOK_COMMAND)
            .current_dir(&cwd)
            .env("PWD", &cwd)
            .env("NYATERM_CLAUDE_TTY", &sink)
            .status()
            .expect("run hook");
        assert!(status.success());

        let written = std::fs::read(&sink).expect("read sink");
        let payload = written
            .strip_prefix(b"\x1b]7;")
            .and_then(|rest| rest.strip_suffix(b"\x07"))
            .expect("one OSC 7 sequence");
        assert!(String::from_utf8_lossy(payload).ends_with("/my 50%25 project"));
        assert_eq!(
            parse_osc7_payload(payload).as_deref(),
            cwd.to_str(),
            "OSC 7 must decode back to the hook's directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn claude_hook_without_a_terminal_device_is_a_silent_no_op() {
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(OSC7_HOOK_COMMAND)
            .env_remove("NYATERM_CLAUDE_TTY")
            .output()
            .expect("run hook");
        assert!(output.status.success());
        assert!(output.stdout.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn bash_wrapper_passes_through_outside_an_activated_nyaterm_shell() {
        let bin = tempfile::tempdir().expect("temp dir");
        let fake = bin.path().join("claude");
        std::fs::write(&fake, "#!/bin/sh\nprintf '%s|' \"$@\"\n").expect("fake claude");
        let mut permissions = std::fs::metadata(&fake).expect("metadata").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&fake, permissions).expect("chmod");

        let path = format!(
            "{}:{}",
            bin.path().display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let script = with_cwd_bridge(ShellKind::Bash, "");
        let run = |activate: &str| {
            let output = Command::new("bash")
                .arg("--noprofile")
                .arg("--norc")
                .arg("-c")
                .arg(format!("{script}{activate}\nclaude -p 'hi there'"))
                .env("PATH", &path)
                .output()
                .expect("run bash");
            String::from_utf8(output.stdout).expect("utf8")
        };

        assert_eq!(run(""), "-p|hi there|");
        // Activated, but without a terminal on stdin: still a pass-through.
        assert_eq!(run("NYATERM_BASH_CWD_READY=1"), "-p|hi there|");
    }
}
