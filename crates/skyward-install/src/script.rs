//! What an install script tells the recovery while it runs, a line at a
//! time over the pipe it is handed, as Android's recovery hears it; and the
//! progress bar those lines move.

use std::time::Duration;

/// What a line the script wrote asks for.
#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    /// The bar's next `share` is this step's, filled by itself over
    /// `seconds` when they are more than none, and by `set_progress`
    /// otherwise.
    Progress { share: f32, seconds: f32 },
    /// How far through its step the script is, 0 to 1.
    SetProgress(f32),
    /// A line to show the user. An empty one only ends the line before
    /// it, in the recoveries these scripts are written for.
    Print(String),
    /// Erase the cache partition once the script has succeeded.
    WipeCache,
    /// A line for the log alone.
    Log(String),
    /// Something a recovery with another kind of screen does, which this
    /// one takes note of: clear_display, enable_reboot or retry_update.
    Other(String),
}

/// The request in `line`, without its line ending; `None` for one this
/// recovery does not know, or whose numbers do not read.
pub fn parse(line: &str) -> Option<Request> {
    let line = line.trim_end_matches(['\r', '\n']);
    let (command, args) = line.split_once(' ').unwrap_or((line, ""));
    let numbers = || args.split_whitespace().map(|n| n.parse::<f32>().ok()).collect::<Option<Vec<f32>>>();
    match command {
        "progress" => match numbers()?.as_slice() {
            [share, seconds] => Some(Request::Progress { share: *share, seconds: *seconds }),
            _ => None,
        },
        "set_progress" => match numbers()?.as_slice() {
            [fraction] => Some(Request::SetProgress(*fraction)),
            _ => None,
        },
        // What follows the command shows as it was written, its leading
        // spaces too, as recoveries that run these scripts show it.
        "ui_print" => Some(Request::Print(args.to_string())),
        "wipe_cache" => Some(Request::WipeCache),
        "log" => Some(Request::Log(args.trim().to_string())),
        "clear_display" | "enable_reboot" | "retry_update" => Some(Request::Other(command.to_string())),
        _ => None,
    }
}

/// The bar as the script moves it: each `progress` begins a step after the
/// last one's, and a step goes forward only, by `set_progress` or by the
/// time it said it takes, whichever is further. A `set_progress` before any
/// step moves the whole bar.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Bar {
    start: f32,
    size: f32,
    fraction: f32,
    seconds: f32,
    /// When the step under way began, from when the script started.
    began: Duration,
    stepped: bool,
    /// How far a `set_progress` before any step moved the whole bar.
    loose: Option<f32>,
}

impl Bar {
    /// Hear a request at `at`, from when the script started; only those
    /// that move the bar change it.
    pub fn hear(&mut self, request: &Request, at: Duration) {
        match *request {
            Request::Progress { share, seconds } => {
                self.start += self.size;
                self.size = share.max(0.0);
                self.fraction = 0.0;
                self.seconds = seconds;
                self.began = at;
                self.stepped = true;
            }
            Request::SetProgress(fraction) if self.stepped => self.fraction = self.fraction.max(fraction.clamp(0.0, 1.0)),
            Request::SetProgress(fraction) => self.loose = Some(fraction.clamp(0.0, 1.0)),
            _ => {}
        }
    }

    /// How far the bar is at `at`, 0 to 1; none before the script first
    /// moves it.
    pub fn share(&self, at: Duration) -> Option<f32> {
        if !self.stepped {
            return self.loose;
        }
        let timed = match self.seconds > 0.0 {
            true => (at.saturating_sub(self.began).as_secs_f32() / self.seconds).min(1.0),
            false => 0.0,
        };
        Some((self.start + self.fraction.max(timed) * self.size).clamp(0.0, 1.0))
    }
}

/// Adapt AnyKernel3's `update-binary` for recovery compatibility:
///
/// 1. Wrap builtin `echo ... > /proc/self/attr/current` writes in a subshell
///    using `/system/bin/echo` so recoveries whose sepolicy lacks `su` (where
///    Android's `mksh` and `busybox ash` abort the whole script with exit
///    code 1 on a failed builtin write to `/proc/self/attr/current`) continue
///    running.
/// 2. Snapshot `getprop` right before `setup_env` and install a static
///    busybox-backed `$AKHOME/bin/getprop` fallback. When AnyKernel3's
///    `mount_apex` wipes `/apex` and fails to mount EROFS APEXes before
///    bind-mounting the system's `/system` over recovery's `/system`,
///    `/system/bin/linker64` becomes a dangling symlink and dynamic
///    `/system/bin/getprop` stops executing, causing `ak3-core.sh` to lose
///    `ro.boot.slot_suffix` on bootconfig devices.
///
/// Returns `None` when no change is needed.
#[cfg(any(target_os = "android", test))]
pub(crate) fn adapt_anykernel(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    if !text.contains("AnyKernel3") && !text.contains("ak3-core.sh") {
        return None;
    }
    let has_getprop_shim = text.contains("SKYWARD_GETPROP");
    let mut changed = false;
    let mut injected_getprop = false;
    let mut out = String::with_capacity(text.len() + 768);
    for chunk in text.split_inclusive('\n') {
        let (line, nl) = chunk.strip_suffix('\n').map_or((chunk, ""), |l| (l, "\n"));
        let (line, cr) = line.strip_suffix('\r').map_or((line, ""), |l| (l, "\r"));
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        if !has_getprop_shim && !injected_getprop && matches!(trimmed.trim_end(), "setup_env;" | "setup_env") {
            out.push_str(GETPROP_SHIM);
            out.push_str(chunk);
            injected_getprop = true;
            changed = true;
        } else if let Some(wrapped) = wrap_attr_current_write(trimmed) {
            out.push_str(indent);
            out.push_str(&wrapped);
            out.push_str(cr);
            out.push_str(nl);
            changed = true;
        } else {
            out.push_str(chunk);
        }
    }
    changed.then(|| out.into_bytes())
}

#[cfg(any(target_os = "android", test))]
const GETPROP_SHIM: &str = r##"# SKYWARD_GETPROP
if [ -x "$AKHOME/tools/busybox" ] && [ -x /system/bin/getprop ]; then
  /system/bin/getprop > "$AKHOME/.skyward-props" 2>/dev/null || true
  case "$AKHOME" in
    *" "*) ;;
    *)
      printf '%s\n' \
        "#!$AKHOME/tools/busybox sh" \
        "if [ \$# -eq 0 ]; then" \
        "  out=\$(/system/bin/getprop 2>/dev/null)" \
        "  if [ \$? -eq 0 ] && [ -n \"\$out\" ]; then" \
        "    printf '%s\n' \"\$out\"" \
        "    exit 0" \
        "  fi" \
        "  \"$AKHOME/tools/busybox\" cat \"$AKHOME/.skyward-props\"" \
        "  exit 0" \
        "fi" \
        "out=\$(/system/bin/getprop \"\$@\" 2>/dev/null)" \
        "if [ \$? -eq 0 ]; then" \
        "  printf '%s\n' \"\$out\"" \
        "  exit 0" \
        "fi" \
        "\"$AKHOME/tools/busybox\" awk -v k=\"\$1\" 'index(\$0, \"[\" k \"]: [\") == 1 { v = substr(\$0, length(k) + 6); sub(/\\]\$/, \"\", v); print v; exit }' \"$AKHOME/.skyward-props\"" \
        > "$AKHOME/bin/getprop" && chmod 755 "$AKHOME/bin/getprop"
    ;;
  esac
fi
"##;

#[cfg(any(target_os = "android", test))]
fn wrap_attr_current_write(trimmed: &str) -> Option<String> {
    if !trimmed.starts_with("echo ") {
        return None;
    }
    let (code, comment) = match trimmed.find('#') {
        Some(at) => (&trimmed[..at], &trimmed[at..]),
        None => (trimmed, ""),
    };
    let code_trimmed = code.trim_end();
    let after_code = &code[code_trimmed.len()..];
    let (stmt, semi) = match code_trimmed.strip_suffix(';') {
        Some(s) => (s.trim_end(), ";"),
        None => (code_trimmed, ""),
    };
    let stmt_no_err = stmt.strip_suffix("2>/dev/null").map_or(stmt, str::trim_end);
    if !stmt_no_err.ends_with("/proc/self/attr/current") || !stmt_no_err.contains('>') {
        return None;
    }
    let rest = stmt_no_err.strip_prefix("echo ")?;
    Some(format!("(/system/bin/echo {rest}) 2>/dev/null || true{semi}{after_code}{comment}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_read_as_android_s_recovery_reads_them() {
        assert_eq!(parse("progress 0.5 10\n"), Some(Request::Progress { share: 0.5, seconds: 10.0 }));
        assert_eq!(parse("set_progress 0.25"), Some(Request::SetProgress(0.25)));
        assert_eq!(parse("ui_print - Installing"), Some(Request::Print("- Installing".into())));
        assert_eq!(parse("ui_print   *  Magisk  *\r\n"), Some(Request::Print("  *  Magisk  *".into())), "leading spaces stay");
        assert_eq!(parse("ui_print"), Some(Request::Print(String::new())), "an empty one");
        assert_eq!(parse("ui_print "), Some(Request::Print(String::new())));
        assert_eq!(parse("wipe_cache"), Some(Request::WipeCache));
        assert_eq!(parse("log E1001: Failed to update system image."), Some(Request::Log("E1001: Failed to update system image.".into())));
        assert_eq!(parse("enable_reboot"), Some(Request::Other("enable_reboot".into())));
    }

    #[test]
    fn what_does_not_read_asks_for_nothing() {
        assert_eq!(parse("progress 0.5"), None);
        assert_eq!(parse("progress half 10"), None);
        assert_eq!(parse("set_progress"), None);
        assert_eq!(parse("set_progress 0.1 0.2"), None);
        assert_eq!(parse("reboot_now"), None);
        assert_eq!(parse(""), None);
    }

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn steps_follow_one_another_and_go_forward_only() {
        let mut bar = Bar::default();
        assert_eq!(bar.share(at(0)), None, "nothing until the script moves it");
        bar.hear(&Request::Progress { share: 0.5, seconds: 0.0 }, at(0));
        assert_eq!(bar.share(at(0)), Some(0.0));
        bar.hear(&Request::SetProgress(0.5), at(10));
        assert_eq!(bar.share(at(10)), Some(0.25));
        bar.hear(&Request::SetProgress(0.2), at(20));
        assert_eq!(bar.share(at(20)), Some(0.25), "it does not go back");
        bar.hear(&Request::Progress { share: 0.25, seconds: 0.0 }, at(30));
        bar.hear(&Request::SetProgress(1.0), at(40));
        assert_eq!(bar.share(at(40)), Some(0.75), "the second step begins where the first one's share ends");
        bar.hear(&Request::Progress { share: 0.25, seconds: 0.0 }, at(50));
        bar.hear(&Request::SetProgress(2.0), at(60));
        assert_eq!(bar.share(at(60)), Some(1.0), "a fraction past the end stops at it");
    }

    #[test]
    fn a_step_with_a_time_fills_by_itself() {
        let mut bar = Bar::default();
        bar.hear(&Request::Progress { share: 0.4, seconds: 10.0 }, at(1_000));
        assert_eq!(bar.share(at(6_000)), Some(0.2));
        bar.hear(&Request::SetProgress(0.75), at(6_000));
        assert_eq!(bar.share(at(6_000)), Some(0.3), "set further than the time has filled it");
        assert_eq!(bar.share(at(30_000)), Some(0.4), "filled, it waits at the step's end");
    }

    #[test]
    fn a_fraction_before_any_step_moves_the_whole_bar() {
        let mut bar = Bar::default();
        bar.hear(&Request::SetProgress(0.3), at(0));
        assert_eq!(bar.share(at(0)), Some(0.3));
        bar.hear(&Request::Print("- Done".into()), at(5));
        assert_eq!(bar.share(at(5)), Some(0.3), "printing moves nothing");
    }

    #[test]
    fn anykernel_script_is_adapted_and_idempotent() {
        let ak = "\
# AnyKernel3 Backend
mount_apex() {
  echo \"u:r:su:s0\" > /proc/self/attr/current 2>/dev/null; # work around LOS
  echo \"$shcon\" > /proc/self/attr/current 2>/dev/null;
  echo \"keep me\"
}
setup_env() {
  true
}
setup_env;
";
        let adapted = String::from_utf8(adapt_anykernel(ak.as_bytes()).expect("should adapt")).unwrap();
        assert!(adapted.contains("  (/system/bin/echo \"u:r:su:s0\" > /proc/self/attr/current) 2>/dev/null || true; # work around LOS\n"));
        assert!(adapted.contains("  (/system/bin/echo \"$shcon\" > /proc/self/attr/current) 2>/dev/null || true;\n"));
        assert!(adapted.contains("  echo \"keep me\"\n"));
        assert!(adapted.contains("setup_env() {\n  true\n}\n"));
        let shim_at = adapted.find("SKYWARD_GETPROP").expect("should inject getprop shim");
        let call_at = adapted.find("\nsetup_env;\n").expect("should keep setup_env call");
        assert!(shim_at < call_at, "getprop shim must run before setup_env");
        assert!(adapt_anykernel(adapted.as_bytes()).is_none(), "must be idempotent");

        let other = "#!/sbin/sh\necho \"u:r:su:s0\" > /proc/self/attr/current 2>/dev/null;\nsetup_env;\n";
        assert!(adapt_anykernel(other.as_bytes()).is_none(), "must leave non-AnyKernel3 scripts alone");
    }
}
