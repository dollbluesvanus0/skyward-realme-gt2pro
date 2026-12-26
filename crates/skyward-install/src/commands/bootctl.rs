//! bootctl as install scripts run it after flashing an A/B package: to
//! ask which slot is booted or active, inspect slot flags or merge status,
//! and switch the active boot slot through the phone's boot control HAL.

use super::Io;
use skyward_vab::{BootSlots, MergeStatus, Slot};
use std::ffi::OsString;

/// Exit codes matching AOSP bootctl (sysexits.h plus 1 for false predicates).
const DONE: i32 = 0;
const NO: i32 = 1;
const MISUSED: i32 = 64;
const FAILED: i32 = 70;

const USAGE: &str = "\
bootctl - command-line wrapper for the boot HAL.

Usage:
  bootctl COMMAND [ARGUMENT]

Commands:
  hal-info                          - Show info about boot_control HAL used.
  get-number-slots                  - Prints number of slots.
  get-current-slot                  - Prints currently running SLOT.
  get-active-boot-slot              - Prints the SLOT to load on next boot.
  set-active-boot-slot SLOT         - On next boot, load and execute SLOT.
  is-slot-bootable SLOT             - Returns 0 only if SLOT is bootable.
  is-slot-marked-successful SLOT    - Returns 0 only if SLOT is marked GOOD.
  get-suffix SLOT                   - Prints suffix for SLOT.
  get-snapshot-merge-status         - Prints snapshot merge status.
  set-snapshot-merge-status STATUS  - Sets snapshot merge status.
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    HalInfo,
    NumberSlots,
    CurrentSlot,
    ActiveBootSlot,
    SetActive(Slot),
    IsBootable(Slot),
    IsSuccessful(Slot),
    Suffix(Slot),
    GetMergeStatus,
    SetMergeStatus(MergeStatus),
}

trait Backend {
    fn current_slot(&self) -> Result<Option<Slot>, String>;
    fn slots(&self) -> Result<BootSlots, String>;
    fn set_active(&self, slot: Slot) -> Result<(), String>;
    fn merge_status(&self) -> Result<MergeStatus, String>;
    fn set_merge_status(&self, status: MergeStatus) -> Result<(), String>;
}

#[cfg(target_os = "android")]
struct Device;

#[cfg(target_os = "android")]
impl Backend for Device {
    fn current_slot(&self) -> Result<Option<Slot>, String> {
        skyward_vab::current_slot().map_err(|e| format!("{e:#}"))
    }

    fn slots(&self) -> Result<BootSlots, String> {
        skyward_vab::boot::slots_now().map_err(|e| format!("{e:#}"))
    }

    fn set_active(&self, slot: Slot) -> Result<(), String> {
        skyward_vab::boot::set_active_slot(slot).map_err(|e| format!("{e:#}"))
    }

    fn merge_status(&self) -> Result<MergeStatus, String> {
        skyward_vab::boot::merge_status_now().map_err(|e| format!("{e:#}"))
    }

    fn set_merge_status(&self, status: MergeStatus) -> Result<(), String> {
        skyward_vab::boot::set_merge_status_now(status).map_err(|e| format!("{e:#}"))
    }
}

#[cfg(not(target_os = "android"))]
struct Device;

#[cfg(not(target_os = "android"))]
impl Backend for Device {
    fn current_slot(&self) -> Result<Option<Slot>, String> {
        Err("bootctl runs only on Android".into())
    }

    fn slots(&self) -> Result<BootSlots, String> {
        Err("bootctl runs only on Android".into())
    }

    fn set_active(&self, _slot: Slot) -> Result<(), String> {
        Err("bootctl runs only on Android".into())
    }

    fn merge_status(&self) -> Result<MergeStatus, String> {
        Err("bootctl runs only on Android".into())
    }

    fn set_merge_status(&self, _status: MergeStatus) -> Result<(), String> {
        Err("bootctl runs only on Android".into())
    }
}

pub(super) fn run(args: &[OsString], io: &mut Io) -> i32 {
    bootctl(args, io, &Device)
}

fn parse(args: &[OsString]) -> Result<Command, &'static str> {
    let words: Vec<&str> = args.iter().map(|a| a.to_str()).collect::<Option<_>>().ok_or(USAGE)?;
    match words.as_slice() {
        ["hal-info"] => Ok(Command::HalInfo),
        ["get-number-slots"] => Ok(Command::NumberSlots),
        ["get-current-slot"] => Ok(Command::CurrentSlot),
        ["get-active-boot-slot"] => Ok(Command::ActiveBootSlot),
        ["set-active-boot-slot", slot] => parse_slot(slot).map(Command::SetActive).ok_or(USAGE),
        ["is-slot-bootable", slot] => parse_slot(slot).map(Command::IsBootable).ok_or(USAGE),
        ["is-slot-marked-successful", slot] => parse_slot(slot).map(Command::IsSuccessful).ok_or(USAGE),
        ["get-suffix", slot] => parse_slot(slot).map(Command::Suffix).ok_or(USAGE),
        ["get-snapshot-merge-status"] => Ok(Command::GetMergeStatus),
        ["set-snapshot-merge-status", status] => parse_merge_status(status).map(Command::SetMergeStatus).ok_or(USAGE),
        _ => Err(USAGE),
    }
}

fn parse_slot(text: &str) -> Option<Slot> {
    match text {
        "0" => Some(Slot::A),
        "1" => Some(Slot::B),
        _ => None,
    }
}

fn parse_merge_status(text: &str) -> Option<MergeStatus> {
    match text.to_ascii_lowercase().as_str() {
        "none" => Some(MergeStatus::None),
        "unknown" => Some(MergeStatus::Unknown),
        "snapshotted" => Some(MergeStatus::Snapshotted),
        "merging" => Some(MergeStatus::Merging),
        "cancelled" => Some(MergeStatus::Cancelled),
        _ => None,
    }
}

fn merge_status_name(status: MergeStatus) -> &'static str {
    match status {
        MergeStatus::None => "none",
        MergeStatus::Unknown => "unknown",
        MergeStatus::Snapshotted => "snapshotted",
        MergeStatus::Merging => "merging",
        MergeStatus::Cancelled => "cancelled",
    }
}

fn bootctl(args: &[OsString], io: &mut Io, backend: &dyn Backend) -> i32 {
    if matches!(args.first().and_then(|s| s.to_str()), Some("-h" | "--help")) && args.len() == 1 {
        return say(io, USAGE);
    }
    let command = match parse(args) {
        Ok(command) => command,
        Err(msg) => {
            let _ = io.errors.write_all(msg.as_bytes());
            return MISUSED;
        }
    };
    let result = match command {
        Command::HalInfo => return say(io, "HAL Version: android.hardware.boot\n"),
        Command::NumberSlots => backend.current_slot().map(|slot| Some(if slot.is_some() { "2\n" } else { "1\n" }.to_string())),
        Command::CurrentSlot => backend.current_slot().and_then(|slot| match slot {
            Some(slot) => Ok(Some(format!("{}\n", slot.number()))),
            None => Err("device is not A/B".into()),
        }),
        Command::ActiveBootSlot => backend.slots().map(|slots| Some(format!("{}\n", slots.active.number()))),
        Command::SetActive(slot) => backend.set_active(slot).map(|()| None),
        Command::IsBootable(slot) => return flag(io, backend.slots().map(|slots| slots.bootable[slot.number() as usize])),
        Command::IsSuccessful(slot) => return flag(io, backend.slots().map(|slots| slots.successful[slot.number() as usize])),
        Command::Suffix(slot) => return say(io, &format!("{}\n", slot.suffix())),
        Command::GetMergeStatus => backend.merge_status().map(|status| Some(format!("{}\n", merge_status_name(status)))),
        Command::SetMergeStatus(status) => backend.set_merge_status(status).map(|()| None),
    };
    match result {
        Ok(Some(text)) => say(io, &text),
        Ok(None) => DONE,
        Err(e) => {
            let _ = writeln!(io.errors, "bootctl: {e}");
            FAILED
        }
    }
}

fn flag(io: &mut Io, result: Result<bool, String>) -> i32 {
    match result {
        Ok(true) => DONE,
        Ok(false) => NO,
        Err(e) => {
            let _ = writeln!(io.errors, "bootctl: {e}");
            FAILED
        }
    }
}

fn say(io: &mut Io, text: &str) -> i32 {
    match io.output.write_all(text.as_bytes()).and_then(|()| io.output.flush()) {
        Ok(()) => DONE,
        Err(_) => FAILED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        current: Option<Slot>,
        slots: RefCell<BootSlots>,
        merge: RefCell<MergeStatus>,
    }

    impl Fake {
        fn new(current: Slot, active: Slot) -> Self {
            Self {
                current: Some(current),
                slots: RefCell::new(BootSlots { active, bootable: [true, false], successful: [true, true] }),
                merge: RefCell::new(MergeStatus::None),
            }
        }
    }

    impl Backend for Fake {
        fn current_slot(&self) -> Result<Option<Slot>, String> {
            Ok(self.current)
        }

        fn slots(&self) -> Result<BootSlots, String> {
            Ok(*self.slots.borrow())
        }

        fn set_active(&self, slot: Slot) -> Result<(), String> {
            self.slots.borrow_mut().active = slot;
            Ok(())
        }

        fn merge_status(&self) -> Result<MergeStatus, String> {
            Ok(*self.merge.borrow())
        }

        fn set_merge_status(&self, status: MergeStatus) -> Result<(), String> {
            *self.merge.borrow_mut() = status;
            Ok(())
        }
    }

    fn run_fake(args: &[&str], backend: &Fake) -> (i32, String, String) {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let (input, mut out, mut err) = (Vec::new(), Vec::new(), Vec::new());
        let code = bootctl(&args, &mut Io { input: &mut input.as_slice(), output: &mut out, errors: &mut err }, backend);
        (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn queries_and_switches_slots_and_merge_status() {
        let fake = Fake::new(Slot::B, Slot::B);
        assert_eq!(run_fake(&["get-number-slots"], &fake), (DONE, "2\n".into(), String::new()));
        assert_eq!(run_fake(&["get-current-slot"], &fake), (DONE, "1\n".into(), String::new()));
        assert_eq!(run_fake(&["get-active-boot-slot"], &fake), (DONE, "1\n".into(), String::new()));
        assert_eq!(run_fake(&["get-suffix", "0"], &fake), (DONE, "_a\n".into(), String::new()));
        assert_eq!(run_fake(&["get-suffix", "1"], &fake), (DONE, "_b\n".into(), String::new()));
        assert_eq!(run_fake(&["is-slot-bootable", "0"], &fake), (DONE, String::new(), String::new()));
        assert_eq!(run_fake(&["is-slot-bootable", "1"], &fake), (NO, String::new(), String::new()));
        assert_eq!(run_fake(&["is-slot-marked-successful", "0"], &fake), (DONE, String::new(), String::new()));
        assert_eq!(run_fake(&["set-active-boot-slot", "0"], &fake), (DONE, String::new(), String::new()));
        assert_eq!(run_fake(&["get-active-boot-slot"], &fake), (DONE, "0\n".into(), String::new()));
        assert_eq!(run_fake(&["get-snapshot-merge-status"], &fake), (DONE, "none\n".into(), String::new()));
        assert_eq!(run_fake(&["set-snapshot-merge-status", "cancelled"], &fake), (DONE, String::new(), String::new()));
        assert_eq!(run_fake(&["get-snapshot-merge-status"], &fake), (DONE, "cancelled\n".into(), String::new()));
    }

    #[test]
    fn bad_arguments_and_slots_fail_with_usage() {
        let fake = Fake::new(Slot::A, Slot::A);
        assert_eq!(run_fake(&[], &fake).0, MISUSED);
        assert_eq!(run_fake(&["set-active-boot-slot", "2"], &fake).0, MISUSED);
        assert_eq!(run_fake(&["set-active-boot-slot"], &fake).0, MISUSED);
        assert_eq!(run_fake(&["set-snapshot-merge-status", "bogus"], &fake).0, MISUSED);
        assert_eq!(run_fake(&["--help"], &fake).0, DONE);
    }
}
