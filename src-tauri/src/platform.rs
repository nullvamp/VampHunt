//! Classify collected artifacts, never the machine running VampHunt.
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum System {
    Windows,
    Linux,
    #[serde(rename = "macOS")]
    MacOS,
    Mixed,
    #[default]
    Unknown,
}

#[derive(Default, Clone, Debug, Serialize, Deserialize)]
pub(crate) struct EvidenceProfile {
    pub checked: bool,
    pub system: System,
    pub full_yara_reason: Option<String>,
    windows: u64,
    linux: u64,
    macos: u64,
    pub evtx: u64,
    pub evt: u64,
    pub mft: u64,
    pub unreadable: u64,
    pe: bool,
    elf: bool,
    mach: bool,
}

impl EvidenceProfile {
    pub(crate) fn observe_collected(&mut self, path: &Path, relative: &Path, bytes: &[u8]) {
        if crate::evidence::wmi_repository(path) && !bytes.is_empty() {
            self.windows += 1;
        } else {
            self.observe(relative, bytes);
        }
    }
    pub fn observe(&mut self, path: &Path, bytes: &[u8]) {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let extension = path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        let sig = bytes.get(4..8);
        if bytes.starts_with(b"ElfFile\0") {
            self.evtx += 1;
            self.windows += 1;
        } else if sig == Some(b"LfLe") && extension == "evt" {
            self.evt += 1;
            self.windows += 1;
        } else if (bytes.starts_with(b"regf")
            && matches!(
                name.as_str(),
                "system"
                    | "software"
                    | "security"
                    | "sam"
                    | "default"
                    | "ntuser.dat"
                    | "usrclass.dat"
                    | "amcache.hve"
                    | "components"
                    | "bcd"
            ))
            || (extension == "pf" && (sig == Some(b"SCCA") || bytes.starts_with(b"MAM\x04")))
            || (name == "srudb.dat" && sig == Some(&[0xef, 0xcd, 0xab, 0x89]))
            || crate::evidence::task_header(bytes)
            || crate::evidence::defender_header(bytes)
            || crate::evidence::activity_store(&name,bytes).is_some()
        {
            self.windows += 1;
        } else if bytes.starts_with(b"FILE")
            && (matches!(name.as_str(), "mft" | "$mft")
                || matches!(extension.as_str(), "mft" | "$mft" | "bin"))
        {
            // NTFS volumes can also be mounted on other operating systems.
            self.mft += 1;
        } else if bytes.starts_with(b"LPKSHHRH")
            || path.ends_with("etc/ld.so.preload")
            || (path.ends_with("proc/modules") && String::from_utf8_lossy(bytes).lines()
                .any(|s|matches!(s.split_whitespace().nth(4),Some("Live"|"Loading"|"Unloading"))))
            || (path.parent().is_some_and(|d|d.ends_with("etc/modules-load.d")) && name.ends_with(".conf"))
            || (name=="status" && path.parent().and_then(|p|p.parent()).is_some_and(|p|p.ends_with("proc"))
                && String::from_utf8_lossy(bytes).lines().any(|s|s.starts_with("PPid:")) && bytes.starts_with(b"Name:"))
            || (name.starts_with("ufw.log") && String::from_utf8_lossy(bytes).contains("[UFW "))
            || (matches!(name.as_str(),"tcp"|"tcp6"|"udp"|"udp6") && path.parent().is_some_and(|p|p.ends_with("proc/net"))
                && String::from_utf8_lossy(bytes).contains("local_address"))
            || (name.starts_with("dpkg.log") && String::from_utf8_lossy(bytes).lines().any(|s|
                matches!(s.split_whitespace().nth(2),Some("install"|"remove"|"configure"|"status"|"upgrade"|"purge"|"startup"))))
            || (name.starts_with("pacman.log") && String::from_utf8_lossy(bytes).contains("[ALPM]"))
            || (name.starts_with("history.log") && path.parent().is_some_and(|p|p.ends_with("apt"))
                && String::from_utf8_lossy(bytes).contains("Start-Date:"))
            || (name.starts_with("audit.log")
                && String::from_utf8_lossy(bytes).lines().any(|s|
                    (s.starts_with("type=") || s.starts_with("node=")) && s.contains(" msg=audit(")))
            || ((name.ends_with(".service") || name.ends_with(".timer"))
                && path.ancestors().any(|p|p.ends_with("systemd/system")||p.ends_with("systemd/user"))
                && String::from_utf8_lossy(bytes).lines().any(|s|matches!(s.trim(),"[Unit]"|"[Service]"|"[Timer]")))
            || (matches!(extension.as_str(),"json"|"jsonl"|"ndjson")
                && bytes.starts_with(b"{")
                && String::from_utf8_lossy(bytes).contains("\"__REALTIME_TIMESTAMP\""))
            || (name == "os-release"
                && (path.ends_with("etc/os-release") || path.ends_with("usr/lib/os-release"))
                && !path.parent().is_some_and(crate::evidence::splunk_config)
                && crate::evidence::linux_release_id(&String::from_utf8_lossy(bytes)))
        {
            self.linux += 1;
        } else if let Some(kind) = crate::evidence::macos_artifact(path,bytes) {
            // Windows profiles can also contain .ssh and shell dotfiles.
            // Shared names alone must not exclude Windows rules.
            if !matches!(kind,"Mac SSH authorized keys"|"Mac SSH known hosts"|"Mac shell history"|"Mac shell startup")
                || path.ancestors().any(|dir|dir.ends_with("var/root") || dir.ends_with("private/etc")) {
                self.macos += 1;
            }
        }

        // Executables may be downloads or payloads. They can widen coverage,
        // but never identify the operating system of the collected host.
        self.pe |= bytes.starts_with(b"MZ");
        self.elf |= bytes.starts_with(b"\x7fELF");
        self.mach |= matches!(
            bytes.get(..4),
            Some(
                b"\xfe\xed\xfa\xce"
                    | b"\xce\xfa\xed\xfe"
                    | b"\xfe\xed\xfa\xcf"
                    | b"\xcf\xfa\xed\xfe"
                    | b"\xca\xfe\xba\xbe"
                    | b"\xca\xfe\xba\xbf"
            )
        );
    }

    pub fn merge(&mut self, other: Self) {
        self.windows += other.windows;
        self.linux += other.linux;
        self.macos += other.macos;
        self.evtx += other.evtx;
        self.evt += other.evt;
        self.mft += other.mft;
        self.unreadable += other.unreadable;
        self.pe |= other.pe;
        self.elf |= other.elf;
        self.mach |= other.mach;
    }

    pub fn finish(&mut self) {
        self.checked = true;
        self.system = match (self.windows > 0, self.linux > 0, self.macos > 0) {
            (true, false, false) => System::Windows,
            (false, true, false) => System::Linux,
            (false, false, true) => System::MacOS,
            (false, false, false) => System::Unknown,
            _ => System::Mixed,
        };
        self.full_yara_reason = self.yara_os().err().map(str::to_owned);
    }

    pub fn yara_os(&self) -> Result<&'static str, &'static str> {
        if self.unreadable > 0 {
            return Err("Some files could not be identified");
        }
        match self.system {
            System::Windows if !self.elf && !self.mach => Ok("win"),
            System::Linux if !self.pe && !self.mach && self.mft == 0 => Ok("linux"),
            System::MacOS if !self.pe && !self.elf && self.mft == 0 => Ok("darwin"),
            System::Unknown => Err("No reliable OS indicators"),
            System::Mixed => Err("Multiple operating systems detected"),
            _ => Err("Possible cross-platform files"),
        }
    }

    pub fn chainsaw_rules(&self) -> Option<&'static str> {
        match (self.evtx + self.evt > 0, self.mft > 0) {
            (true, true) => Some(""),
            (true, false) => Some("evtx"),
            (false, true) => Some("mft"),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(samples: &[(&str, &[u8])]) -> EvidenceProfile {
        let mut p = EvidenceProfile::default();
        for (name, bytes) in samples {
            p.observe(Path::new(name), bytes);
        }
        p.finish();
        p
    }

    #[test]
    fn weak_hints_do_not_determine_host_os() {
        let p = profile(&[
            ("Windows/fake.evtx", b"text"),
            ("sample.exe", b"MZ"),
            ("sample", b"\x7fELF"),
            ("notes.bin", b"text"),
            ("os-release", b"ID=test"),
        ]);
        assert_eq!(p.system, System::Unknown);
        assert_eq!(p.chainsaw_rules(), None);
        assert!(p.yara_os().is_err());
        let ntfs = profile(&[("$MFT", b"FILE")]);
        assert_eq!(ntfs.system, System::Unknown);
        assert_eq!(ntfs.chainsaw_rules(), Some("mft"));
    }

    #[test]
    fn signatures_route_individual_engines_and_preserve_mixed_coverage() {
        let mut p = profile(&[("host/Logs/A.EVTX", b"ElfFile\0"), ("a.exe", b"MZ")]);
        assert_eq!(p.yara_os(), Ok("win"));
        assert_eq!(p.chainsaw_rules(), Some("evtx"));
        p.merge(profile(&[
            ("host2/etc/os-release", b"NAME=Ubuntu\nID=ubuntu"),
            ("disk.mft", b"FILE"),
        ]));
        p.finish();
        assert_eq!(p.system, System::Mixed);
        assert!(p.yara_os().is_err());
        assert_eq!(p.chainsaw_rules(), Some(""));
        let mac = profile(&[(
            "System/Library/CoreServices/SystemVersion.plist",
            b"<?xml?><plist version=",
        )]);
        assert_eq!(mac.yara_os(), Ok("darwin"));
        let linux = profile(&[("usr/lib/os-release", b"ID=debian")]);
        assert_eq!(linux.yara_os(), Ok("linux"));
    }

    #[test]
    fn foreign_payload_or_incomplete_read_widens_yara_coverage() {
        let p = profile(&[("SYSTEM", b"regf"), ("download", b"\x7fELF")]);
        assert_eq!(p.system, System::Windows);
        assert!(p.yara_os().is_err());
        let mut p = profile(&[("system.journal", b"LPKSHHRH")]);
        assert_eq!(p.yara_os(), Ok("linux"));
        p.unreadable = 1;
        assert!(p.yara_os().is_err());
    }
}
