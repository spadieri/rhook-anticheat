// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Hardware identity -- is something lying about it?
//!
//! Hardware bans are built on a handful of identifiers: the SMBIOS UUID
//! and serials of the board, chassis and memory, each disk's serial, each
//! network adapter's MAC. A *spoofer* rewrites what Windows reports for
//! them, so a banned player looks like a new machine.
//!
//! This stage does not identify the machine. It never stores or sends a
//! value, and masks every one it prints that could identify the machine.
//! It asks a different
//! question: **do the different ways of reading the same identifier
//! agree?** On an honest machine they do. A spoofer that hooks one path
//! and forgets another disagrees with itself, and that disagreement is
//! visible from user mode without knowing anything about the spoofer:
//!
//! - SMBIOS: the firmware-table API and WMI (`smbios`, `wmi`).
//! - Disks: the storage descriptor, the drive's IDENTIFY data fetched
//!   now, and SCSI VPD page 0x80 (`disks`).
//! - Network: the current MAC from IP Helper and from the driver, the
//!   permanent MAC, the registry override, and the node ID the kernel
//!   stamps into UUIDs (`nics`).
//! - TPM: the endorsement key from the chip, the registry cache and the
//!   manufacturer's certificate (`tpm`).
//! - Monitors: the EDID in the registry against WMI (`monitors`).
//! - CPU: SMBIOS type 4's ProcessorID against the processor's own
//!   CPUID. ProcessorID is not an identity -- every CPU of a model and
//!   stepping shares it -- but tools sold as "HWID changers" rewrite it.
//!
//! Not compared, because there is no second path to compare against or no
//! stable value: GPU identifiers (the DXGI LUID changes at every boot),
//! the router's MAC, and UEFI variables. `docs/hwid-spoofing.md` covers
//! what they are worth and how to defend against a complete spoofer.
//!
//! A *complete* spoofer -- one that answers every path consistently, or
//! patches the firmware table before Windows reads it -- passes. So does
//! one that changes the hardware itself. This is a check for incomplete
//! spoofers, and the summary says which paths it could not compare.
//!
//! Severity: two answers for the *same* datum that disagree are an alert,
//! because no honest configuration produces them. A difference with an
//! honest explanation (a MAC set in the adapter's properties, a CPUID
//! signature a hypervisor masks) is a warning or a note.

mod disks;
mod monitors;
mod nics;
#[cfg(feature = "spoof-sim")]
mod sim;
mod smbios;
mod tpm;
mod wmi;

use std::collections::BTreeMap;

use crate::log::Log;
use smbios::{Field, FieldKind, Table};

/// Values firmware vendors ship in place of a real serial. A field holding
/// one cannot identify the machine -- which is common on retail boards and
/// also what a lazy spoofer writes.
const PLACEHOLDERS: &[&str] = &[
    "default string",
    "to be filled by o.e.m.",
    "to be filled by oem",
    "system serial number",
    "base board serial number",
    "chassis serial number",
    "not specified",
    "not applicable",
    "not available",
    "none",
    "n/a",
    "oem",
    "o.e.m.",
    "unknown",
    "serial",
    "serialnumber",
    "0123456789",
    "123456789",
    "1234567890",
    "03000200-0400-0500-0006-000700080009", // a common AMI template UUID
];

pub fn placeholder(v: &str) -> bool {
    let t = v.trim().to_ascii_lowercase();
    if t.is_empty() || PLACEHOLDERS.contains(&t.as_str()) {
        return true;
    }
    // "00000000", "FFFFFFFF-FFFF-...", "xxxxxxxx": one character repeated.
    let mut chars = t
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '_' | '.' | ':'));
    match chars.next() {
        None => true,
        Some(first) => chars.all(|c| c == first),
    }
}

/// Enough of a value to tell two apart in a log, not enough to rebuild
/// it: the first and last two characters.
pub fn mask(v: &str) -> String {
    let c: Vec<char> = v.chars().collect();
    if c.len() <= 6 {
        return "*".repeat(c.len());
    }
    let head: String = c[..2].iter().collect();
    let tail: String = c[c.len() - 2..].iter().collect();
    format!(
        "{head}{}{tail} ({} chars)",
        "*".repeat(c.len() - 4),
        c.len()
    )
}

/// "the first difference at character N", for two masked values that may
/// differ only where the mask hides.
fn first_diff(a: &str, b: &str) -> String {
    match a.chars().zip(b.chars()).position(|(x, y)| x != y) {
        Some(i) => format!("first difference at character {}", i + 1),
        None => format!(
            "same prefix, lengths {} and {}",
            a.chars().count(),
            b.chars().count()
        ),
    }
}

/// Show a value: masked when it could identify the machine, as is when it
/// is a placeholder or a CPU signature everyone with that CPU shares.
fn show(f: &Field) -> String {
    if f.kind == FieldKind::ProcessorId || placeholder(&f.value) {
        format!("\"{}\"", f.value)
    } else {
        mask(&f.value)
    }
}

pub fn check(log: &mut Log) {
    #[cfg(feature = "spoof-sim")]
    {
        let on = sim::active();
        if on.is_empty() {
            log.info("spoof-sim build, RHOOK_SPOOF_SIM not set: nothing is simulated");
        } else {
            log.warn(format!(
                "spoof-sim: simulating a spoofer on {} -- the findings for those are simulated; nothing on this machine was changed",
                on.join(", ")
            ));
        }
    }
    check_smbios(log);
    check_disks(log);
    check_nics(log);
    check_tpm(log);
    check_monitors(log);
}

// ---- SMBIOS ----------------------------------------------------------

fn check_smbios(log: &mut Log) {
    #[allow(unused_mut)]
    let mut firmware = smbios::from_firmware_api();
    #[cfg(feature = "spoof-sim")]
    if let Ok(t) = &mut firmware {
        sim::smbios(t);
    }
    let views: [(&str, Result<Table, String>); 2] = [
        ("the firmware-table API", firmware),
        ("WMI", wmi::raw_smbios()),
    ];

    let mut read: Vec<(&str, Table, BTreeMap<String, Field>)> = Vec::new();
    for (name, view) in views {
        match view {
            Ok(t) => {
                let fields = smbios::identity_fields(&t)
                    .into_iter()
                    .map(|f| (f.key.clone(), f))
                    .collect();
                log.debug(format!(
                    "  smbios: {name}: SMBIOS {}.{}, {} byte(s)",
                    t.major,
                    t.minor,
                    t.data.len()
                ));
                read.push((name, t, fields));
            }
            Err(e) => log.warn(format!(
                "smbios: {name} could not be read, so it was NOT compared: {e}"
            )),
        }
    }
    let Some(((ref_name, ref_table, ref_fields), others)) = read.split_first() else {
        log.warn("smbios: no view of the table could be read, nothing was checked");
        return;
    };

    for f in ref_fields.values() {
        log.debug(format!("  smbios: {} = {}", f.key, show(f)));
    }

    let mut disagreements = 0;
    for (name, table, fields) in others {
        if table.data == ref_table.data {
            log.debug(format!("  smbios: {name} is byte-identical to {ref_name}"));
            continue;
        }
        let mut keys: Vec<&String> = ref_fields.keys().chain(fields.keys()).collect();
        keys.sort();
        keys.dedup();
        let mut field_diffs = 0;
        for key in keys {
            match (ref_fields.get(key), fields.get(key)) {
                (Some(a), Some(b)) if a.value == b.value => {}
                (Some(a), Some(b)) => {
                    field_diffs += 1;
                    log.alert(format!(
                        "smbios: {key} differs -- {ref_name} says {}, {name} says {} ({})",
                        show(a),
                        show(b),
                        first_diff(&a.value, &b.value)
                    ));
                }
                (Some(_), None) => {
                    field_diffs += 1;
                    log.alert(format!(
                        "smbios: {key} is in {ref_name} but missing from {name}"
                    ));
                }
                (None, Some(_)) => {
                    field_diffs += 1;
                    log.alert(format!(
                        "smbios: {key} is in {name} but missing from {ref_name}"
                    ));
                }
                (None, None) => unreachable!(),
            }
        }
        if field_diffs == 0 {
            let n = ref_table
                .data
                .iter()
                .zip(&table.data)
                .filter(|(a, b)| a != b)
                .count()
                + ref_table.data.len().abs_diff(table.data.len());
            log.debug(format!(
                "  smbios: {name} differs from {ref_name} in {n} byte(s), none of them in an identity field"
            ));
        }
        disagreements += field_diffs;
    }

    let serials = ref_fields
        .values()
        .filter(|f| f.kind == FieldKind::Serial)
        .count();
    log.info(format!(
        "smbios: {serials} identity field(s) in {} view(s) of the table, {disagreements} disagreement(s)",
        read.len()
    ));
    if read.len() < 2 {
        log.warn("smbios: only one view could be read, so nothing was cross-checked");
    }

    for f in ref_fields.values() {
        if f.kind == FieldKind::Serial && placeholder(&f.value) {
            log.info(format!(
                "smbios: {} is a placeholder ({}), so it cannot identify this machine -- normal on many retail boards",
                f.key,
                show(f)
            ));
        }
    }

    // ---- CPU: SMBIOS ProcessorID against CPUID --------------------------
    let cpuid = smbios::cpuid_signature();
    #[cfg(feature = "spoof-sim")]
    let cpuid = sim::cpuid(cpuid);
    for f in ref_fields
        .values()
        .filter(|f| f.kind == FieldKind::ProcessorId)
    {
        match smbios::signature_of(&f.value) {
            Some(sig) if sig == cpuid => log.info(format!(
                "cpu: {} carries signature 0x{sig:08X}, the same as CPUID",
                f.key
            )),
            Some(sig) => log.warn(format!(
                "cpu: {} carries signature 0x{sig:08X}, CPUID says 0x{cpuid:08X} -- the firmware table was edited, or a hypervisor masks CPUID",
                f.key
            )),
            None => log.debug(format!("  cpu: {} is not 8 bytes of hex", f.key)),
        }
    }
}

// ---- disks -----------------------------------------------------------

/// Tally of one comparison path across disks.
#[derive(Default)]
struct Tally {
    agree: usize,
    disagree: usize,
    unchecked: usize,
}

fn check_disks(log: &mut Log) {
    let found = disks::scan();
    let (mut identify, mut vpd) = (Tally::default(), Tally::default());
    for d in &found {
        let what = format!("disk {} ({}, {})", d.index, d.bus, d.model);
        let serial = d.serial.as_deref().unwrap_or("");
        let shown = if placeholder(serial) {
            format!("\"{serial}\"")
        } else {
            mask(serial)
        };
        for (path, second, tally) in [
            ("the drive's IDENTIFY data", &d.identify, &mut identify),
            ("SCSI VPD page 0x80", &d.vpd, &mut vpd),
        ] {
            match second {
                disks::Second::Agree => {
                    tally.agree += 1;
                    log.debug(format!("  {what}: serial {shown}, {path} agrees"));
                }
                disks::Second::Disagree(other) => {
                    tally.disagree += 1;
                    log.alert(format!(
                        "{what}: the storage descriptor reports serial {shown}, {path} says {} ({})",
                        mask(other),
                        first_diff(serial, other)
                    ));
                }
                disks::Second::NotChecked(why) => {
                    tally.unchecked += 1;
                    log.debug(format!(
                        "  {what}: serial {shown}, NOT compared with {path}: {why}"
                    ));
                }
            }
        }
        if d.serial.is_some() && placeholder(serial) {
            log.info(format!("{what}: serial is a placeholder ({shown})"));
        }
    }
    let line = |t: &Tally| {
        format!(
            "{} agree, {} disagree, {} not compared",
            t.agree, t.disagree, t.unchecked
        )
    };
    log.info(format!(
        "disks: {} examined -- IDENTIFY: {}; SCSI VPD 0x80: {}",
        found.len(),
        line(&identify),
        line(&vpd)
    ));
    if identify.unchecked + vpd.unchecked > 0 {
        log.warn(format!(
            "disks: {} comparison(s) could not be made, coverage is incomplete (see --verbose)",
            identify.unchecked + vpd.unchecked
        ));
    }
}

// ---- network adapters ------------------------------------------------

/// The manufacturer prefix and the last byte; the rest hidden.
fn mask_mac(m: &nics::Mac) -> String {
    let s = nics::fmt(m);
    format!("{}-**-**-{}", &s[..8], &s[15..])
}

fn check_nics(log: &mut Log) {
    let nics::Scan { adapters, others } = match nics::scan() {
        Ok(s) => s,
        Err(e) => {
            log.warn(format!(
                "nics: adapters could not be listed, nothing was checked: {e}"
            ));
            return;
        }
    };
    let (mut compared, mut unchecked) = (0, 0);
    for a in &adapters {
        let what = format!("nic \"{}\" ({})", a.name, a.description);
        let cur = mask_mac(&a.current);

        let zero = |m: &nics::Mac| m.iter().all(|&b| b == 0);
        match &a.driver_current {
            // A miniport that has not started yet (an unpaired Bluetooth
            // PAN, a disabled virtual adapter) answers zeros: no answer.
            Ok(dc) if zero(dc) || zero(&a.current) => {
                log.debug(format!("  {what}: no current address on one side, NOT compared"))
            }
            // Wi-Fi random addresses are applied per connection; whether
            // both paths always switch together has not been verified, so
            // a difference involving one is a warning, not an alert.
            Ok(dc)
                if *dc != a.current
                    && a.wifi
                    && (nics::locally_administered(dc) || nics::locally_administered(&a.current)) =>
            {
                log.warn(format!(
                    "{what}: IP Helper reports {cur}, NDIS reports {} for the same current address -- one is a random Wi-Fi address, which may be mid-change",
                    mask_mac(dc)
                ))
            }
            Ok(dc) if *dc != a.current => log.alert(format!(
                "{what}: IP Helper reports {cur}, NDIS reports {} for the same current address",
                mask_mac(dc)
            )),
            Ok(_) => {}
            Err(e) => log.debug(format!("  {what}: NDIS current address not read: {e}")),
        }

        let perm = match &a.permanent {
            Ok(p) if p.iter().all(|&b| b == 0) => {
                unchecked += 1;
                log.debug(format!(
                    "  {what}: reports no permanent address, NOT compared"
                ));
                continue;
            }
            Ok(p) => *p,
            Err(e) => {
                unchecked += 1;
                log.debug(format!(
                    "  {what}: permanent address not read, NOT compared: {e}"
                ));
                continue;
            }
        };
        compared += 1;

        if perm == a.current {
            log.debug(format!("  {what}: {cur}, the permanent address"));
        } else if a.override_addr == Some(a.current) {
            log.warn(format!(
                "{what}: {cur} is set in the adapter's Network Address property (registry NetworkAddress); the card's own address is {} -- an administrator setting, and the most common MAC spoof",
                mask_mac(&perm)
            ));
        } else if a.wifi && nics::locally_administered(&a.current) {
            log.info(format!(
                "{what}: {cur} is a random hardware address (Windows Wi-Fi privacy setting), the card's own is {}",
                mask_mac(&perm)
            ));
        } else {
            log.warn(format!(
                "{what}: {cur} differs from the card's own address {} with no registry override -- a driver-level spoofer, or a bridge, team or virtual switch",
                mask_mac(&perm)
            ));
        }
    }
    log.info(format!(
        "nics: {} Ethernet/Wi-Fi adapter(s), {compared} compared against their permanent address, {unchecked} could not be",
        adapters.len()
    ));

    // ---- the kernel's UUID node ID ---------------------------------------
    match nics::uuid_seed() {
        #[allow(unused_mut)]
        Ok(mut seed) => {
            #[cfg(feature = "spoof-sim")]
            sim::uuid_seed(&mut seed);
            let owner = adapters
                .iter()
                .find(|a| a.current == seed || a.permanent.as_ref().is_ok_and(|p| *p == seed))
                .map(|a| a.name.as_str())
                .or_else(|| {
                    others
                        .iter()
                        .find(|(_, m)| *m == seed)
                        .map(|(n, _)| n.as_str())
                });
            match owner {
                Some(name) => log.info(format!(
                    "nics: the UUID node ID {} is the address of \"{name}\"",
                    mask_mac(&seed)
                )),
                None => log.warn(format!(
                    "nics: the UUID node ID {} (NtAllocateUuids) is not the address of any adapter -- the adapter it was taken from at boot now reports another address (a spoofer), or was disabled or removed since",
                    mask_mac(&seed)
                )),
            }
        }
        Err(e) => log.debug(format!("  nics: UUID node ID not read, NOT compared: {e}")),
    }
}

// ---- TPM endorsement key ---------------------------------------------

fn check_tpm(log: &mut Log) {
    let chip = tpm::from_chip();
    #[allow(unused_mut)]
    let mut cache = tpm::from_registry();
    #[cfg(feature = "spoof-sim")]
    if let Ok(m) = &mut cache {
        sim::tpm_cache(m);
    }
    let certs = tpm::from_certificates().unwrap_or_else(|e| {
        log.debug(format!("  tpm: {e}"));
        Vec::new()
    });
    let fp = |m: &tpm::Modulus| mask(&tpm::fingerprint(m));
    let certified = |m: &tpm::Modulus| certs.iter().any(|c| c == m);

    match (&chip, &cache) {
        (Err(a), Err(b)) => {
            log.info(format!(
                "tpm: no endorsement key readable, NOT checked (chip: {a}; registry: {b})"
            ));
            return;
        }
        // Common and honest: an ECC-only TPM, or an RSA EK Windows never
        // persisted at 0x81010001.
        (Ok(c), Err(e)) | (Err(e), Ok(c)) => {
            let (have, missing) = if chip.is_ok() {
                ("the chip", "the registry cache")
            } else {
                ("the registry cache", "the chip")
            };
            log.info(format!(
                "tpm: EK {} read from {have} only; {missing} could not be read ({e}), so it was NOT cross-checked",
                fp(c)
            ));
        }
        (Ok(c), Ok(r)) if c == r => log.debug(format!(
            "  tpm: chip and registry cache hold the same EK {}",
            fp(c)
        )),
        (Ok(c), Ok(r)) => {
            // Windows writes the cache from the chip and fetches the
            // certificate for the chip's key. A TPM reset (a firmware TPM
            // after a CPU or BIOS change) gives the chip a new key while
            // the cache and certificate still hold the old one until
            // Windows provisions it again -- so only the opposite case,
            // a cache that differs from a chip and certificate that agree,
            // has no honest explanation.
            match (certified(c), certified(r)) {
                (true, false) => log.alert(format!(
                    "tpm: the registry cache holds EK {}, but the chip and its certificate hold {} -- the cache was edited",
                    fp(r),
                    fp(c)
                )),
                (false, true) => log.warn(format!(
                    "tpm: the chip answers EK {}, while the registry cache and the certificate hold {} -- a TPM reset Windows has not provisioned yet, or the chip's answer is being intercepted",
                    fp(c),
                    fp(r)
                )),
                (true, true) => log.warn(format!(
                    "tpm: the chip answers EK {}, the registry cache holds {}, and a certificate is cached for each -- a TPM reset with the old certificate left behind and the cache not yet refreshed",
                    fp(c),
                    fp(r)
                )),
                (false, false) => log.warn(format!(
                    "tpm: the chip answers EK {}, the registry cache holds {}, and no cached certificate matches either -- a TPM reset since Windows provisioned it, or both were rewritten",
                    fp(c),
                    fp(r)
                )),
            }
            return;
        }
    }

    // The views that could be read agree; now the certificate.
    if let Ok(k) = chip.as_ref().or(cache.as_ref()) {
        let views = usize::from(chip.is_ok()) + usize::from(cache.is_ok());
        if certs.is_empty() {
            log.info(format!(
                "tpm: EK {} read from {views} view(s); no RSA EK certificate cached to compare it with",
                fp(k)
            ));
        } else if certified(k) {
            log.info(format!(
                "tpm: EK {} agrees across {} view(s), and its manufacturer certificate matches",
                fp(k),
                views + 1
            ));
        } else if views == 2 {
            log.warn(format!(
                "tpm: chip and registry cache agree on EK {}, but none of the {} cached certificate(s) is for it -- a stale certificate after a TPM reset, or an edited store",
                fp(k),
                certs.len()
            ));
        } else {
            log.info(format!(
                "tpm: none of the {} cached certificate(s) is for EK {}, read from one view only",
                certs.len(),
                fp(k)
            ));
        }
    }
}

// ---- monitors --------------------------------------------------------

fn check_monitors(log: &mut Log) {
    #[allow(unused_mut)]
    let mut found = match monitors::scan() {
        Ok(m) => m,
        Err(e) => {
            log.warn(format!(
                "monitors: WMI could not list them, nothing was checked: {e}"
            ));
            return;
        }
    };
    #[cfg(feature = "spoof-sim")]
    if let Some(m) = found.first_mut() {
        sim::edid_serial(&mut m.wmi.serial);
    }
    let (mut agree, mut disagree, mut unchecked) = (0, 0, 0);
    for m in &found {
        let what = format!("monitor {}", m.instance);
        let reg = match &m.registry {
            Ok(r) => r,
            Err(e) => {
                unchecked += 1;
                log.debug(format!("  {what}: NOT compared: {e}"));
                continue;
            }
        };
        let w = &m.wmi;
        let mut diffs = Vec::new();
        if reg.manufacturer != w.manufacturer {
            diffs.push(format!(
                "manufacturer \"{}\" vs \"{}\"",
                reg.manufacturer, w.manufacturer
            ));
        }
        if !reg.product.eq_ignore_ascii_case(&w.product) {
            diffs.push(format!("product \"{}\" vs \"{}\"", reg.product, w.product));
        }
        if reg.serial != w.serial {
            diffs.push(format!(
                "serial {} vs {} ({})",
                mask(&reg.serial),
                mask(&w.serial),
                first_diff(&reg.serial, &w.serial)
            ));
        }
        if diffs.is_empty() {
            agree += 1;
            log.debug(format!(
                "  {what}: {} {} serial {}, registry EDID and WMI agree",
                reg.manufacturer,
                reg.product,
                mask(&reg.serial)
            ));
        } else {
            disagree += 1;
            log.alert(format!(
                "{what}: the registry EDID and WMI disagree -- {}",
                diffs.join("; ")
            ));
        }
    }
    log.info(format!(
        "monitors: {} connected, {agree} agree between registry EDID and WMI, {disagree} disagree, {unchecked} not compared",
        found.len()
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders() {
        for v in [
            "",
            "Default string",
            "To Be Filled By O.E.M.",
            "00000000",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "03000200-0400-0500-0006-000700080009",
        ] {
            assert!(placeholder(v), "{v:?}");
        }
        for v in ["S4EWNX0R123456", "4C4C4544-0042-3510-8051-B4C04F4E4D32"] {
            assert!(!placeholder(v), "{v:?}");
        }
    }

    #[test]
    fn masking_hides_the_middle() {
        assert_eq!(mask("S4EWNX0R123456"), "S4**********56 (14 chars)");
        assert_eq!(mask("ABC"), "***");
        assert_eq!(
            // RFC 7042 documentation range.
            mask_mac(&[0x00, 0x00, 0x5E, 0x00, 0x53, 0x01]),
            "00-00-5E-**-**-01"
        );
    }

    #[test]
    fn first_difference() {
        assert_eq!(
            first_diff("ABCD", "ABXD"),
            "first difference at character 3"
        );
    }
}
