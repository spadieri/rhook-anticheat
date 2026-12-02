// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Each connected monitor's identity, read two ways.
//!
//! A monitor describes itself in its EDID: manufacturer, product code and
//! a serial number, either as a 32-bit number or as a text descriptor.
//! Ban systems use it because it outlives a reinstall and most spoofers
//! forget it. Windows exposes it through:
//!
//! - **The registry** -- the raw EDID block the monitor driver stored
//!   under `Enum\DISPLAY\<model>\<instance>\Device Parameters\EDID`.
//! - **WMI** -- `root\WMI:WmiMonitorID`, served by the monitor class
//!   driver, with the same fields already decoded.
//!
//! For the monitors WMI reports as connected, both are compared.
//! `WmiMonitorID.SerialNumberID` is the text descriptor when the EDID has
//! one, padding included, and otherwise the 32-bit serial in decimal; the
//! comparison follows the same rule, and decodes both sides' text the same
//! way (see `text_field`).
//!
//! Both views come from the one EDID read the monitor driver makes, so
//! this catches an edit to the registry copy or to WMI's answer, not a
//! spoofer that changes the EDID below the monitor driver (in the GPU
//! driver, or in the monitor's own EEPROM).

use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_BINARY, RegGetValueW};
use windows::core::{HSTRING, w};

use super::wmi;

/// The EDID base block.
const EDID_LEN: usize = 128;
const EDID_HEADER: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
/// Display descriptor tag for the serial number text.
const TAG_SERIAL: u8 = 0xFF;

/// The identity fields of one EDID, decoded the way `WmiMonitorID` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Three letters, e.g. `ABC`.
    pub manufacturer: String,
    /// Four hex digits, e.g. `1234`.
    pub product: String,
    /// The text descriptor if there is one, else the numeric serial in
    /// decimal.
    pub serial: String,
}

/// An EDID text field as both views should show it: bytes as Latin-1 (how
/// WMI widens them), cut at the first line feed or NUL (the standard
/// terminator, and the padding cheap panels use instead), spaces trimmed.
pub fn text_field(chars: impl IntoIterator<Item = char>) -> String {
    let s: String = chars
        .into_iter()
        .take_while(|&c| c != '\n' && c != '\0')
        .collect();
    s.trim().to_string()
}

/// Decode the identity fields of an EDID base block.
pub fn decode(e: &[u8]) -> Option<Identity> {
    if e.len() < EDID_LEN || e[..8] != EDID_HEADER {
        return None;
    }
    let id = u16::from_be_bytes([e[8], e[9]]);
    let letter = |shift: u16| char::from(b'@' + ((id >> shift) & 0x1F) as u8);
    let manufacturer: String = [letter(10), letter(5), letter(0)].into_iter().collect();
    let product = format!("{:04X}", u16::from_le_bytes([e[10], e[11]]));

    let text = [54usize, 72, 90, 108].into_iter().find_map(|o| {
        let d = &e[o..o + 18];
        (d[0] == 0 && d[1] == 0 && d[3] == TAG_SERIAL)
            .then(|| text_field(d[5..18].iter().map(|&b| char::from(b))))
    });
    let serial =
        text.unwrap_or_else(|| u32::from_le_bytes([e[12], e[13], e[14], e[15]]).to_string());
    Some(Identity {
        manufacturer,
        product,
        serial,
    })
}

/// One connected monitor, as WMI and the registry describe it.
pub struct Monitor {
    /// PnP instance, e.g. `DISPLAY\ABC1234\5&...&UID0`.
    pub instance: String,
    pub wmi: Identity,
    /// `Err` carries why the registry EDID could not be used.
    pub registry: Result<Identity, String>,
}

fn registry_edid(instance: &str) -> Result<Vec<u8>, String> {
    let subkey = HSTRING::from(format!(
        r"SYSTEM\CurrentControlSet\Enum\{instance}\Device Parameters"
    ));
    let mut buf = vec![0u8; 1024];
    let mut size = buf.len() as u32;
    // SAFETY: the buffer and its size travel together.
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &subkey,
            w!("EDID"),
            RRF_RT_REG_BINARY,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if rc.is_err() {
        return Err(format!(
            "no EDID in the registry: {}",
            rc.to_hresult().message()
        ));
    }
    buf.truncate(size as usize);
    Ok(buf)
}

pub fn scan() -> Result<Vec<Monitor>, String> {
    let rows = wmi::query(
        r"ROOT\WMI",
        "SELECT InstanceName, ManufacturerName, ProductCodeID, SerialNumberID FROM WmiMonitorID WHERE Active = TRUE",
        |obj| {
            Ok((
                wmi::get_string(obj, w!("InstanceName")).unwrap_or_default(),
                Identity {
                    manufacturer: wmi::get_char_array(obj, w!("ManufacturerName"))
                        .unwrap_or_default(),
                    product: wmi::get_char_array(obj, w!("ProductCodeID")).unwrap_or_default(),
                    serial: text_field(
                        wmi::get_char_array(obj, w!("SerialNumberID"))
                            .unwrap_or_default()
                            .chars(),
                    ),
                },
            ))
        },
    )?;

    Ok(rows
        .into_iter()
        .map(|(name, wmi)| {
            // WMI appends the monitor's index to the PnP instance: "_0".
            let instance = match name.rsplit_once('_') {
                Some((head, tail)) if tail.chars().all(|c| c.is_ascii_digit()) => head.to_string(),
                _ => name.clone(),
            };
            let registry = registry_edid(&instance).and_then(|e| {
                decode(&e).ok_or_else(|| "the registry EDID is not a valid base block".to_string())
            });
            Monitor {
                instance,
                wmi,
                registry,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A base block for manufacturer "ABC", product 0x1234, numeric
    /// serial 0x01020304, with the descriptors left empty.
    fn block() -> Vec<u8> {
        let mut e = vec![0u8; EDID_LEN];
        e[..8].copy_from_slice(&EDID_HEADER);
        // A=1, B=2, C=3 -> 0b0_00001_00010_00011
        let id: u16 = (1 << 10) | (2 << 5) | 3;
        e[8..10].copy_from_slice(&id.to_be_bytes());
        e[10..12].copy_from_slice(&0x1234u16.to_le_bytes());
        e[12..16].copy_from_slice(&0x0102_0304u32.to_le_bytes());
        // Descriptors flagged as dummy (tag 0x10) so none is a serial.
        for o in [54, 72, 90, 108] {
            e[o + 3] = 0x10;
        }
        e
    }

    #[test]
    fn numeric_serial_when_no_descriptor() {
        let id = decode(&block()).unwrap();
        assert_eq!(id.manufacturer, "ABC");
        assert_eq!(id.product, "1234");
        assert_eq!(id.serial, 0x0102_0304u32.to_string());
    }

    #[test]
    fn text_descriptor_wins_and_is_trimmed() {
        let mut e = block();
        e[72 + 3] = TAG_SERIAL;
        e[72 + 5..72 + 18].copy_from_slice(b"ABC123\n      ");
        assert_eq!(decode(&e).unwrap().serial, "ABC123");
    }

    #[test]
    fn nul_padding_and_latin1_match_the_wmi_side() {
        let mut e = block();
        e[72 + 3] = TAG_SERIAL;
        // NUL-padded instead of LF-terminated, with a byte above 0x7F.
        e[72 + 5..72 + 18].copy_from_slice(b"AB\xC9123\0\0\0\0\0\0\0");
        let registry = decode(&e).unwrap().serial;
        // WMI hands each byte out as one wide character, NULs dropped.
        let wmi = text_field("AB\u{C9}123".chars());
        assert_eq!(registry, "AB\u{C9}123");
        assert_eq!(registry, wmi);
    }

    #[test]
    fn rejects_non_edid() {
        assert_eq!(decode(&[0u8; 128]), None);
        assert_eq!(decode(&[0u8; 10]), None);
    }
}
