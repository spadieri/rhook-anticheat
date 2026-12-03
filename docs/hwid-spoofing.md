# HWID spoofing: what the scanner sees, and what actually stops it

A hardware ban is only as strong as the identifiers behind it. This note
lists those identifiers, explains what rhook-anticheat's hardware-identity
stage can and cannot catch, and lays out the defences that work against a
spoofer that does its job properly.

## The identifiers

What a ban system can read on a Windows PC, roughly from cheapest to
hardest to fake:

| Identifier | Where it is read | Compared by the scanner |
| --- | --- | --- |
| Software IDs: `MachineGuid`, Windows product ID and install date, volume serials, the computer name | Registry, file system | No — they change with a reinstall, so a spoofer barely needs to try |
| MAC addresses | IP Helper / NSI, NDIS (current and permanent), the registry `NetworkAddress` override, the kernel's UUID node ID | Yes: IP Helper vs NDIS, current vs permanent, the UUID node ID vs every adapter |
| Router MAC | The ARP table | No — it identifies a home network, not a PC, and has no second path |
| Monitor | EDID in the registry, `WmiMonitorID` | Yes: registry vs WMI — both come from the monitor driver's one EDID read, so this catches edits to either copy, not an EDID changed below the driver |
| GPU | NVIDIA UUID (NVML/NVAPI), PnP instance IDs | No — the DXGI LUID changes at every boot, and there is no second path to the UUID worth trusting |
| Disk serials | Storage descriptor, NVMe/ATA IDENTIFY, SCSI VPD 0x80/0x83, ATA pass-through, SMART | Yes: descriptor vs IDENTIFY vs VPD 0x80 |
| SMBIOS: system UUID; board, chassis and memory serials | `GetSystemFirmwareTable`, WMI | Yes: the firmware-table API vs WMI |
| CPU | SMBIOS ProcessorID, `CPUID` | Yes, but ProcessorID is a model and stepping, not an identity |
| UEFI variables written by the OS or by anti-cheats | `GetFirmwareEnvironmentVariable` (administrator) | No — no second path; their value is persistence, not identity |
| TPM endorsement key | The chip (`TPM2_ReadPublic`), the registry cache, the EK certificate | Yes: all three |

## What a consistency check can and cannot do

The scanner never decides who a machine *is*. It checks that the
different ways of reading the same identifier agree. On an honest machine
they should. The few honest exceptions it knows of are reported as
warnings, not alerts:
- a random Wi-Fi address that is mid-change;
- a UUID node ID taken from an adapter since disabled;
- a TPM reset that Windows has not provisioned yet;
- a CPU signature a hypervisor masks.

Any other disagreement means something answered one path and not another.

That catches the cheap and the careless spoofers. A professional one ships
its own checker that reads every path in the table above and confirms they
all return the new value. Against that, adding more paths raises the cost
but cannot win: if every answer is rewritten consistently, there is
nothing left to disagree. Spoofers that patch the firmware's SMBIOS table
before Windows boots, or that run beneath Windows in a hypervisor, never
disagree with themselves at all.

So the consistency check is a filter, not a wall. What follows is what a
wall is made of.

## Mitigations, strongest first

### 1. Attest the TPM on the server

The endorsement key is created from a seed burned into the TPM at the
factory, and the manufacturer signs a certificate for it. That chain
cannot be faked in software:

1. The client sends the EK certificate (from the TPM's NV storage or the
   Windows cache) and the EK public key.
2. The server verifies the certificate chain up to the TPM manufacturer's
   root CA — AMD, Intel, Infineon, STMicro, Nuvoton and others publish
   theirs — and that the certificate's key is the EK the client sent.
3. The server proves the client holds that key right now: it wraps a
   random secret with `TPM2_MakeCredential` against the EK, and only the
   real TPM can unwrap it with `TPM2_ActivateCredential`.
4. The server keeps a salted hash of the EK, never the EK itself, and bans
   on that.

A spoofer can change every value Windows reports, but it cannot forge a
manufacturer-signed certificate for a key it holds, or unwrap a
credential without the private EK. What the protocol proves is narrower
than "this PC", though:

- **Relay.** It proves that *a* genuine TPM holds the EK, not that the
  TPM is in the machine that plays. On an unprotected client, the
  challenge can be forwarded to another PC's TPM. Binding the
  attestation to a TPM quote of the measured boot (point 2), signed by a
  key the same TPM certifies, closes most of that gap.
- **TPM swapping.** Many desktop boards take a discrete TPM module, and
  a new module is a new, genuinely certified EK for the price of a
  cheap part. Firmware TPMs make that harder but not impossible.

So a new EK on a known account is a strong signal to weigh, not proof
of a new machine. Other things to plan for:

- **Firmware TPMs reset.** An AMD or Intel fTPM can get a new EK after a
  CPU swap, some BIOS updates or a firmware TPM reset. An honest player
  can therefore get a new EK, rarely. Treat a new EK on a known account
  as a signal, not proof.
- **Virtual TPMs.** Hyper-V, VMware and swtpm present TPMs whose
  certificates do not chain to a hardware manufacturer, or that have
  none. Decide whether those are allowed to play at all.
- **TPM-less PCs.** Windows 11 requires a TPM 2.0, Windows 10 does not.
  Players without one need a policy, such as other signals or extra
  verification, not a free pass.
- **Privacy.** The EK is a permanent, unique identifier. Hash it with a
  per-game salt, say so in the privacy policy, and use it only for bans.

### 2. Measure the platform

Almost every serious spoofer and cheat needs kernel code, and loading
unsigned kernel code needs a weakened system. Common setups are:
- test signing on;
- Secure Boot off;
- HVCI off;
- the vulnerable-driver blocklist off, so a signed but vulnerable driver
  can map the real one (BYOVD).

These can be read locally, which the README lists as a next step. They
can be *proven* with measured boot: the TPM's PCRs record what booted, and
Windows' Device Health Attestation, or the game's own server checking a
TPM quote, turns that into something a spoofer cannot edit. Requiring
Secure Boot and HVCI removes most of the toolbox at once. Some of the
major kernel anti-cheats already require Secure Boot and TPM 2.0 on
Windows 11.

### 3. Look for the spoofer, not only for the spoofing

A spoofer leaves traces that are not identifiers:
- a driver or service that is not normally there;
- a known-vulnerable driver loaded;
- hooks on the storage or NDIS dispatch routines;
- the HWID checker tools that come with it.

A user-mode scanner can see some of these, such as the driver list and
the services. A kernel component sees the rest. Either way, finding a
spoofer is itself a reason to flag an account, whether or not anything
disagrees.

### 4. Judge plausibility, not just equality

Spoofed values are often well-formed but implausible:
- a disk serial in another vendor's format for that model;
- a MAC whose OUI does not belong to the adapter's maker;
- an SMBIOS UUID that is a random version-4 UUID, while firmware UUIDs
  usually are not;
- memory serials that do not match the part numbers' vendor;
- every identifier on an account changing at the same moment.

None of these is proof. Together, scored on the server, they separate a
new PC from a spoofed old one well.

### 5. Do not rely on hardware alone

- **Fuzzy matching.** Ban on a weighted match of many identifiers, not on
  an exact match of one. A spoofer then has to change everything,
  consistently, every time.
- **Account cost.** In a free-to-play game a ban costs nothing, which is
  why spoofers sell. Phone verification, account age, payment history and
  play history before ranked or competitive modes all add cost.
- **Ban waves.** Ban in delayed batches, and never say which signal
  fired. A spoofer vendor that sees its customers banned immediately
  learns what to fix. One that sees them banned weeks later, all at once,
  cannot tell what gave them away.
- **The server is the real anti-cheat.** In a fully player-versus-player
  game the server should never trust the client on position, damage,
  inventory or economy. A cheat the server refuses to believe is harmless
  whether or not it was detected.

## Where rhook-anticheat stands

The scanner implements the consistency checks above, user mode only, and
reports which comparisons it could not make (the disk paths need an
administrator). None of mitigations 1–5 is implemented: they need a
server, and most of them need a client that is protected, unlike this one.
The README's *Known limits* and *Next steps* say the same from the
scanner's side.
