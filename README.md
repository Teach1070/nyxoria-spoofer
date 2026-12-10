# Nyxoria Spoofer — fork with three hard-won fixes

Kernel + usermode HWID spoofer for **ROB RUN** (EasyAntiCheat EOS). This fork adds
three contributions that close gaps the original left open, all derived from a
full EAC teardown (`resources/ROB_RUN_MASTER_PLAN.md`).

## Contributions in this fork

1. **MAC verify reads the real permanent address** (`src/spoof_verify.hpp`)
   The post-apply verifier used to trust the registry `NetworkAddress` value,
   which only moves `OID_802_3_CURRENT_ADDRESS`. It now reads the *permanent*
   address straight from the NDIS miniport via `IOCTL_NDIS_QUERY_GLOBAL_STATS`
   (`OID_802_3_PERMANENT_ADDRESS`) and flags the permanent/current split instead
   of calling a registry-only override a pass.

2. **Full TPM registry sync** (`vendor/fav/usermode/tpm.cpp`)
   Writes the synthetic AIK / SRK / EK public keys, the owner auth strings and the
   per-device TPM id (`WindowsAIKPub`, `SRKPub`, `EKPub`, `OwnerAuth*`,
   `TpmUniqueId`) so no cached pre-spoof TPM value survives. The original only
   *cleared* the quote/EK/AIK keys; the anti-cheat still read the stale registry.

3. **WAT / SusClientId / ComputerHardwareId rotation** (`vendor/fav/usermode/winid.cpp`)
   Rotates the activation and telemetry ids (`Windows Update\SusClientId`,
   `SystemInformation\ComputerHardwareId`,
   `Windows Activation Technologies\...\Store\MachineId`) alongside the existing
   SQM `MachineId` + install stamps.

## Credits

- The original **Nyxoria Spoofer** release on UnknownCheats.
- **@NotKyFu** (`H4x0!2`) — the EAC breakdowns the whole plan is built on.
- **@xSquad** — the ROB RUN ban explanation.
- **@JellyCruser** — project partner on the original release.

## What EAC reads — the 15 attack surfaces

Every identifier the EAC stack (`blob1.sys` / `blob2.exe` / `blob3.dll`) reads, and whether usermode can touch it:

| # | Surface | How EAC reads it | Usermode? |
|---|---|---|---|
| 1 | Raw SMBIOS (board/system/chassis/RAM serials, UUID) | `ZwQuerySystemInformation(SystemFirmwareTableInformation)` + the RSMB table | ❌ kernel |
| 2 | Disk / NVMe serial | `IOCTL_STORAGE_QUERY_PROPERTY` — 4 paths: property, SMART, ATA pass-through, SCSI miniport | filter |
| 3 | PCIe vendor/device IDs (GPU/NIC/NVMe/DMA) | raw PCIe ECAM walk, ACPI `MCFG` | ❌ |
| 4 | NIC permanent MAC | `OID_802_3_PERMANENT_ADDRESS` (miniport) | kernel (NDIS) |
| 5 | CPU identity + MSRs | 20 CPUID + 6 RDMSR + a Ring-0 bytecode interpreter | ❌ |
| 6 | TPM 2.0 EK certificate | `Tbsi_GetDeviceInfo` → `TpmRetrieveEkCertificate` | ❌ |
| 7 | EAC's own TPM attestation key | `AttestationKey` + `PlatformQuoteKeys\EacQuoteKey` (handle `0x810EAC00`) | ✅ evict via TBS |
| 8 | Boot GUID | `SystemBootEnvironmentInformation` | kernel / BCD |
| 9 | Measured Boot log + UEFI device paths | TCG log (Spec ID Event03), Type 1/3/4 device paths | ❌ |
| 10 | Registry fingerprint | WAT `MachineId`, `SusClientId`, `SQMClient\MachineId`, `ComputerHardwareId`, `InstallDate`, `ProductId`, `HARDWARE\DEVICEMAP\Scsi`, `HARDWARE\DESCRIPTION\System\BIOS`, NVIDIA `ClientUUID` | ✅ |
| 11 | mssmbios mirror | `HKLM\...\Services\mssmbios\Data\SMBiosData` | ✅ |
| 12 | Kernel pool tags | 45-tag ASCII table matched against `SystemBigPoolInformation` | ❌ kernel |
| 13 | Kernel hooks / patches | 3.3 KB x86-64 length disassembler (inline detours) | — |
| 14 | OS / install state | `CurrentVersion\UBR`, `ProductsInstalled`, test signing, DSE, Driver Verifier, kernel debug, DTrace | ✅ |
| 15 | Trace class | Prefetch, AmCache/ShimCache, BAM, USN journal ID, file times, shadow copies, setupapi logs, event logs, `MachineGuid.txt` | ✅ |

**The two silicon walls (unspoofable in software):** #6 the TPM EK certificate and #9 the Measured Boot log — both burned into the firmware/CPU at manufacture. No spoofer changes them, which is why TPM-gated "veteran" servers are low-confidence.

**Detection vectors EAC uses against spoofers:**

- **split-brain** — the same fact read through multiple sources that disagree (raw SMBIOS vs `mssmbios` vs WMI vs registry; disk serial across 4 paths)
- **kernel forensics** — pool tags, stack walking (unbacked RIP), memory forensics (`MEM_PRIVATE`, no `MemoryMappedFilenameInformation`), PE forensics, double-read consistency
- **TPM** — EK certificate, attestation, quote
- **measured boot** — TCG log, PCRs
- **host checks** — VMs, kernel debug, disabled DSE, Driver Verifier, DTrace, missing Secure Boot/IOMMU
- **behavioral** — telemetry that lands days after the session

## Roadmap

Planned additions, in rough priority order:

- **Full build on VS 2026** — the repo currently targets VS 2022; port `build.bat` to the v180 toolset.
- **Touch TPM runtime test** — enable the TPM in the BIOS and verify the registry sync (`WindowsAIKPub`, `SRKPub`, `OwnerAuth*`, `TpmUniqueId`).
- **Veteran (TPM-gated) servers** — test the restricted tier; expected low confidence because the EK certificate is silicon-rooted.
- **Pool tag hygiene** — replace the non-Windows `'FgtS'` tag with a Windows-plausible one.
- **Randomized device/service names** — randomize `StorFilterCtl` / the kernel service on each load.
- **Staged drift** — a persistent profile + change journal so the machine holds one identity and rotates at most 1–2 components per session.
- **Boot GUID** — regenerate the BCD boot entry (low priority, high coherence risk).
- **GPU coherence audit** — confirm the PCIe-reported GPU model matches the spoofed SMBIOS / EDID / registry.

## Usage

Run in an elevated command prompt, with **Core Isolation (Memory Integrity)** and
the **Microsoft Vulnerable Driver Blocklist** disabled, and with **TPM + Secure
Boot turned off** in the BIOS:

```
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" /v VulnerableDriverBlocklistEnable /t REG_DWORD /d 0 /f
shutdown /r /t 0
```

Then run `NyxoriaSpoofer.exe` as administrator, **Select All Safe**, leave
**Touch TPM** unchecked (the TPM is off), and **Run Full Spoof**. Wait for
`all applicable paths agree`, close the tool, then launch through a VPN on a new
account.
