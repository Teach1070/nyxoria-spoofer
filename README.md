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
