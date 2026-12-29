# WinSpector

WinSpector writes a local Windows audit report to a new UTF-8 text file.
It prints progress, section outcomes and a SHA-256 checksum to the console.
There is no console-only mode.

## Requirements

Use an authorized, elevated Windows session in a trusted working directory.
The script targets Windows PowerShell 5.1 and PowerShell 7 on Windows.
Windows module availability varies. The offline tests exercise report and
scope logic independently of the Windows providers.

Use an existing, access-controlled local folder for reports. The script
inherits directory permissions. It does not set ACLs, encrypt files or
delete expired evidence. Restrict access to completed and partial files,
and follow the engagement's retention rules. Keep the checksum separately
if you need to check for later changes. It is not a signature.

## Safety check

In an elevated PowerShell session, choose a fresh output name in a private
directory. This example exercises report creation with a read-only registry
collector and does not query Windows Installer.

```powershell
.\WinSpector.ps1 -Sections InstalledSoftware -OutputFilename '.\safety-check.txt'
$LASTEXITCODE
Get-FileHash -LiteralPath '.\safety-check.txt' -Algorithm SHA256
```

Expect exit code **0**, a report ending in `Final outcome: SUCCESS` and a
hash matching the console. A second attempt with the same filename should
return **1** and preserve the original file.

## Scope and limitations

| Section | Default | Coverage |
| --- | --- | --- |
| Firewall | Yes | Rule name, enabled state, direction, action, protocol, ports and local/remote address filters. |
| Services | Yes | Service status, start mode and logon account. Missing details are errors. |
| Network | Yes | Local network command output and DNS/IP summaries. Command failures are reported. |
| FilePermissions | No | Root and eligible child ACLs, including hidden children, below explicitly selected folders. |
| DirectoryListing | No | Eligible child names, including hidden children, grouped by selected root. |
| SAMPermissions | No | SAM file ACL below `%SystemRoot%`, using the native location or the `Sysnative` alias for a 32-bit process on 64-bit Windows. |
| InstalledSoftware | No | Registry uninstall entries for per-machine 64-bit, per-machine 32-bit and current-user installations. It never queries [Windows Installer](https://learn.microsoft.com/en-us/troubleshoot/windows-server/admin-development/windows-installer-reconfigured-all-applications). |
| ScheduledTasks | No | Task path, name, state, author and action executable/arguments/working directory. |

The default selection remains Firewall, Services and Network. A default report
says nothing about the other five sections; request them explicitly.

- `-Sections` accepts the names above. Unknown, repeated and empty selections are rejected.
- `-OutputFilename` defaults to `.\WinSpector.txt`. Its parent must already exist.
  The suffix `.partial` is reserved. A conflicting destination or staging file stops the run.
- `-ScanDirectories` is required for both directory-based sections. Use explicit,
  non-overlapping absolute local folders on fixed drives. Drive roots, shares, wildcard paths,
  parent references, tilde aliases and reparse points in the root path are rejected.
- `-ExcludeDirectories` adds absolute subtrees to the built-in exclusions
  `C:\Windows` and `C:\Program Files`. Exclusions apply to both directory-based
  sections. They do not control the separate SAM check. Keep reports outside
  selected roots and exclusions.
- `-DirectoryDepth` applies to both directory-based sections. The default is 3,
  the range is 0 through 32, and 0 includes only immediate children.
  FilePermissions includes the ACL of each selected root. Both sections include
  hidden entries and skip reparse points. Excluded subtrees and the contents of
  skipped reparse points remain outside coverage. Omission counts refer to
  entries skipped by scope checks, not the size of their subtrees.
- Path checks assume stable, trusted directories. They do not protect against
  concurrent replacement of files or folders. Avoid changing or untrusted trees.
- Reports stream to disk, but individual directory listings and command results
  can still consume memory. ACL and network display tables use a wide output
  width but remain summaries; very long values can still wrap or be shortened.

## Reading a report

A report records its version, a generated assessment ID, UTC start and end
times, requested sections, directory scope when applicable, per-section
counts and final outcome. A zero-record success is distinct from a provider
error. Network records count output blocks.

| Exit code | Meaning |
| --- | --- |
| 0 | Every requested section succeeded within its stated coverage. |
| 1 | Preflight or report failure, or failed collection with no successful or partially successful sections. |
| 2 | Partial results: at least one requested section succeeded or returned partial records, but not all sections succeeded. |

Parameter binding errors can terminate before the script body starts.
Always check both the process result and the report footer. A filename ending
in `.partial` means publication did not finish, even if a footer is present.
The script creates that file exclusively, flushes after each section and
renames it only after closing and hashing it. A finalized report can describe
a failed run. The console reports the checksum only after publication.

## Regression tests

Run from the repository root. No elevation, external modules or live inventory
are required. The suite parses the script, uses synthetic filesystem entries
and writes temporary reports in a fresh test directory.

```powershell
powershell.exe -NoProfile -File .\tests\safety.ps1
pwsh -NoProfile -File .\tests\safety.ps1
```

Run both on Windows before claiming compatibility. The offline suite does
not exercise Windows providers, elevation, actual NTFS junctions or device
redirection. The safety check above separately exercises the Windows entry
point and report publication.
