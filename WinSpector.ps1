<#
.SYNOPSIS
Write a local Windows audit report to a new file.
.DESCRIPTION
Requires an elevated Windows session. Progress goes to the console.
A file ending in .partial is unfinished. Check the final outcome even when
the report was saved successfully.
.PARAMETER OutputFilename
New report in an existing, private local directory. Never overwritten.
.PARAMETER ExcludeDirectories
Additional absolute local subtrees to omit from both filesystem sections.
.PARAMETER ScanDirectories
Explicit local folders approved for inspection. Drive roots are rejected.
.PARAMETER DirectoryDepth
Number of levels to descend below each root. Zero lists immediate children.
.PARAMETER Sections
Requested sections. Disabled sections are reported as SKIPPED.
.EXAMPLE
.\WinSpector.ps1 -Sections InstalledSoftware -OutputFilename '.\safety-check.txt'
Writes a SKIPPED result without querying Windows Installer.
#>

#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$OutputFilename = '.\WinSpector.txt',
    [string[]]$ExcludeDirectories = @(),
    [string[]]$ScanDirectories = @(),
    [ValidateRange(0, 32)]
    [int]$DirectoryDepth = 3,
    [ValidateNotNullOrEmpty()]
    [ValidateSet('Firewall','InstalledSoftware','ScheduledTasks','Services',
                 'FilePermissions','DirectoryListing','SAMPermissions','Network')]
    [string[]]$Sections = @('Firewall','Services','Network')
)

$ErrorActionPreference = 'Stop'

function ConvertTo-ScopePath([string]$Path) {
    # Reject provider paths, shares, drive-relative paths and ambiguous aliases.
    $Path = $Path.Replace('/', '\')
    if ($Path -notmatch '^[a-z]:\\' -or $Path.Substring(3) -match '[<>:"|?*~\x00-\x1f]') {
        throw "Expected an absolute local path: $Path"
    }
    $pathText = $Path.TrimEnd('\')
    if ($pathText.Length -eq 2) { throw 'Drive roots are not permitted.' }
    foreach ($part in $pathText.Substring(3).Split('\')) {
        if (!$part -or $part -match '[. ]$' -or
            $part -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)') {
            throw "Ambiguous or reserved path: $Path"
        }
    }
    return $pathText
}

function Test-Excluded([string]$Path, [string[]]$Exclusions) {
    foreach ($excluded in $Exclusions) {
        if ($Path.Equals($excluded, [StringComparison]::OrdinalIgnoreCase) -or
            $Path.StartsWith("$excluded\", [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Assert-LocalFolder([string]$Path) {
    $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path))
    if ($volume.DriveType -ne [IO.DriveType]::Fixed) { throw 'A fixed local volume is required.' }
    $current = $volume.Name
    foreach ($part in $Path.Substring(3).Split('\')) {
        if (!$part) { continue }
        $current = [IO.Path]::Combine($current, $part)
        $attributes = [IO.File]::GetAttributes($current)
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -or
            !($attributes -band [IO.FileAttributes]::Directory)) {
            throw "Not an ordinary local folder: $current"
        }
    }
}

function Write-ReportLine([string]$Text) {
    # A write failure must abort the run, even inside a section's catch block.
    try {
        $writer.WriteLine($Text)
    } catch {
        $run.WriteFailed = $true
        throw
    }
}

function Write-Problem([string]$Reason) {
    $run.Errors++
    Write-ReportLine ("ERROR: " + ($Reason -replace '[\r\n]+', ' '))
}

function Write-Fields([System.Collections.IDictionary]$Fields) {
    foreach ($entry in $Fields.GetEnumerator()) {
        Write-ReportLine ('{0}: {1}' -f $entry.Key, ([string]$entry.Value -replace '[\r\n]+', ' '))
    }
    Write-ReportLine ''
    $run.Records++
}

function Enumerate-Firewall {
    # The rule object alone does not establish protocol or address constraints.
    Write-ReportLine 'Coverage: rule metadata only. Protocol and addresses are unavailable.'
    foreach ($rule in (Get-NetFirewallRule | Sort-Object DisplayName)) {
        Write-Fields ([ordered]@{
            Name      = $rule.DisplayName
            Enabled   = $rule.Enabled
            Direction = $rule.Direction
            Action    = $rule.Action
        })
    }
}

function Enumerate-Services {
    foreach ($service in (Get-Service | Sort-Object Name)) {
        $cimService = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($service.Name)'"
        if (!$cimService) { Write-Problem "Missing service details for $($service.Name)" }
        Write-Fields ([ordered]@{
            Name      = $service.Name
            Status    = $service.Status
            StartType = $cimService.StartMode
            LogOnAs   = $cimService.StartName
        })
    }
}

function Write-DirectoryItems([string]$Path, [int]$Level, [string]$Section) {
    try {
        $items = Get-ChildItem -LiteralPath $Path -ErrorAction Stop
    } catch {
        Write-Problem $_.Exception.Message
        return
    }
    foreach ($item in $items) {
        $child = $item.FullName
        if ((Test-Excluded $child $exclusions) -or
            ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            !$child.StartsWith("$Path\", [StringComparison]::OrdinalIgnoreCase)) {
            $run.Omitted++
            continue
        }
        if ($Section -eq 'FilePermissions') {
            try {
                $acl = Get-Acl -LiteralPath $child -ErrorAction Stop
            } catch {
                Write-Problem $_.Exception.Message
                continue
            }
            Write-ReportLine ("{0}: {1}" -f $child, ($acl.Access | Out-String))
        } else {
            Write-ReportLine (('  ' * $Level) + $item.Name)
        }
        $run.Records++
        if ($item.PSIsContainer -and $Level -lt $DirectoryDepth) {
            Write-DirectoryItems $child ($Level + 1) $Section
        }
    }
}

function Enumerate-SAMPermissions {
    if ($env:SystemRoot -ne 'C:\Windows' -or
        ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess)) {
        throw 'Unsupported Windows path or redirected process. SAM permissions unavailable.'
    }
    $acl = Get-Acl -LiteralPath 'C:\Windows\System32\config\SAM' -ErrorAction Stop
    Write-ReportLine ($acl.Access | Out-String)
    $run.Records++
}

function Enumerate-NetworkInfo {
    $arpTable = arp -a | Out-String
    if ($LASTEXITCODE -ne 0) { throw "arp failed with exit code $LASTEXITCODE" }
    $netstatOutput = netstat -an | Out-String
    if ($LASTEXITCODE -ne 0) { throw "netstat failed with exit code $LASTEXITCODE" }
    $dnsInfo = Get-DnsClientServerAddress | Format-Table | Out-String
    $ipConfig = Get-NetIPConfiguration | Format-Table | Out-String
    Write-ReportLine "ARP Table:`n$arpTable"
    Write-ReportLine "Netstat Output:`n$netstatOutput"
    Write-ReportLine "DNS Server Addresses:`n$dnsInfo"
    Write-ReportLine "IP Configuration:`n$ipConfig"
    $run.Records += 4
}

function Invoke-Section([string]$Section) {
    $before = $run.Clone()
    $skip = $null
    Write-Host "Starting $Section"
    Write-ReportLine "`n[$Section]"
    try {
        switch ($Section) {
            'InstalledSoftware' { $skip = 'Disabled to avoid Windows Installer consistency checks and repairs.' }
            'ScheduledTasks'    { $skip = 'Disabled. Task action reporting is unreliable.' }
            'Firewall'          { Enumerate-Firewall }
            'Services'          { Enumerate-Services }
            'Network'           { Enumerate-NetworkInfo }
            'SAMPermissions'    { Enumerate-SAMPermissions }
            { $_ -in 'FilePermissions','DirectoryListing' } {
                foreach ($folder in $roots) {
                    Write-ReportLine "Root: $folder"
                    Write-DirectoryItems $folder 0 $Section
                }
            }
            default { throw 'Unknown section.' }
        }
    } catch {
        if ($run.WriteFailed) { throw }
        Write-Problem $_.Exception.Message
    }
    $records = $run.Records - $before.Records
    $errorsSeen = $run.Errors - $before.Errors
    $omitted = $run.Omitted - $before.Omitted
    $status = 'SUCCESS'
    if ($skip) {
        $status = 'SKIPPED'
        Write-ReportLine $skip
    } elseif ($errorsSeen -gt 0) {
        $status = if ($records) { 'PARTIAL' } else { 'FAILED' }
    }
    Write-ReportLine "Section: $Section | $status | records=$records errors=$errorsSeen omitted=$omitted"
    Write-Host "$Section $status"
    return $status
}

function New-AuditReport([string]$Destination) {
    if ($Destination -match '\.partial$') { throw 'The .partial suffix is reserved for unfinished reports.' }
    $partial = "$Destination.partial"
    if ([IO.File]::Exists($Destination) -or [IO.Directory]::Exists($Destination)) {
        throw "Destination already exists: $Destination"
    }
    $run = @{ Errors = 0; Records = 0; Omitted = 0; WriteFailed = $false }
    $stream = [IO.File]::Open($partial, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $writer = $null
    try {
        $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
        Write-ReportLine 'WinSpector 0.2.0 | report version 1'
        Write-ReportLine "Assessment ID: $([guid]::NewGuid())"
        Write-ReportLine "Start UTC: $([datetime]::UtcNow.ToString('o'))"
        Write-ReportLine "Requested sections: $($Sections -join ', ')"
        if ($roots.Count) {
            Write-ReportLine "Roots: $($roots -join '; ')"
            Write-ReportLine "Excluded subtrees: $($exclusions -join '; ')"
            Write-ReportLine "Depth: $DirectoryDepth | Reparse points skipped"
        }
        $writer.Flush()
        [string[]]$outcomes = foreach ($section in $Sections) {
            Invoke-Section $section
            $writer.Flush()
        }
        $result = 'SUCCESS'
        $code = 0
        if ($outcomes -ne 'SUCCESS') {
            $result = if ($outcomes -contains 'SUCCESS' -or $outcomes -contains 'PARTIAL') { 'PARTIAL' }
                      elseif ($outcomes -contains 'FAILED') { 'FAILED' }
                      else { 'SKIPPED' }
            $code = if ($result -eq 'FAILED') { 1 } else { 2 }
        }
        Write-ReportLine "`nEnd UTC: $([datetime]::UtcNow.ToString('o'))"
        Write-ReportLine "Errors: $($run.Errors) | Omitted entries: $($run.Omitted)"
        Write-ReportLine "Final outcome: $result"
    } finally {
        if ($writer) { $writer.Dispose() } else { $stream.Dispose() }
    }
    $digest = (Get-FileHash -LiteralPath $partial -Algorithm SHA256 -ErrorAction Stop).Hash
    [IO.File]::Move($partial, $Destination)
    Write-Host "$result | Report: $Destination"
    Write-Host "SHA256: $digest"
    return $code
}

function Get-ValidatedScope {
    if (@($Sections | Sort-Object -Unique).Count -ne $Sections.Count) {
        throw 'Repeated sections are not permitted.'
    }
    $roots = @()
    $exclusions = @()
    if ($Sections -contains 'FilePermissions' -or $Sections -contains 'DirectoryListing') {
        if (!$ScanDirectories.Count) { throw 'Filesystem sections require explicit -ScanDirectories.' }
        $exclusions = @(foreach ($path in (@('C:\Windows','C:\Program Files') + $ExcludeDirectories)) {
            ConvertTo-ScopePath $path
        })
        foreach ($path in $ScanDirectories) {
            $folder = ConvertTo-ScopePath $path
            if (Test-Excluded $folder $exclusions) { throw "Excluded scan root: $folder" }
            if (Test-Excluded $folder $roots) { throw 'Scan roots overlap.' }
            foreach ($previous in $roots) {
                if (Test-Excluded $previous @($folder)) { throw 'Scan roots overlap.' }
            }
            $roots += $folder
        }
    } elseif ($ScanDirectories.Count -or $ExcludeDirectories.Count) {
        throw 'Directory scope was supplied without a directory-based section.'
    }
    return @{ Roots = $roots; Exclusions = $exclusions }
}

function Invoke-WinSpector {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows is required.' }
    $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (!$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'An elevated Windows session is required.'
    }
    $scope = Get-ValidatedScope
    $roots = $scope.Roots
    $exclusions = $scope.Exclusions
    foreach ($folder in $roots) { Assert-LocalFolder $folder }
    if ($OutputFilename -match '^(?:[\\/]|[a-z]:(?![\\/]))' -or $OutputFilename -match '[\\/]$') {
        throw 'Specify a local file using a relative or drive-qualified path.'
    }
    $target = if ([IO.Path]::IsPathRooted($OutputFilename)) {
        $OutputFilename
    } else {
        [IO.Path]::Combine($PWD.ProviderPath, $OutputFilename)
    }
    $target = ConvertTo-ScopePath ([IO.Path]::GetFullPath($target))
    if (Test-Excluded $target ($roots + $exclusions)) { throw 'Keep the report outside scan roots and exclusions.' }
    Assert-LocalFolder ([IO.Path]::GetDirectoryName($target))
    return New-AuditReport $target
}

try {
    $exitCode = Invoke-WinSpector
    exit $exitCode
} catch {
    [Console]::Error.WriteLine("WinSpector: $($_.Exception.Message)")
    exit 1
}
