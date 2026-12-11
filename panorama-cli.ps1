#requires -Version 5.1
<#
.SYNOPSIS
    Read a CSV and add missing tags to existing Panorama Shared IPv4 addresses.
.DESCRIPTION
    Use UTF-8, comma separated, with no header. Use one tag per address.
    name,ip,IPv4,description,group,tags,tagName
    demo_192.0.2.1,ip,192.0.2.1,description,Test1,tags,malicious

    Columns 4 and 5 are ignored. Existing groups, descriptions and other tags are preserved.
    Checks all targets in candidate config before writing. No commit or push.
    Use a trusted HTTPS management hostname and run the script without dot-sourcing it.
.PARAMETER CsvPath
    File name, relative path from the current PowerShell directory, or absolute path.
    Aliases include -f, -File and -CsvFile. Quote paths that contain spaces.
    If omitted, read address-sample_malicious.csv from the script directory.
.PARAMETER CheckCsv
    Check the file and show the parsed objects locally without contacting Panorama.
.PARAMETER Panorama
    Management hostname without https:// or /api/. Default mode is online preview.
.PARAMETER Username
    Username to prefill in the credential prompt. Defaults to admin.
.PARAMETER Apply
    Add and verify missing Shared tags in candidate configuration.
.EXAMPLE
    .\panorama-cli.ps1 -f '.\address-sample_malicious.csv' -CheckCsv
.EXAMPLE
    .\panorama-cli.ps1 -Panorama panorama.example.com -f '.\address-sample_malicious.csv'
.EXAMPLE
    .\panorama-cli.ps1 -Panorama panorama.example.com -CsvPath 'C:\PAN-Automation\CSV Files\objects.csv' -Apply
#>
[CmdletBinding(DefaultParameterSetName='Online')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='Online',Position=0)]
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9.-]*$')]
    [string]$Panorama,

    [Parameter(ParameterSetName='Online',Position=1)]
    [Parameter(ParameterSetName='Local',Position=0)]
    [Alias('f','File','CsvFile','Csv')]
    [ValidateNotNullOrEmpty()]
    [string]$CsvPath = (Join-Path $PSScriptRoot 'address-sample_malicious.csv'),

    [Parameter(ParameterSetName='Online',Position=2)]
    [string]$Username = 'admin',

    [Parameter(ParameterSetName='Online')]
    [switch]$Apply,

    [Parameter(Mandatory=$true,ParameterSetName='Local')]
    [switch]$CheckCsv
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($CsvPath) -or
    -not (Test-Path -LiteralPath $CsvPath -PathType Leaf)) {
    throw "CSV file not found. Check the path supplied with -f or -CsvPath. Input '$CsvPath'."
}
$csvFileInfo = Get-Item -LiteralPath $CsvPath -Force
if ($csvFileInfo -isnot [System.IO.FileInfo]) { throw "Expected a file on disk. Input '$CsvPath'." }
$CsvPath = $csvFileInfo.FullName
Write-Host "[CSV] $CsvPath"
$columns = 'ObjectName','ObjectType','Value','Description','AddressGroup','Marker','TagName','Extra'
$rows = @(Import-Csv -LiteralPath $CsvPath -Encoding UTF8 -Header $columns)
if ($rows.Count -eq 0) { throw 'The CSV is empty.' }

# Restrict names to a safe subset for XPath. Refuse wrong formats and duplicate targets.
$seen = @{}
$record = 0
$plan = foreach ($row in $rows) {
    $record++
    $name = ([string]$row.ObjectName).Trim()
    $ip = ([string]$row.Value).Trim()
    $tag = ([string]$row.TagName).Trim()
    if ($row.ObjectType -ine 'ip' -or $row.Marker -ine 'tags' -or $row.Extra -or
        $name -notmatch '^[A-Za-z0-9_. -]{1,63}$' -or $tag -notmatch '^[A-Za-z0-9_. -]{1,127}$') {
        throw "Invalid CSV record $record for '$name'. Expected name,ip,IPv4,description,group,tags,tagName without a header."
    }
    $ip = $ip -replace '/32$',''
    $parsed = $null
    if ($ip -notmatch '^[0-9]+(\.[0-9]+){3}$' -or
        -not [System.Net.IPAddress]::TryParse($ip,[ref]$parsed) -or $parsed.ToString() -cne $ip) {
        throw "CSV record $record expected an IPv4 host or /32 for '$name'."
    }
    if ($seen.ContainsKey($name)) { throw "CSV record $record repeats object '$name'. Use one row per address." }
    $seen[$name] = $true
    [pscustomobject]@{ ObjectName=$name; Ip=$ip; TagName=$tag }
}
$plan = @($plan)
Write-Host "[CSV] $($plan.Count) valid rows"
if ($PSCmdlet.ParameterSetName -eq 'Local') {
    $plan | Select-Object ObjectName, Ip, TagName
    return
}
$uri = "https://$Panorama/api/"

function Invoke-PanXml {
    param([hashtable]$Form, [hashtable]$Headers = @{})
    $request = @{
        Uri = $uri
        Method = 'Post'
        ContentType = 'application/x-www-form-urlencoded'
        Body = $Form
        Headers = $Headers
        MaximumRedirection = 0
        TimeoutSec = 45
        ErrorAction = 'Stop'
    }
    try {
        [xml]$doc = Invoke-RestMethod @request
    } catch {
        throw ("Panorama request failed. " + $_.Exception.Message)
    }
    $root = $doc.SelectSingleNode('/response')
    if ($null -eq $root) { throw 'Unexpected response. Check the Panorama API endpoint.' }
    if ($root.GetAttribute('status') -cne 'success') {
        $msg = $doc.SelectSingleNode('/response/msg | /response/result/msg')
        $detail = if ($null -ne $msg) { $msg.InnerText } else { 'No additional message.' }
        throw ("Panorama error {0}. {1}" -f $root.GetAttribute('code'), $detail)
    }
    return ,$doc
}

function Get-SharedEntry {
    param([ValidateSet('tag','address')][string]$Kind, [string]$EntryName)
    $path = "/config/shared/$Kind/entry[@name='$EntryName']"
    $doc = Invoke-PanXml -Form @{ type='config'; action='get'; xpath=$path } -Headers $apiHeaders
    $entries = $doc.SelectNodes('/response/result/entry')
    if ($entries.Count -ne 1 -or $entries[0].GetAttribute('name') -cne $EntryName) {
        throw "Shared $Kind '$EntryName' was not found with this exact spelling in candidate config."
    }
    return ,$entries[0]
}

function Get-AddressTags {
    param($Item)
    $address = Get-SharedEntry -Kind address -EntryName $Item.ObjectName
    $node = $address.SelectSingleNode('./ip-netmask')
    if ($null -eq $node -or ($node.InnerText.Trim() -replace '/32$','') -cne $Item.Ip) {
        throw "IP mismatch for '$($Item.ObjectName)'. Expected $($Item.Ip) or its /32 equivalent."
    }
    foreach ($member in $address.SelectNodes('./tag/member')) { $member.InnerText }
}

$mode = if ($Apply) { 'APPLY' } else { 'PREVIEW' }
Write-Host "[$mode] $Panorama | Shared | $($plan.Count) addresses"
$cred = Get-Credential -UserName $Username -Message "Panorama XML API - $Panorama"
if ($null -eq $cred) { throw 'Authentication cancelled.' }
$apiHeaders = @{}
$attempted = 0
$verified = 0
try {
    $auth = Invoke-PanXml -Form @{
        type = 'keygen'
        user = $cred.UserName
        password = $cred.GetNetworkCredential().Password
    }
    $key = $auth.SelectSingleNode('/response/result/key')
    if ($null -eq $key -or -not $key.InnerText) { throw 'Panorama did not return an API key.' }
    $apiHeaders['X-PAN-KEY'] = $key.InnerText
    $key = $auth = $cred = $null

    $checkedTags = @{}
    $pending = @(foreach ($item in $plan) {
        $name = $item.ObjectName
        $tag = $item.TagName
        if (-not $checkedTags.ContainsKey($tag)) {
            try { $null = Get-SharedEntry -Kind tag -EntryName $tag }
            catch { throw "Check Objects > Tags for Shared tag '$tag'. $($_.Exception.Message)" }
            $checkedTags[$tag] = $tag
        } elseif ($checkedTags[$tag] -cne $tag) {
            throw "Inconsistent tag capitalization for '$tag'."
        }
        $before = @(Get-AddressTags -Item $item)
        if ($before -contains $tag) {
            Write-Host "[SKIP] $name already has '$tag'."
        } else {
            if ($before.Count -ge 64) { throw "Tag limit reached for '$name'." }
            Write-Host "[ADD] $name ($($item.Ip)) + '$tag'"
            $item
        }
    })
    if (-not $Apply) {
        Write-Host "Preview complete. $($pending.Count) additions. No changes made. Use -Apply to write."
        return
    }
    foreach ($item in $pending) {
        $name = $item.ObjectName
        $tag = $item.TagName
        # Recheck immediately before changing this entry. Merge only the missing member.
        $before = @(Get-AddressTags -Item $item)
        if ($before -contains $tag) { Write-Host "[SKIP] $name already has '$tag'."; continue }
        if ($before.Count -ge 64) { throw "Tag limit reached for '$name'." }
        $form = @{
            type = 'config'
            action = 'set'
            xpath = "/config/shared/address/entry[@name='$name']"
            element = "<tag><member>$tag</member></tag>"
        }
        $attempted++
        $null = Invoke-PanXml -Form $form -Headers $apiHeaders
        $after = @(Get-AddressTags -Item $item)
        foreach ($required in ($before + @($tag))) {
            if ($after -cnotcontains $required) { throw "Verification failed for '$name', tag '$required'." }
        }
        $verified++
        Write-Host "[VERIFIED] $name + '$tag'"
    }
    Write-Host "Verified $verified additions in candidate config. No commit or push performed."
} catch {
    if ($attempted -gt 0) {
        Write-Warning "Stopped at '$name'. Attempted $attempted writes and verified $verified. Check candidate config before retrying. No rollback or commit."
    }
    throw
} finally {
    $apiHeaders.Clear()
    $key = $auth = $cred = $null
}
