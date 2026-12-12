#requires -Version 5.1
<#
.SYNOPSIS
    Import IPv4 hosts, tags and static group membership into Panorama Shared.
.DESCRIPTION
    Version 5. Preview by default. Only -Apply writes candidate configuration.
    No automatic commit, push, delete or rollback. Shared scope only.
    Use a trusted management hostname. Run as a script without dot-sourcing.
    UTF-8, no header, one IPv4 host per name. Use an IP or IP/32.
    In a seven-column row, 'description' and 'tags' are field labels:
        demo_1,ip,192.0.2.1,description,Test1,tags,malicious
    This sets Description to Test1. It does not request a group. Existing group
    membership stays intact. A trailing group label can be supplied explicitly:
        demo_1,ip,192.0.2.1,description,Test1,tags,malicious,group,BlockList
    Positional rows still work when column D is another value:
        demo_2,ip,192.0.2.2,"Example, host",BlockList,tags,malicious
    Five-column legacy rows always use description text and group in columns D/E:
        demo_3,ip,192.0.2.3,Example,BlockList
    The normal import fills empty descriptions and repairs the literal word
    'description' on matching labeled rows. Other nonempty values are retained.
    Existing tags and static members are retained. Known conflicts stop preflight.
    Check the preview. A failure may leave partial changes in candidate config.
.PARAMETER Panorama
    Hostname or IPv4 address without https:// or a path.
.PARAMETER CsvPath
    UTF-8 input file. -f, -File, -Csv and -CsvFile are aliases.
    Defaults to address-sample_malicious.csv beside this script.
.PARAMETER DescriptionOnly
    Repair existing Shared addresses with the literal placeholder 'description'.
    Requires a labeled description, an exact name and a matching IP. Already
    correct descriptions are skipped. Other existing descriptions and missing
    addresses stop this mode. No new objects, tag changes or group changes.
.PARAMETER Apply
    Create missing Shared addresses and static groups and add missing values.
    Review the online preview first. Earlier changes can remain on an error.
.PARAMETER CheckCsv
    Validate the CSV locally and display parsed fields without logging in.
.PARAMETER Diagnose
    Inspect candidate and running records, tags and candidate groups. No writes.
.PARAMETER SelfTest
    Run offline checks on synthetic objects. No file, credentials or network.
.EXAMPLE
    .\panorama-cli.ps1 -Panorama panorama.example.com -f '.\address-sample_malicious.csv' -DescriptionOnly
.EXAMPLE
    .\panorama-cli.ps1 -Panorama panorama.example.com -f '.\address-sample_malicious.csv' -DescriptionOnly -Apply
.EXAMPLE
    .\panorama-cli.ps1 -SelfTest
.EXAMPLE
    .\panorama-cli.ps1 -f '.\address-sample_malicious.csv' -CheckCsv
.EXAMPLE
    .\panorama-cli.ps1 -Panorama panorama.example.com -f '.\address-sample_malicious.csv'
.EXAMPLE
    .\panorama-cli.ps1 -Panorama panorama.example.com -f '.\address-sample_malicious.csv' -Apply
.EXAMPLE
    .\panorama-cli.ps1 -Panorama panorama.example.com -f '.\address-sample_malicious.csv' -Diagnose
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

    [Parameter(ParameterSetName='Online')]
    [switch]$Diagnose,

    [Parameter(ParameterSetName='Online')]
    [switch]$DescriptionOnly,

    [Parameter(Mandatory=$true,ParameterSetName='Local')]
    [switch]$CheckCsv,

    [Parameter(Mandatory=$true,ParameterSetName='Test')]
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
$runMode = $PSCmdlet.ParameterSetName
if ($Diagnose -and $Apply) { throw 'Run -Diagnose separately from -Apply.' }
if ($Diagnose -and $DescriptionOnly) { throw 'Run -Diagnose separately from -DescriptionOnly.' }
$columns = 'ObjectName','ObjectType','Value','FieldD','FieldE','Marker','TagName','GroupLabel','GroupValue','Extra'

function ConvertTo-PanRows {
    param([object[]]$Records)
    if (-not $Records -or $Records.Count -eq 0) { throw 'The CSV is empty.' }
    $names = @{}
    $groupNames = @{}
    $tagNames = @{}
    $n = 0
    foreach ($row in $Records) {
        $n++
        $name = ([string]$row.ObjectName).Trim()
        $ip = ([string]$row.Value).Trim() -replace '/32$',''
        $fieldD = ([string]$row.FieldD).Trim()
        $fieldE = ([string]$row.FieldE).Trim()
        $marker = ([string]$row.Marker).Trim()
        $tag = ([string]$row.TagName).Trim()
        $groupLabel = ([string]$row.GroupLabel).Trim()
        $groupValue = ([string]$row.GroupValue).Trim()
        # The second pair (tags,VALUE) distinguishes a labeled row from the 5-field legacy CSV.
        $labeled = ($fieldD -ieq 'description' -and $marker -ieq 'tags')
        if ($labeled) {
            $desc = $fieldE
            $group = $groupValue
            if (-not $desc -or (($groupLabel -or $groupValue) -and
                ($groupLabel -ine 'group' -or -not $groupValue))) {
                throw "CSV record $n requires description,VALUE,tags,TAG and an optional group,GROUP pair."
            }
        } else {
            if ($groupLabel -or $groupValue) { throw "CSV record $n has unexpected trailing fields." }
            $desc = $fieldD
            $group = $fieldE
        }
        if (([string]$row.ObjectType).Trim() -ine 'ip' -or $row.Extra -or
            $name -notmatch '^[A-Za-z0-9_. -]{1,63}$' -or
            ($group -and $group -notmatch '^[A-Za-z0-9_. -]{1,63}$') -or
            (($marker -or $tag) -and ($marker -ine 'tags' -or $tag -notmatch '^[A-Za-z0-9_. -]{1,127}$'))) {
            throw "CSV record $n has invalid fields. Check the headerless CSV examples in Get-Help .\panorama-cli.ps1 -Examples."
        }
        if ($desc.Length -gt 1023 -or $desc -match '[\x00-\x1F\x7F]') {
            throw "CSV record $n requires a single-line description of up to 1023 characters."
        }
        $null = [System.Xml.XmlConvert]::VerifyXmlChars($desc)
        $parsed = $null
        if ($ip -notmatch '^[0-9]+(\.[0-9]+){3}$' -or
            -not [System.Net.IPAddress]::TryParse($ip,[ref]$parsed) -or $parsed.ToString() -cne $ip) {
            throw "CSV record $n expected an IPv4 host or /32 for '$name'."
        }
        if ($names.ContainsKey($name)) { throw "CSV record $n repeats address '$name'." }
        $names[$name] = $true
        if ($group) {
            if ($groupNames.ContainsKey($group) -and $groupNames[$group] -cne $group) {
                throw "Inconsistent spelling of group '$group'."
            }
            $groupNames[$group] = $group
        }
        if ($tag) {
            if ($tagNames.ContainsKey($tag) -and $tagNames[$tag] -cne $tag) {
                throw "Inconsistent spelling of tag '$tag'."
            }
            $tagNames[$tag] = $tag
        }
        [pscustomobject]@{ ObjectName=$name; Ip=$ip; Description=$desc; AddressGroup=$group; TagName=$tag; Labeled=$labeled; RepairOnly=$false }
    }
    foreach ($g in $groupNames.psbase.Keys) {
        if ($names.ContainsKey($g)) { throw "CSV name '$g' is used for both an address and a group." }
    }
}

function ConvertTo-PanXmlText {
    param([string]$Text)
    return [System.Security.SecurityElement]::Escape($Text)
}

function Invoke-PanXml {
    param([hashtable]$Form, [hashtable]$Headers = @{})
    # Test requests always terminate locally. Live writes require an explicit -Apply.
    if ($runMode -eq 'Test') {
        [xml]$doc = Invoke-TestTransport -Form $Form
    } else {
        if ($runMode -ne 'Online') { throw 'Network access disabled in this mode.' }
        if ($Form['type'] -eq 'config' -and $Form['action'] -notin @('get','show')) {
            if (-not $Apply -or $Diagnose) { throw 'Unexpected write request in a read-only mode.' }
            if ($Form['action'] -notin @('set','edit')) { throw 'Unexpected configuration operation.' }
            if ($DescriptionOnly -and $Form['action'] -ne 'edit') { throw 'Only a description edit is allowed.' }
            if ($Form['action'] -eq 'edit' -and
                $Form['xpath'] -cnotmatch "^/config/shared/address/entry\[@name='[A-Za-z0-9_. -]{1,63}'\]/description$") {
                throw 'Refusing to edit outside a Shared address description.'
            }
        }
        $request = @{
            Uri = $uri
            Method = 'Post'
            ContentType = 'application/x-www-form-urlencoded'
            Body = $Form
            Headers = $Headers
            MaximumRedirection = 0
            TimeoutSec = 60
            ErrorAction = 'Stop'
        }
        try { [xml]$doc = Invoke-RestMethod @request }
        catch { throw ("Panorama request failed. " + $_.Exception.Message) }
    }
    $root = $doc.SelectSingleNode('/response')
    if ($null -eq $root) { throw 'Unexpected XML. Check the Panorama management endpoint.' }
    $status = $root.GetAttribute('status')
    $code = $root.GetAttribute('code')
    $message = $doc.SelectSingleNode('/response/msg | /response/result/msg')
    $detail = if ($null -ne $message) { $message.InnerText.Trim() } else { '' }
    $lookup = $Form['type'] -eq 'config' -and $Form['action'] -in @('get','show')
    if ($lookup -and ($code -eq '7' -or
        ($status -eq 'error' -and -not $code -and $detail -match '^No such node\.?$'))) {
        return ,$doc
    }
    if ($status -cne 'success' -or ($code -and $code -notin @('19','20'))) {
        if ($Form['type'] -eq 'keygen') { throw "API login failed (code $code)." }
        throw "Panorama API error $code during $($Form['action']) at $($Form['xpath']). $detail"
    }
    return ,$doc
}

function Read-PanEntry {
    param(
        [ValidateSet('tag','address','address-group')][string]$Kind,
        [string]$EntryName,
        [ValidateSet('get','show')][string]$Action = 'get'
    )
    $path = "/config/shared/$Kind/entry[@name='$EntryName']"
    $doc = Invoke-PanXml -Form @{ type='config'; action=$Action; xpath=$path } -Headers $apiHeaders
    $root = $doc.SelectSingleNode('/response')
    $code = $root.GetAttribute('code')
    $resultNode = $doc.SelectSingleNode('/response/result')
    $state = 'UNEXPECTED'
    $entry = $null
    $shape = 'no-result'
    $count = 0
    if ($code -eq '7' -or $root.GetAttribute('status') -eq 'error') {
        # Only code 7 and the explicit "No such node" error can reach this branch.
        if ($null -ne $doc.SelectSingleNode('/response/result//entry')) {
            throw "Inconsistent not-found response for '$EntryName'."
        }
        $state = 'NO-ENTRY'
    } elseif ($null -ne $resultNode) {
        $select = "./entry | ./$Kind/entry | ./shared/$Kind/entry | ./config/shared/$Kind/entry"
        $nodes = $resultNode.SelectNodes($select)
        $count = $nodes.Count
        $first = $resultNode.SelectSingleNode('./*')
        $shape = if ($null -eq $first) { 'empty' } else { $first.LocalName }
        if ($count -eq 1) {
            $candidate = $nodes.Item(0)
            if ($candidate.GetAttribute('name') -ceq $EntryName) {
                $entry = $candidate
                $state = 'EXACT'
            } else { $state = 'NAME-MISMATCH' }
        } elseif ($count -gt 1) {
            $state = 'MULTIPLE'
        } elseif ($null -eq $first -and [string]::IsNullOrWhiteSpace($resultNode.InnerText) -and
            $resultNode.GetAttribute('count') -in @('','0') -and $resultNode.GetAttribute('total-count') -in @('','0')) {
            $state = 'NO-ENTRY'
        }
    }
    [pscustomobject]@{ State=$state; Entry=$entry; Info="apiCode=$code result=$shape entries=$count" }
}

function Get-CandidateEntry {
    param([string]$Kind,[string]$EntryName)
    $data = Read-PanEntry -Kind $Kind -EntryName $EntryName
    if ($data.State -eq 'NO-ENTRY') { return $null }
    if ($data.State -ne 'EXACT') {
        throw "[$($data.State)] Cannot safely read Shared $Kind '$EntryName'. $($data.Info)"
    }
    return ,($data.Entry)
}

function Get-HostValue {
    param([System.Xml.XmlElement]$Entry)
    $node = $Entry.SelectSingleNode('./ip-netmask')
    if ($null -eq $node) { return '' }
    return ($node.InnerText.Trim() -replace '/32$','')
}

function Show-PanDiagnosis {
    param([object[]]$Targets)
    # Diagnostic runs are read-only. Only print matches for CSV targets, never raw responses.
    $lookForIp = @{}
    $lookForName = @{}
    $seenTag = @{}
    $seenGroup = @{}
    foreach ($target in $Targets) {
        $targetName = $target.ObjectName
        $targetTag = $target.TagName
        if ($targetTag -and -not $seenTag.ContainsKey($targetTag)) {
            try {
                $t = Read-PanEntry -Kind tag -EntryName $targetTag -Action get
                Write-Host "[TAG][$($t.State)] Shared '$targetTag' | $($t.Info)"
                $seenTag[$targetTag] = $true
            } catch {
                Write-Warning "[TAG][ERROR] Shared '$targetTag' | $($_.Exception.Message)"
            }
        }
        $g = $target.AddressGroup
        if ($g) {
            try {
                if (-not $seenGroup.ContainsKey($g)) { $seenGroup[$g] = Read-PanEntry -Kind address-group -EntryName $g }
                $groupRead = $seenGroup[$g]
                if ($groupRead.State -eq 'EXACT') {
                    $isStatic = $null -ne $groupRead.Entry.SelectSingleNode('./static')
                    $isMember = $null -ne $groupRead.Entry.SelectSingleNode("./static/member[text()='$targetName']")
                    Write-Host "[GROUP] '$g' static=$isStatic '$targetName' member=$isMember"
                } else { Write-Host "[GROUP][$($groupRead.State)] '$g'" }
            } catch { Write-Warning "[GROUP][ERROR] '$g' | $($_.Exception.Message)" }
        }
        foreach ($actionName in @('get','show')) {
            $label = if ($actionName -eq 'get') { 'CANDIDATE' } else { 'RUNNING' }
            try {
                $read = Read-PanEntry -Kind address -EntryName $targetName -Action $actionName
                if ($read.State -ne 'EXACT') {
                    Write-Host "[$label][$($read.State)] '$targetName' | $($read.Info)"
                    if ($actionName -eq 'get') {
                        $lookForIp[$target.Ip] = $true
                        $lookForName[$targetName] = $true
                    }
                    continue
                }
                $actual = Get-HostValue -Entry $read.Entry
                if ($actual -cne $target.Ip) {
                    if (-not $actual) { $actual = 'not an ip-netmask object' }
                    Write-Host "[$label][IP-MISMATCH] '$targetName' | expected=$($target.Ip) actual=$actual"
                    if ($actionName -eq 'get') { $lookForIp[$target.Ip] = $true }
                    continue
                }
                $hasTag = $false
                foreach ($m in $read.Entry.SelectNodes('./tag/member')) {
                    if ($m.InnerText -ieq $targetTag) { $hasTag = $true }
                }
                $descNode = $read.Entry.SelectSingleNode('./description')
                $actualDesc = if ($null -ne $descNode) { $descNode.InnerText } else { '' }
                $descStatus = if (-not $target.Description) { 'not-requested' } elseif ($actualDesc -ceq $target.Description) { 'MATCH' } else { 'DIFFERENT' }
                Write-Host "[$label][MATCH] '$targetName' | IP=$actual description=$descStatus tag='$targetTag' present=$hasTag | $($read.Info)"
            } catch {
                Write-Warning "[$label][ERROR] '$targetName' | $($_.Exception.Message)"
            }
        }
    }
    if ($lookForIp.Count -gt 0) {
        # One candidate Shared address collection read, only for unresolved rows during -Diagnose.
        # Do not infer or write a target from an IP match.
        try {
            $listDoc = Invoke-PanXml -Form @{type='config'; action='get'; xpath='/config/shared/address'} -Headers $apiHeaders
            $items = $listDoc.SelectNodes('/response/result/address/entry | /response/result/entry | /response/result/shared/address/entry | /response/result/config/shared/address/entry')
            if ($items.Count -eq 0) {
                Write-Warning '[SHARED-LIST][NO-DATA] No readable entries. Check address visibility and Location in Panorama.'
            } else {
                $foundByIp = @{}
                foreach ($addr in $items) {
                    $otherName = $addr.GetAttribute('name')
                    $otherIp = Get-HostValue -Entry $addr
                    if ($lookForIp.ContainsKey($otherIp)) {
                        Write-Host "[SHARED-LIST][IP-MATCH] IP=$otherIp name='$otherName' | Check column A and Location. No automatic selection."
                        $foundByIp[$otherIp] = $true
                    } elseif ($lookForName.ContainsKey($otherName)) {
                        Write-Host "[SHARED-LIST][NAME-ONLY] name='$otherName' ip-netmask='$otherIp' | Check columns A and C."
                    }
                }
                foreach ($missingIp in $lookForIp.psbase.Keys) {
                    if (-not $foundByIp.ContainsKey($missingIp)) {
                        Write-Host "[SHARED-LIST][NO-IP-MATCH] IP=$missingIp | Check Device Group, Panorama host and object type."
                    }
                }
            }
        } catch {
            Write-Warning "[SHARED-LIST][ERROR] $($_.Exception.Message)"
        }
    }
    Write-Host 'Read-only diagnosis complete. No configuration writes, commit or push.'
}

# Add objects and members with set. Replace only a known placeholder via the description leaf.
function Get-AddressPlan {
    param($Row)
    $name = $Row.ObjectName
    $tag = $Row.TagName
    $desc = $Row.Description
    $current = Get-CandidateEntry -Kind address -EntryName $name
    $body = ''
    $previous = @()
    $oldDesc = ''
    $editXml = ''
    $mode = 'UPDATE'
    if ($null -eq $current) {
        if ($Row.RepairOnly) { throw "Shared address '$name' is missing. Description-only mode never creates addresses." }
        if ($null -ne (Get-CandidateEntry -Kind address-group -EntryName $name)) {
            throw "Address name '$name' already belongs to a Shared address group."
        }
        $mode = 'CREATE'
        $body = "<ip-netmask>$($Row.Ip)/32</ip-netmask>"
    } else {
        $value = Get-HostValue -Entry $current
        if ($value -cne $Row.Ip) {
            throw "Name conflict for Shared address '$name'. CSV=$($Row.Ip), existing ip-netmask='$value'. No overwrite."
        }
        $previous = @($current.SelectNodes('./tag/member') | ForEach-Object { $_.InnerText })
        $descNode = $current.SelectSingleNode('./description')
        if ($null -ne $descNode) { $oldDesc = $descNode.InnerText }
    }
    $expectedDesc = $oldDesc
    $details = @()
    $repair = ($Row.Labeled -and $desc -and $oldDesc -ceq 'description' -and $oldDesc -cne $desc)
    if ($Row.RepairOnly -and -not $repair -and $oldDesc -cne $desc) {
        throw "Shared address '$name' does not have the expected placeholder. Its description will not be overwritten."
    }
    if ($repair) {
        $editXml = "<description>$(ConvertTo-PanXmlText $desc)</description>"
        $expectedDesc = $desc
        $details += "description='$oldDesc' -> '$desc'"
    } elseif ($desc -and -not $oldDesc) {
        $body += "<description>$(ConvertTo-PanXmlText $desc)</description>"
        $expectedDesc = $desc
        $details += "description='$desc'"
    } elseif ($desc -and $oldDesc -cne $desc) {
        $details += 'preserve existing description'
    }
    if ($tag -and $previous -notcontains $tag) {
        if ($previous.Count -ge 64) { throw "Tag limit reached for '$name'." }
        $body += "<tag><member>$(ConvertTo-PanXmlText $tag)</member></tag>"
        $details += "tag='$tag'"
    }
    if (-not $body -and -not $editXml) {
        $mode = 'SKIP'
        if ($Row.RepairOnly) { $details += "description already '$desc'" }
    }
    [pscustomobject]@{
        Kind='address'; Name=$name; Mode=$mode; Body=$body; Source=$Row
        Before=$previous; Description=$expectedDesc; OldDescription=$oldDesc; EditXml=$editXml
        Detail=("IP=$($Row.Ip) " + ($details -join ' '))
    }
}

function Get-GroupPlan {
    param($GroupSpec)
    $name = $GroupSpec.Name
    $current = Get-CandidateEntry -Kind address-group -EntryName $name
    $previous = @()
    $mode = 'UPDATE'
    if ($null -eq $current) {
        if ($null -ne (Get-CandidateEntry -Kind address -EntryName $name)) {
            throw "Shared group '$name' conflicts with an existing address."
        }
        $mode = 'CREATE'
    } else {
        if ($null -ne $current.SelectSingleNode('./dynamic') -or $null -eq $current.SelectSingleNode('./static')) {
            throw "Group '$name' is dynamic or has no recognized static membership. No conversion will be performed."
        }
        $previous = @($current.SelectNodes('./static/member') | ForEach-Object { $_.InnerText })
    }
    $missing = @($GroupSpec.Members | Where-Object { $previous -cnotcontains $_ })
    $body = ''
    if ($missing.Count -gt 0) {
        $members = foreach ($memberName in $missing) {
            "<member>$(ConvertTo-PanXmlText $memberName)</member>"
        }
        $body = '<static>' + ($members -join '') + '</static>'
    } else { $mode = 'SKIP' }
    [pscustomobject]@{
        Kind='address-group'; Name=$name; Mode=$mode; Body=$body; Source=$GroupSpec
        Before=$previous; EditXml=''; OldDescription=''; Detail="newMembers=$($missing.Count) [$($missing -join ', ')]"
    }
}

function New-ImportPlan {
    param([object[]]$Rows)
    $checked = @{}
    $groups = [ordered]@{}
    foreach ($row in $Rows) {
        $tag = $row.TagName
        if ($tag -and -not $checked.ContainsKey($tag)) {
            if ($null -eq (Get-CandidateEntry -Kind tag -EntryName $tag)) {
                throw "Create the Shared tag '$tag' in Objects > Tags before importing."
            }
            $checked[$tag] = $true
            Write-Host "[TAG][EXACT] Shared '$tag'"
        }
        $g = $row.AddressGroup
        if ($g) {
            if (-not $groups.Contains($g)) {
                $groups[$g] = [pscustomobject]@{Name=$g; Members=[System.Collections.Generic.List[string]]::new()}
            }
            $groups[$g].Members.Add($row.ObjectName)
        }
    }
    # All addresses are planned before any groups. No writes in this function.
    foreach ($row in $Rows) { Get-AddressPlan -Row $row }
    foreach ($groupSpec in $groups.psbase.Values) { Get-GroupPlan -GroupSpec $groupSpec }
}

function Confirm-PanChange {
    param($Change)
    $name = $Change.Name
    $saved = Get-CandidateEntry -Kind $Change.Kind -EntryName $name
    if ($null -eq $saved) { throw "Verification failed. '$name' was not returned by Panorama." }
    if ($Change.Kind -eq 'address') {
        if ((Get-HostValue -Entry $saved) -cne $Change.Source.Ip) {
            throw "IP verification failed for '$name'."
        }
        $desc = $saved.SelectSingleNode('./description')
        $text = if ($null -ne $desc) { $desc.InnerText } else { '' }
        if ($text -cne $Change.Description) { throw "Description verification failed for '$name'." }
        $now = @($saved.SelectNodes('./tag/member') | ForEach-Object { $_.InnerText })
        $required = @($Change.Before)
        if ($Change.Source.TagName -and $now -notcontains $Change.Source.TagName) {
            throw "Requested tag missing from '$name'."
        }
    } else {
        if ($null -eq $saved.SelectSingleNode('./static') -or $null -ne $saved.SelectSingleNode('./dynamic')) {
            throw "Static group verification failed for '$name'."
        }
        $now = @($saved.SelectNodes('./static/member') | ForEach-Object { $_.InnerText })
        $required = @($Change.Before) + @($Change.Source.Members | ForEach-Object { $_ })
    }
    foreach ($m in $required) {
        if ($now -cnotcontains $m) { throw "Verification failed for '$name'. Missing tag or group member '$m'." }
    }
}

function Get-ChangeForms {
    param($Change)
    $name = $Change.Name
    if ($Change.EditXml) {
        @{
            type='config'
            action='edit'
            xpath="/config/shared/address/entry[@name='$name']/description"
            element=$Change.EditXml
        }
    }
    if ($Change.Body) {
        @{
            type='config'
            action='set'
            xpath="/config/shared/$($Change.Kind)"
            element=("<entry name='{0}'>{1}</entry>" -f (ConvertTo-PanXmlText $name), $Change.Body)
        }
    }
}

function Invoke-PanImport {
    param([object[]]$Rows, [switch]$WriteChanges, [switch]$RepairOnly)
    if ($RepairOnly) {
        Write-Host '[SCOPE] Existing Shared address descriptions only.'
        # Omit requested tags and groups entirely. Only check and edit the description.
        $Rows = @(foreach ($sourceRow in $Rows) {
            if (-not $sourceRow.Labeled -or -not $sourceRow.Description) {
                throw "Description-only mode requires description,VALUE,tags,TAG for '$($sourceRow.ObjectName)'."
            }
            [pscustomobject]@{
                ObjectName=$sourceRow.ObjectName; Ip=$sourceRow.Ip; Description=$sourceRow.Description
                AddressGroup=''; TagName=''; Labeled=$true; RepairOnly=$true
            }
        })
    }
    $changes = @(New-ImportPlan -Rows $Rows)
    foreach ($c in $changes) {
        Write-Host "[$($c.Mode)][$($c.Kind)] '$($c.Name)' $($c.Detail)"
    }
    $pending = @($changes | Where-Object { $_.Mode -ne 'SKIP' })
    $plannedWrites = 0
    foreach ($c in $pending) {
        $requests = @(Get-ChangeForms -Change $c)
        if ($RepairOnly -and ($requests.Count -ne 1 -or $requests[0].action -cne 'edit')) {
            throw 'Unexpected plan for description-only mode.'
        }
        $plannedWrites += $requests.Count
    }
    if (-not $WriteChanges) {
        Write-Host "[PREVIEW] $plannedWrites planned writes. No changes made."
        return
    }
    $attempted = 0
    $verified = 0
    try {
        foreach ($c in $pending) {
            $name = $c.Name
            if ($c.Kind -eq 'address') {
                $fresh = Get-AddressPlan -Row $c.Source
            } else {
                $fresh = Get-GroupPlan -GroupSpec $c.Source
            }
            if ($fresh.Mode -eq 'SKIP') {
                Write-Host "[SKIP] '$name' is already current."
                continue
            }
            if ($fresh.Mode -cne $c.Mode -or $fresh.Body -cne $c.Body -or
                $fresh.EditXml -cne $c.EditXml -or $fresh.OldDescription -cne $c.OldDescription) {
                throw "Candidate configuration changed for '$name'. Preview again."
            }
            $forms = @(Get-ChangeForms -Change $fresh)
            foreach ($form in $forms) {
                if ($RepairOnly -and $form.action -cne 'edit') { throw 'Unexpected write in description-only mode.' }
                $attempted++
                $null = Invoke-PanXml -Form $form -Headers $apiHeaders
            }
            Confirm-PanChange -Change $fresh
            $verified += $forms.Count
            Write-Host "[VERIFIED][$($fresh.Kind)] '$name'"
        }
    } catch {
        if ($attempted -gt 0) {
            Write-Warning "Stopped at '$name'. Attempted $attempted writes, verified $verified. Earlier changes may remain. Review candidate configuration before retrying."
        }
        throw
    }
    Write-Host "[DONE] $verified writes verified in Shared candidate config. No commit or push."
}

# In-memory tests use the same planner, XML requests, response parser and verification.
# Test mode has no network fallback and never requests credentials.
function Invoke-TestTransport {
    param([hashtable]$Form)
    if ($runMode -ne 'Test' -or $Form.type -ne 'config') { throw 'Unexpected test call.' }
    $tree = $testStore.Tree
    $node = $tree.SelectSingleNode($Form.xpath)
    if ($Form.action -eq 'get') {
        if ($null -eq $node) { return '<response status="success" code="7"><result/></response>' }
        return ('<response status="success" code="19"><result>' + $node.OuterXml + '</result></response>')
    }
    if ($Form.action -eq 'edit') {
        [xml]$replacement = $Form.element
        if ($null -eq $node -or $node.LocalName -cne 'description' -or
            $node.InnerText -cne 'description' -or $replacement.DocumentElement.LocalName -cne 'description' -or
            $Form.xpath -cnotmatch "^/config/shared/address/entry\[@name='[A-Za-z0-9_. -]{1,63}'\]/description$") {
            throw 'Unexpected description edit in test.'
        }
        $node.InnerText = $replacement.DocumentElement.InnerText
        $testStore.Writes++
        return '<response status="success" code="20"><msg>ok</msg></response>'
    }
    if ($Form.action -ne 'set' -or $null -eq $node -or
        $Form.xpath -notin @('/config/shared/address','/config/shared/address-group')) {
        throw 'Unexpected test write.'
    }
    [xml]$patch = $Form.element
    $source = $patch.DocumentElement
    $keyName = $source.GetAttribute('name')
    $existing = $node.SelectSingleNode("./entry[@name='$keyName']")
    if ($null -eq $existing) {
        $null = $node.AppendChild($tree.ImportNode($source,$true))
    } else {
        foreach ($part in $source.SelectNodes('./*')) {
            $child = $existing.SelectSingleNode($part.LocalName)
            if ($null -eq $child) {
                $null = $existing.AppendChild($tree.ImportNode($part,$true))
            } elseif ($part.LocalName -in @('static','tag')) {
                foreach ($m in $part.SelectNodes('./member')) {
                    $null = $child.AppendChild($tree.ImportNode($m,$true))
                }
            } else { throw "Test rejected an overwrite on '$keyName'." }
        }
    }
    $testStore.Writes++
    return '<response status="success" code="20"><msg>ok</msg></response>'
}

function Invoke-OfflineTest {
    $testStore = @{
        Writes = 0
        Tree = [xml]'<config><shared><tag><entry name="malicious"/></tag><address/><address-group/></shared></config>'
    }
    $csvText = @(
        'demo_1,ip,192.0.2.1,"A & B, <test>",Test1,tags,malicious'
        'demo_2,ip,192.0.2.2/32,second host,Test1,tags,malicious'
    )
    $records = @($csvText | ConvertFrom-Csv -Header $columns)
    $items = @(ConvertTo-PanRows -Records $records)
    Invoke-PanImport -Rows $items
    if ($testStore.Writes -ne 0) { throw 'Preview wrote changes.' }
    Invoke-PanImport -Rows $items -WriteChanges
    if ($testStore.Writes -ne 3 -or $testStore.Tree.SelectNodes('/config/shared/address/entry').Count -ne 2 -or
        $testStore.Tree.SelectNodes('/config/shared/address/entry/tag/member[text()="malicious"]').Count -ne 2 -or
        $testStore.Tree.SelectNodes('/config/shared/address-group/entry[@name="Test1"]/static/member').Count -ne 2) {
        throw 'Creation test failed.'
    }
    Invoke-PanImport -Rows $items -WriteChanges
    if ($testStore.Writes -ne 3) { throw 'Repeated import was not idempotent.' }
    $testStore.Tree = [xml]'<config><shared><tag><entry name="malicious"/></tag><address><entry name="demo_1"><ip-netmask>192.0.2.1</ip-netmask><description>Keep</description><tag><member>old</member></tag></entry><entry name="other"><ip-netmask>192.0.2.20</ip-netmask></entry></address><address-group><entry name="Test1"><static><member>other</member></static></entry></address-group></shared></config>'
    Invoke-PanImport -Rows $items -WriteChanges
    if ($testStore.Tree.SelectNodes('/config/shared/address-group/entry/static/member').Count -ne 3 -or
        $testStore.Tree.SelectNodes('/config/shared/address/entry[@name="demo_1"]/tag/member').Count -ne 2 -or
        $testStore.Tree.SelectSingleNode('/config/shared/address/entry[@name="demo_1"]/description').InnerText -cne 'Keep') {
        throw 'Existing members, tags or description were not preserved.'
    }
    $startCount = $testStore.Writes
    $items[1].Ip = '192.0.2.9'
    $conflict = $false
    try { Invoke-PanImport -Rows $items -WriteChanges }
    catch { if ($_.Exception.Message -notlike 'Name conflict*') { throw }; $conflict = $true }
    if (-not $conflict -or $testStore.Writes -ne $startCount) { throw 'Conflict check failed.' }
    $items[1].Ip = '192.0.2.2'
    $testStore.Tree = [xml]'<config><shared><tag><entry name="malicious"/></tag><address/><address-group><entry name="Test1"><dynamic><filter>sample</filter></dynamic></entry></address-group></shared></config>'
    $blocked = $false
    try { Invoke-PanImport -Rows $items -WriteChanges }
    catch { if ($_.Exception.Message -notlike '*dynamic or has no recognized*') { throw }; $blocked = $true }
    if (-not $blocked -or $testStore.Writes -ne $startCount) { throw 'Dynamic group check failed.' }
    $testStore.Tree = [xml]'<config><shared><tag/><address/><address-group/></shared></config>'
    $blocked = $false
    try { Invoke-PanImport -Rows $items -WriteChanges }
    catch { if ($_.Exception.Message -notlike 'Create the Shared tag*') { throw }; $blocked = $true }
    if (-not $blocked -or $testStore.Writes -ne $startCount) { throw 'Missing tag check failed.' }
    $five = @('demo_3,ip,192.0.2.3,,','demo_4,ip,192.0.2.4,ok,Group2') | ConvertFrom-Csv -Header $columns
    $fiveRows = @(ConvertTo-PanRows -Records $five)
    Invoke-PanImport -Rows $fiveRows -WriteChanges
    if ($testStore.Writes -ne ($startCount + 3)) { throw 'Five-column CSV test failed.' }

    # Regression for the headerless description,VALUE,tags,TAG layout.
    $pairs = @(
        'demo_1,ip,192.0.2.1,description,Test1,tags,malicious'
        'demo_2,ip,192.0.2.2/32,description,Test1,tags,malicious'
    )
    $pairRecords = @($pairs | ConvertFrom-Csv -Header $columns)
    $repairRows = @(ConvertTo-PanRows -Records $pairRecords)
    if ($repairRows.Count -ne 2) { throw 'Labeled CSV row count failed.' }
    foreach ($item in $repairRows) {
        if ($item.Description -cne 'Test1' -or $item.AddressGroup -or
            $item.TagName -cne 'malicious' -or -not $item.Labeled) { throw 'Labeled CSV mapping failed.' }
    }
    $testStore.Writes = 0
    $testStore.Tree = [xml]'<config><shared><tag><entry name="malicious"/></tag><address/><address-group/></shared></config>'
    $blocked = $false
    try { Invoke-PanImport -Rows $repairRows -RepairOnly -WriteChanges }
    catch { if ($_.Exception.Message -notlike '*is missing*') { throw }; $blocked = $true }
    if (-not $blocked -or $testStore.Writes -ne 0) { throw 'Repair created a missing address.' }
    Invoke-PanImport -Rows $repairRows -WriteChanges
    Invoke-PanImport -Rows $repairRows -WriteChanges
    if ($testStore.Writes -ne 2 -or
        $testStore.Tree.SelectNodes('/config/shared/address/entry/description[text()="Test1"]').Count -ne 2 -or
        $testStore.Tree.SelectNodes('/config/shared/address/entry/tag/member[text()="malicious"]').Count -ne 2 -or
        $testStore.Tree.SelectNodes('/config/shared/address-group/entry').Count -ne 0) {
        throw 'Labeled creation or repeat import failed.'
    }

    # Simulate a previous import. A custom value on the second address must block both writes.
    $testStore.Writes = 0
    $testStore.Tree = [xml]'<config><shared><tag><entry name="malicious"/></tag><address><entry name="demo_1"><ip-netmask>192.0.2.1/32</ip-netmask><description>description</description><tag><member>old</member><member>malicious</member></tag></entry><entry name="demo_2"><ip-netmask>192.0.2.2</ip-netmask><description>Keep</description><tag><member>malicious</member></tag></entry></address><address-group><entry name="Test1"><static><member>demo_1</member><member>demo_2</member></static></entry></address-group></shared></config>'
    $blocked = $false
    try { Invoke-PanImport -Rows $repairRows -RepairOnly -WriteChanges }
    catch { if ($_.Exception.Message -notlike '*expected placeholder*') { throw }; $blocked = $true }
    if (-not $blocked -or $testStore.Writes -ne 0) { throw 'Repair failed to protect an unrelated description.' }
    $second = $testStore.Tree.SelectSingleNode('/config/shared/address/entry[@name="demo_2"]/description')
    $second.InnerText = 'description'
    $beforeXml = $testStore.Tree.OuterXml
    $wantedXml = $beforeXml.Replace('<description>description</description>','<description>Test1</description>')
    Invoke-PanImport -Rows $repairRows -RepairOnly
    if ($testStore.Writes -ne 0 -or $testStore.Tree.OuterXml -cne $beforeXml) { throw 'Repair preview wrote changes.' }
    Invoke-PanImport -Rows $repairRows -RepairOnly -WriteChanges
    Invoke-PanImport -Rows $repairRows -RepairOnly -WriteChanges
    if ($testStore.Writes -ne 2 -or $testStore.Tree.OuterXml -cne $wantedXml) {
        throw 'Repair failed, repeated a write or modified another field.'
    }
    $testStore.Tree = [xml]$beforeXml
    Invoke-PanImport -Rows $repairRows -WriteChanges
    if ($testStore.Writes -ne 4 -or $testStore.Tree.OuterXml -cne $wantedXml) { throw 'Normal import repair failed.' }

    # Exercise an escaped description, a missing tag and an explicitly named group.
    $more = @('demo_1,ip,192.0.2.1,description,"A & B, <test>",tags,malicious,group,BlockList' | ConvertFrom-Csv -Header $columns)
    $moreRows = @(ConvertTo-PanRows -Records $more)
    $testStore.Tree = [xml]'<config><shared><tag><entry name="malicious"/></tag><address><entry name="demo_1"><ip-netmask>192.0.2.1/32</ip-netmask><description>description</description><tag><member>old</member></tag></entry></address><address-group/></shared></config>'
    $testStore.Writes = 0
    Invoke-PanImport -Rows $moreRows -WriteChanges
    if ($testStore.Writes -ne 3 -or
        $testStore.Tree.SelectSingleNode('/config/shared/address/entry/description').InnerText -cne 'A & B, <test>' -or
        $testStore.Tree.SelectNodes('/config/shared/address/entry/tag/member').Count -ne 2 -or
        $testStore.Tree.SelectNodes('/config/shared/address-group/entry[@name="BlockList"]/static/member[text()="demo_1"]').Count -ne 1) {
        throw 'Escaped description, tag or explicit group test failed.'
    }
    Write-Host '[SELFTEST PASS] Offline only. CSV, create, description repair, re-run, merge and conflict tests passed.'
}

$apiHeaders = @{}
if ($runMode -eq 'Test') {
    Write-Host '[SELFTEST] In-memory objects only. No connection to Panorama.'
    Invoke-OfflineTest
    return
}
if ([string]::IsNullOrWhiteSpace($CsvPath) -or
    -not (Test-Path -LiteralPath $CsvPath -PathType Leaf)) {
    throw "CSV file not found. Check -f or -CsvPath. Input '$CsvPath'."
}
$csvFileInfo = Get-Item -LiteralPath $CsvPath -Force
if ($csvFileInfo -isnot [System.IO.FileInfo]) { throw "Expected a file on disk. Input '$CsvPath'." }
$CsvPath = $csvFileInfo.FullName
Write-Host "[CSV] $CsvPath"
$records = @(Import-Csv -LiteralPath $CsvPath -Encoding UTF8 -Header $columns)
$plan = @(ConvertTo-PanRows -Records $records)
Write-Host "[CSV] $($plan.Count) valid rows"
if ($runMode -eq 'Local') {
    $plan | Select-Object ObjectName, Ip, Description, AddressGroup, TagName
    return
}

$uri = "https://$Panorama/api/"
$mode = if ($Diagnose) { 'DIAGNOSE' } elseif ($Apply) { 'APPLY' } else { 'PREVIEW' }
Write-Host "[$mode] $Panorama | Shared | $($plan.Count) addresses"
$cred = Get-Credential -UserName $Username -Message "Panorama XML API - $Panorama"
if ($null -eq $cred) { throw 'Authentication cancelled.' }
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
    if ($Diagnose) {
        Show-PanDiagnosis -Targets $plan
        return
    }
    Invoke-PanImport -Rows $plan -WriteChanges:$Apply -RepairOnly:$DescriptionOnly
} finally {
    $apiHeaders.Clear()
    $key = $auth = $cred = $null
}
