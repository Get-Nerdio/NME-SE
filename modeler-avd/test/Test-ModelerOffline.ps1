# Dev fixture: offline end-to-end test for Get-NerdioModelerJson.ps1. NOT for customers.
# Mocks every Az/REST call plus Read-Host (scripted triage answers), runs the real
# script, validates JSON + review CSV + storage ledger + zip package.
# Run on any pwsh 7+: pwsh -File Test-ModelerOffline.ps1
$poolAId = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.desktopvirtualization/hostpools/PoolA'
$wsId    = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.operationalinsights/workspaces/ws1'
$wsId2   = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.operationalinsights/workspaces/ws2'   # v0.17.3: network-blocked (NSP)
$saProf  = '/subscriptions/s1/resourcegroups/rg-stor/providers/microsoft.storage/storageaccounts/stprofiles'
$saGen   = '/subscriptions/s1/resourcegroups/rg-stor/providers/microsoft.storage/storageaccounts/stgen'
# v0.19: ANF lives in subscription s2 so ONE run exercises both cost paths:
#   s1 -> one subscription-level query (429 w/ Retry-After first, then 200)
#   s2 -> subscription-level query refused (403) -> per-RG fallback -> rg-anf
#         throttled through the whole first pass -> recovered on the second pass
$anfPool = '/subscriptions/s2/resourcegroups/rg-anf/providers/microsoft.netapp/netappaccounts/anf1/capacitypools/pool1'
# v0.23: a second capacity pool in the same group holds one profile volume among three application volumes
# (classified Unknown, not Profiles) and bills on its volumes rather than the pool (rolled up to the pool row).
$anfPool2 = '/subscriptions/s2/resourcegroups/rg-anf/providers/microsoft.netapp/netappaccounts/anf1/capacitypools/pool2'
$saBlob  = '/subscriptions/s1/resourcegroups/rg-stor/providers/microsoft.storage/storageaccounts/stblobonly'   # v0.23: no file service, never listed
$global:CostFilterSvcs = @()   # v0.23: ServiceName filter values seen on the s1 subscription query
$global:DetailChargeTypeCalls = 0   # v0.23: detail queries that asked for the ChargeType grouping
# v0.23.1: the Azure client's fixed 100 s limit. The first share LIST on stprofiles outlives it once (an ordinary call:
# retried once, succeeds); the stats call on stgen/bigprofiles outlives it every time (no retry, the share is named).
# The FileCapacity metric answers for stgen (userprofiles 150 GB, data 50 GB) and not at all for stprofiles (404).
$global:ProfListCalls = 0
$global:BigStatsCalls = 0
$global:MetricMapCalls = 0
# v0.20: two more pools sharing rg2 (density floor + single-session rule + shared-RG cost split)
$poolTinyId   = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.desktopvirtualization/hostpools/PoolTiny'
$poolSingleId = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.desktopvirtualization/hostpools/PoolSingle'
# v0.21: a blue/green slot family in rg3 - slot-one (4 hosts, peak 30) and Slot-Two (6 hosts,
# peak 20) serve the same people in turn. Merged: peak 50 (their samples add per slot), 10 hosts,
# MAU 4 (distinct-user union of the two slots' tokens), limit 25 -> over-provisioned flag.
$poolB1Id = '/subscriptions/s1/resourcegroups/rg3/providers/microsoft.desktopvirtualization/hostpools/PoolB-slot-one'
$poolB2Id = '/subscriptions/s1/resourcegroups/rg3/providers/microsoft.desktopvirtualization/hostpools/PoolB-Slot-Two'
$global:TenantCalls = 0      # v0.21: the first /tenants call dies with a transport error -> retried
$global:HashWs1Calls = 0     # v0.21: the first per-user token query on ws1 dies with a transport error -> retried
$global:MeterCalls = 0       # v0.21: meter-level (MeterId + UsageQuantity) cost queries
$global:DetailCalls = 0      # v0.22: per-VM hours + pricing model (ResourceId [+ PricingModel] + UsageQuantity) cost queries

# v0.15: storage is ledger-only, no prompts - nothing to mock for input.

function Get-AzContext { [pscustomobject]@{ Name = 'mock'; Account = [pscustomobject]@{ Id = 'don@mock.test' }; Tenant = [pscustomobject]@{ Id = 'ten-1' } } }
$global:ArgSubScopes = @()   # v0.17: every ARG payload's subscriptions array, for the scope-pinning check
$global:CostAnfCalls = 0     # v0.19: rg-anf answers 429 for 6 calls (one full retry budget), 200 on the 7th (second pass)
$global:CostS1SubCalls = 0   # v0.19: subscription-level s1 query: 429 + Retry-After on the first call, 200 on the second
$global:CostS2SubCalls = 0   # v0.19: subscription-level s2 query: refused (403) -> per-RG fallback
$global:CostFilterRGs = @()  # v0.19: ResourceGroupName filter values seen on the s1 subscription query
function Invoke-AzRestMethod {
    param([string]$Method, [string]$Path, [string]$Payload, [string]$Uri)
    if ($Method -eq 'GET' -and $Path.StartsWith('/subscriptions?')) {
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @(
            @{ subscriptionId = 's1'; displayName = 'Sub One'; state = 'Enabled' },
            @{ subscriptionId = 's2'; displayName = 'Sub Two'; state = 'Enabled' },
            @{ subscriptionId = 's3'; displayName = 'Sub Gone'; state = 'Disabled' }
        ) } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'GET' -and $Path.StartsWith('/tenants?')) {
        $global:TenantCalls++
        if ($global:TenantCalls -eq 1) { throw [System.Net.Http.HttpRequestException]::new('An error occurred while sending the request.') }
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @(
            @{ tenantId = 'ten-1'; displayName = 'Mock Tenant' },
            @{ tenantId = 'ten-2'; displayName = 'Other Tenant' }
        ) } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'POST' -and $Path -like '*Microsoft.ResourceGraph*') {
        $argBody = $Payload | ConvertFrom-Json
        $global:ArgSubScopes += , @($argBody.subscriptions)
        $q = $argBody.query
        if ($q -match 'sessionhosts') {
            $data = @(
                @{ id = "$poolAId/sessionhosts/sh1"; vmId = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1'; assigned = $true; status = 'Available' },
                @{ id = "$poolAId/sessionhosts/sh2"; vmId = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm2'; assigned = $false; status = 'Unavailable' },
                @{ id = "$poolAId/sessionhosts/sh3"; vmId = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm3'; assigned = $false; status = 'Available' },
                # v0.20: two pools SHARE rg2 - one with a session limit that computes below the
                # Modeler's 0.1 density floor, one single-user pooled (limit 1)
                @{ id = "$poolTinyId/sessionhosts/sh4"; vmId = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/virtualmachines/vm4' },
                @{ id = "$poolSingleId/sessionhosts/sh5"; vmId = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/virtualmachines/vm5' }
            )
            foreach ($n in 10, 11, 18, 19) { $data += @{ id = "$poolB1Id/sessionhosts/sh$n"; vmId = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/virtualmachines/avd-b1-$n" } }
            foreach ($n in 12, 13, 14, 15, 16, 17) { $data += @{ id = "$poolB2Id/sessionhosts/sh$n"; vmId = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/virtualmachines/avd-b2-$n" } }
        } elseif ($q -match 'virtualmachines') {
            # v0.17.2 regression shape: two D8s hosts run DIFFERENT images (the old
            # vmSize+ephemeral+imageId grouping split them into count-1 groups and
            # tied with the one-off D4s; 5.1's unstable sort could then pick D4s).
            # Correct representative: size mode D8s_v5, marketplace image, disk d1.
            $data = @(
                @{ id = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1'; vmSize = 'Standard_D8s_v5'; ephemeral = $false; imageId = ''; osDiskId = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/d1' },
                @{ id = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm2'; vmSize = 'Standard_D8s_v5'; ephemeral = $false; imageId = '/subscriptions/s1/resourcegroups/rg-img/providers/microsoft.compute/galleries/g1/images/win11/versions/1.0.0'; osDiskId = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/d2' },
                @{ id = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm3'; vmSize = 'Standard_D4s_v5'; ephemeral = $false; imageId = ''; osDiskId = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/d3' },
                @{ id = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/virtualmachines/vm4'; vmSize = 'Standard_D64s_v5'; ephemeral = $false; imageId = ''; osDiskId = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/disks/d4' },
                @{ id = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/virtualmachines/vm5'; vmSize = 'Standard_D16s_v5'; ephemeral = $false; imageId = ''; osDiskId = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/disks/d5' }
            )
            foreach ($n in 10, 11, 18, 19) { $data += @{ id = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/virtualmachines/avd-b1-$n"; vmSize = 'Standard_D8s_v5'; ephemeral = $false; imageId = ''; osDiskId = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/disks/avd-b1-$n-osdisk" } }
            foreach ($n in 12, 13, 14, 15, 16, 17) { $data += @{ id = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/virtualmachines/avd-b2-$n"; vmSize = 'Standard_D8s_v5'; ephemeral = $false; imageId = ''; osDiskId = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/disks/avd-b2-$n-osdisk" } }
        } elseif ($q -match 'microsoft.compute/disks') {
            $data = @(
                @{ id = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/d1'; diskSizeGb = 128; diskSku = 'Premium_LRS' },
                @{ id = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/disks/d4'; diskSizeGb = 512; diskSku = 'StandardSSD_LRS' },
                @{ id = '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/disks/d5'; diskSizeGb = 127; diskSku = 'Standard_LRS' }
            )
            foreach ($n in 10, 11, 18, 19) { $data += @{ id = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/disks/avd-b1-$n-osdisk"; diskSizeGb = 512; diskSku = 'StandardSSD_LRS' } }
            foreach ($n in 12, 13, 14, 15, 16, 17) { $data += @{ id = "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/disks/avd-b2-$n-osdisk"; diskSizeGb = 512; diskSku = 'StandardSSD_LRS' } }
        } elseif ($q -match 'storageaccounts') {
            $data = @(
                @{ id = $saProf; name = 'stprofiles'; resourceGroup = 'rg-stor'; location = 'eastus'; accountKind = 'FileStorage'; skuName = 'Premium_ZRS'; fileEndpoint = 'https://stprofiles.file.core.windows.net/' },
                @{ id = $saGen;  name = 'stgen';      resourceGroup = 'rg-stor'; location = 'eastus'; accountKind = 'StorageV2';   skuName = 'Standard_LRS'; fileEndpoint = 'https://stgen.file.core.windows.net/' },
                @{ id = $saBlob; name = 'stblobonly'; resourceGroup = 'rg-stor'; location = 'eastus'; accountKind = 'BlockBlobStorage'; skuName = 'Premium_LRS'; fileEndpoint = '' }
            )
        } elseif ($q -match 'capacitypools/volumes') {
            $data = @(@{ id = "$anfPool/volumes/anfprof"
                         name = 'anf1/pool1/anfprof'; resourceGroup = 'rg-anf'; location = 'eastus'
                         provisionedBytes = 2199023255552; protocols = @('CIFS'); serviceLevel = 'Premium'; networkFeatures = 'Standard' })
            # v0.23: pool2 = one UPD volume + three application volumes (two SMB, one NFS), one on Basic network features
            $data += @{ id = "$anfPool2/volumes/upd-west"; name = 'anf1/pool2/upd-west'; resourceGroup = 'rg-anf'; location = 'eastus'; provisionedBytes = 1099511627776; protocols = @('CIFS'); serviceLevel = 'Standard'; networkFeatures = 'Standard' }
            $data += @{ id = "$anfPool2/volumes/app-a"; name = 'anf1/pool2/app-a'; resourceGroup = 'rg-anf'; location = 'eastus'; provisionedBytes = 1099511627776; protocols = @('CIFS'); serviceLevel = 'Standard'; networkFeatures = 'Basic' }
            $data += @{ id = "$anfPool2/volumes/app-b"; name = 'anf1/pool2/app-b'; resourceGroup = 'rg-anf'; location = 'eastus'; provisionedBytes = 1099511627776; protocols = @('CIFS'); serviceLevel = 'Standard'; networkFeatures = 'Standard' }
            $data += @{ id = "$anfPool2/volumes/app-nfs"; name = 'anf1/pool2/app-nfs'; resourceGroup = 'rg-anf'; location = 'eastus'; provisionedBytes = 549755813888; protocols = @('NFSv3'); serviceLevel = 'Standard'; networkFeatures = 'Standard' }
        } elseif ($q -match 'capacitypools') {
            $data = @(@{ id = $anfPool; name = 'anf1/pool1'; poolBytes = 4398046511104; serviceLevel = 'Premium' },
                      @{ id = $anfPool2; name = 'anf1/pool2'; poolBytes = 4398046511104; serviceLevel = 'Standard' })
        } else {
            $data = @(
                @{ id = $poolAId; name = 'PoolA'; resourceGroup = 'rg1'; location = 'eastus'; subscriptionId = 's1'; hostPoolType = 'Pooled'; maxSessionLimit = 10; preferredAppGroupType = 'Desktop'; startVMOnConnect = $true },
                @{ id = '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.desktopvirtualization/hostpools/PoolEmpty'; name = 'PoolEmpty'; resourceGroup = 'rg1'; location = 'eastus'; subscriptionId = 's1'; hostPoolType = 'Pooled'; maxSessionLimit = 5; preferredAppGroupType = 'Desktop'; startVMOnConnect = $false },
                # v0.20: limit 2 on a D64 = 0.03 users/vCPU -> must floor to the Modeler minimum 0.1
                @{ id = $poolTinyId; name = 'PoolTiny'; resourceGroup = 'rg2'; location = 'eastus'; subscriptionId = 's1'; hostPoolType = 'Pooled'; maxSessionLimit = 2; preferredAppGroupType = 'Desktop'; startVMOnConnect = $true },
                # v0.20: limit 1 = single-user pooled (experience 3) -> density 1.0, never the 1/16 the limit implies
                @{ id = $poolSingleId; name = 'PoolSingle'; resourceGroup = 'rg2'; location = 'eastus'; subscriptionId = 's1'; hostPoolType = 'Pooled'; maxSessionLimit = 1; preferredAppGroupType = 'Desktop'; startVMOnConnect = $true },
                # v0.21: the slot family (limit 25 so the merged 10 hosts vs peak 50 trips the over-provisioning flag)
                @{ id = $poolB1Id; name = 'PoolB-slot-one'; resourceGroup = 'rg3'; location = 'eastus'; subscriptionId = 's1'; hostPoolType = 'Pooled'; maxSessionLimit = 25; preferredAppGroupType = 'Desktop'; startVMOnConnect = $true },
                @{ id = $poolB2Id; name = 'PoolB-Slot-Two'; resourceGroup = 'rg3'; location = 'eastus'; subscriptionId = 's1'; hostPoolType = 'Pooled'; maxSessionLimit = 25; preferredAppGroupType = 'Desktop'; startVMOnConnect = $true }
            )   # v0.18: PoolEmpty has no session hosts and no telemetry - must be excluded from the JSON
        }
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ data = $data } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'GET' -and $Path -like '*fileServices/default/providers/Microsoft.Insights/diagnosticSettings*') {
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @() } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'GET' -and $Path -like '*Microsoft.Insights/metrics*') {
        if ($Path -match "FileShare eq '\*'") {
            $global:MetricMapCalls++
            if ($Path -like "$saGen*") {
                $ts = @(
                    @{ metadatavalues = @(@{ name = @{ value = 'fileshare'; localizedValue = 'FileShare' }; value = 'userprofiles' }); data = @(@{ timeStamp = '2026-08-05T12:00:00Z'; average = 160000000000 }, @{ timeStamp = '2026-08-05T13:00:00Z'; average = 161061273600 }) },
                    @{ metadatavalues = @(@{ name = @{ value = 'fileshare'; localizedValue = 'FileShare' }; value = 'data' }); data = @(@{ timeStamp = '2026-08-05T13:00:00Z'; average = 53687091200 }) },
                    @{ metadatavalues = @(@{ name = @{ value = 'fileshare'; localizedValue = 'FileShare' }; value = 'msixapps' }); data = @(@{ timeStamp = '2026-08-05T13:00:00Z' }) }
                )
                return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @(@{ name = @{ value = 'FileCapacity' }; timeseries = $ts }) } | ConvertTo-Json -Depth 12) }
            }
        }
        return [pscustomobject]@{ StatusCode = 404; Content = '{}' }   # metrics fallback not exercised offline
    }
    if ($Method -eq 'GET' -and $Path -like '*diagnosticSettings*') {
        if ($Path -like "$poolAId*") {
            return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @(@{ properties = @{ workspaceId = $wsId } }, @{ properties = @{ workspaceId = $wsId2 } }) } | ConvertTo-Json -Depth 10) }
        }
        # v0.23: PoolSingle has a setting to ws1 that carries Checkpoint only - no Connection category, so no usage can ever flow
        if ($Path -like "$poolSingleId*") {
            return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @(@{ properties = @{ workspaceId = $wsId; logs = @(@{ category = 'Checkpoint'; enabled = $true }, @{ category = 'Connection'; enabled = $false }) } }) } | ConvertTo-Json -Depth 10) }
        }
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = @() } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'GET' -and $Path -like "$wsId2*") {
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ properties = @{ customerId = '22222222-2222-4222-8222-222222222222' } } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'GET' -and $Path -like "$wsId*") {
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ properties = @{ customerId = '11111111-2222-3333-4444-555555555555' } } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'GET' -and $Path -like '*fileServices/default/shares/*') {
        if ($Path -like '*bigprofiles*') { $global:BigStatsCalls++; throw [System.Threading.Tasks.TaskCanceledException]::new('The request was canceled due to the configured HttpClient.Timeout of 100 seconds elapsing.') }
        $used = if ($Path -like '*profiles01*') { 429496729600 } else { 214748364800 }   # 400GB / 200GB
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ properties = @{ shareUsageBytes = $used } } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'GET' -and $Path -like '*fileServices/default/shares*') {
        if ($Path -like "$saProf*") {
            $global:ProfListCalls++
            if ($global:ProfListCalls -eq 1) { throw [System.Threading.Tasks.TaskCanceledException]::new('The request was canceled due to the configured HttpClient.Timeout of 100 seconds elapsing.') }
            $v = @(@{ name = 'profiles01'; properties = @{ shareQuota = 1024; enabledProtocols = 'SMB' } })
        } else {
            $v = @(
                @{ name = 'data';         properties = @{ shareQuota = 100; enabledProtocols = 'SMB' } },
                @{ name = 'userprofiles'; properties = @{ shareQuota = 500; enabledProtocols = 'SMB' } },
                @{ name = 'msixapps';     properties = @{ shareQuota = 300; enabledProtocols = 'SMB' } },
                @{ name = 'bigprofiles';  properties = @{ shareQuota = 5120; enabledProtocols = 'SMB' } }   # v0.23.1: stats never answer in time
            )
        }
        return [pscustomobject]@{ StatusCode = 200; Content = (@{ value = $v } | ConvertTo-Json -Depth 10) }
    }
    if ($Method -eq 'POST' -and $Path -like '*Microsoft.CostManagement/query*') {
        $rows = @()
        $throttled = '{"error":{"message":"Too many requests. Please retry."}}'
        $isMeterQuery = $false
        try { $isMeterQuery = [bool](@((($Payload | ConvertFrom-Json).dataset.grouping) | Where-Object { $_.name -eq 'MeterId' }).Count -gt 0) } catch { }
        # v0.22: the per-VM detail query (ResourceId [+ PricingModel], cost + UsageQuantity). Answered here so it
        # never touches the counters the v0.19 throttling checks assert on. s1: split by pricing model (vm1 is
        # part reserved, vm2 on a savings plan). rg-anf: the offer refuses the PricingModel grouping (with the
        # long list of valid ones, which must survive untrimmed) and answers by ResourceId alone.
        $pl = $null; try { $pl = $Payload | ConvertFrom-Json } catch { }
        $gNames = @(); try { $gNames = @($pl.dataset.grouping | ForEach-Object { $_.name }) } catch { }
        $costType = ''; try { $costType = "$($pl.type)" } catch { }
        if (($gNames -contains 'ResourceId') -and $null -ne $pl.dataset.aggregation.totalQuantity) {
            $global:DetailCalls++
            $withPm = ($gNames -contains 'PricingModel')
            $withCt = ($gNames -contains 'ChargeType')
            if ($withCt) { $global:DetailChargeTypeCalls++ }
            if ($Path -like '*resourcegroups/rg-anf*') {
                if ($withPm) { return [pscustomobject]@{ StatusCode = 400; Content = ('{"error":{"message":"Invalid query definition: Invalid dataset grouping: ' + "'PricingModel'" + '; valid values: ' + (@(1..40 | ForEach-Object { "'Dimension$_'" }) -join ',') + ",'LastValidValue'" + '"}}') } }
                $c = @{ properties = @{ columns = @(@{name='Cost'},@{name='UsageQuantity'},@{name='ResourceId'},@{name='Currency'}); rows = @() } }
                return [pscustomobject]@{ StatusCode = 200; Content = ($c | ConvertTo-Json -Depth 10) }
            }
            $drows = @()
            if ($withCt) {
                # v0.23: the amortized view adds a second row to savings plan usage (vm2: 300 h twice, cost on one) and
                # vm3 shows the doubled-hours shape seen live (1,440 h in a 720-hour month, every row a Usage row)
                $drows += ,@(60.50, 200, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1', 'OnDemand', 'Usage', 'USD')
                $drows += ,@(40.00, 500, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1', 'Reservation', 'Usage', 'USD')
                $drows += ,@(50.25, 300, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm2', 'SavingsPlan', 'Usage', 'USD')
                $drows += ,@(0.00, 300, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm2', 'SavingsPlan', 'UnusedSavingsPlan', 'USD')
                $drows += ,@(30.00, 1440, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm3', 'SavingsPlan', 'Usage', 'USD')
                $c = @{ properties = @{ columns = @(@{name='Cost'},@{name='UsageQuantity'},@{name='ResourceId'},@{name='PricingModel'},@{name='ChargeType'},@{name='Currency'}); rows = $drows } }
                return [pscustomobject]@{ StatusCode = 200; Content = ($c | ConvertTo-Json -Depth 10) }
            }
            $drows += ,@(60.50, 200, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1', 'OnDemand', 'USD')
            $drows += ,@(40.00, 500, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1', 'Reservation', 'USD')
            $drows += ,@(50.25, 300, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm2', 'SavingsPlan', 'USD')
            $c = @{ properties = @{ columns = @(@{name='Cost'},@{name='UsageQuantity'},@{name='ResourceId'},@{name='PricingModel'},@{name='Currency'}); rows = $drows } }
            return [pscustomobject]@{ StatusCode = 200; Content = ($c | ConvertTo-Json -Depth 10) }
        }
        if ($isMeterQuery) {
            # v0.21: effective unit prices. s1 answers (compute 20% under retail, E20 disks 20.3% under,
            # one files meter that will not reconcile); s2 is refused like its resource query.
            $global:MeterCalls++
            if ($Path -like '/subscriptions/s2/providers/*') { return [pscustomobject]@{ StatusCode = 403; Content = '{"error":{"message":"no cost access on s2"}}' } }
            $mrows = @()
            $mrows += ,@(1507.44, 7440, 'm-d8s-v5', 'D8s v5', 'USD')
            $mrows += ,@(306.0, 10, 'm-e20', 'E20 LRS Disk', 'USD')
            $mrows += ,@(500.0, 100000, 'm-files', 'Premium LRS Provisioned', 'USD')
            $c = @{ properties = @{ columns = @(@{name='Cost'},@{name='UsageQuantity'},@{name='MeterId'},@{name='Meter'},@{name='Currency'}); rows = $mrows } }
            return [pscustomobject]@{ StatusCode = 200; Content = ($c | ConvertTo-Json -Depth 10) }
        }
        if ($Path -like '/subscriptions/s1/providers/*') {
            # v0.19 fast path: one subscription-level query, filtered to the RGs that matter.
            $global:CostS1SubCalls++
            try { $global:CostFilterRGs = @((($Payload | ConvertFrom-Json).dataset.filter.and | Where-Object { $_.dimensions.name -eq 'ResourceGroupName' }).dimensions.values) } catch { }
            try { $global:CostFilterSvcs = @((($Payload | ConvertFrom-Json).dataset.filter.and | Where-Object { $_.dimensions.name -eq 'ServiceName' }).dimensions.values) } catch { }
            if ($global:CostS1SubCalls -eq 1) {
                return [pscustomobject]@{ StatusCode = 429; Content = $throttled; Headers = @{ 'Retry-After' = '7' } }
            }
            $rows += ,@(100.50, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1', 'USD')
            $rows += ,@(50.25,  '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm2', 'USD')
            $rows += ,@(10.00,  '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/d1', 'USD')
            # v0.20: last month rg1 also billed vm7 + its disk, which no longer exist (PoolA was
            # rebuilt). Same name stem as PoolA's current hosts (vm1..vm3 -> "vm") -> PoolA, flagged.
            $rows += ,@(30.00,  '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm7', 'USD')
            $rows += ,@(5.00,   '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/vm7_OsDisk_1_0f3a9c', 'USD')
            # v0.20: an image-builder VM in the same group matches nobody's naming -> stays
            # unattributed and is NAMED in the console (never swept into a pool's actuals).
            $rows += ,@(50.00,  '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/img-builder', 'USD')
            $rows += ,@(4.00,   '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/img-builder-osdisk', 'USD')
            # v0.20: rg2 is SHARED by PoolTiny (vm4) and PoolSingle (vm5), both stem "vm": the
            # rebuilt vm9 splits 50/50 by host count, flagged as an estimate.
            $rows += ,@(20.00,  '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/virtualmachines/vm4', 'USD')
            $rows += ,@(10.00,  '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/virtualmachines/vm5', 'USD')
            $rows += ,@(30.00,  '/subscriptions/s1/resourcegroups/rg2/providers/microsoft.compute/virtualmachines/vm9', 'USD')
            $rows += ,@(42.00,  $saProf.ToLower(), 'USD')
            # v0.21: rg3 slot family. slot-one: two VMs at 100 + two E20 disks at 90 -> disks are 47% of
            # its 380 (flag); Slot-Two: six VMs at 50, no disk rows -> the family is 680 with disks at 26%.
            foreach ($n in 10, 11) { $rows += ,@(100.00, "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/virtualmachines/avd-b1-$n", 'USD'); $rows += ,@(90.00, "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/disks/avd-b1-$n-osdisk", 'USD') }
            foreach ($n in 12, 13, 14, 15, 16, 17) { $rows += ,@(50.00, "/subscriptions/s1/resourcegroups/rg3/providers/microsoft.compute/virtualmachines/avd-b2-$n", 'USD') }
        } elseif ($Path -like '/subscriptions/s2/providers/*') {
            # v0.19 fallback trigger: subscription-level query refused -> per-RG path.
            $global:CostS2SubCalls++
            return [pscustomobject]@{ StatusCode = 403; Content = '{"error":{"message":"The client does not have authorization to perform action Microsoft.CostManagement/query/action over scope /subscriptions/s2"}}' }
        } elseif ($Path -like '*resourcegroups/rg-anf*') {
            # v0.19 second pass: a scope throttled through its whole first-pass budget
            # (6 attempts) must be recovered after the cooldown, not skipped.
            # v0.22: once the throttling clears, this offer refuses AmortizedCost and answers ActualCost,
            # so one run records both views. The ActualCost retry is not counted: the v0.19 check
            # counts asks for the scope's first choice.
            if ($costType -ne 'ActualCost') {
                $global:CostAnfCalls++
                if ($global:CostAnfCalls -le 6) {
                    return [pscustomobject]@{ StatusCode = 429; Content = $throttled; Headers = @{ 'x-ms-ratelimit-microsoft.consumption-tenant-retry-after' = '3' } }
                }
                return [pscustomobject]@{ StatusCode = 400; Content = '{"error":{"message":"Amortized cost is not supported for this offer type."}}' }
            }
            $rows += ,@(77.00, $anfPool.ToLower(), 'USD')
            $rows += ,@(30.00, "$anfPool2/volumes/upd-west".ToLower(), 'USD')
            $rows += ,@(25.50, "$anfPool2/volumes/app-a".ToLower(), 'USD')
        } elseif ($Path -like '*resourcegroups/rg-stor*') {
            $rows += ,@(42.00, $saProf.ToLower(), 'USD')
        } else {
            $rows += ,@(100.50, '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm1', 'USD')
            $rows += ,@(50.25,  '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/virtualmachines/vm2', 'USD')
            $rows += ,@(10.00,  '/subscriptions/s1/resourcegroups/rg1/providers/microsoft.compute/disks/d1', 'USD')
        }
        $c = @{ properties = @{ columns = @(@{name='Cost'},@{name='ResourceId'},@{name='Currency'}); rows = $rows } }
        return [pscustomobject]@{ StatusCode = 200; Content = ($c | ConvertTo-Json -Depth 10) }
    }
    return [pscustomobject]@{ StatusCode = 404; Content = '{}' }
}
# v0.13+: Log Analytics via REST. Mock the REST layer so the tables->objects
# adapter is exercised. v0.14 adds the two map queries (share evidence + pool ips).
# v0.20: Cloud Shell's token relay fails the first two asks with the exact live error,
# then answers. The script must retry (with printed waits), then CACHE the token for
# the rest of the run - so the counter stays at 3 however many queries follow.
# LaTokenMode 'dead' (second run below) never answers: the run must finish, say
# TELEMETRY NOT COLLECTED, and give up after two full retry budgets (12 asks).
$global:LaTokenMode = 'flaky'
$global:LaTokenCalls = 0
function Get-AzAccessToken {
    param([string]$ResourceUrl)
    $global:LaTokenCalls++
    $cloudShellError = "ManagedIdentityCredential authentication failed: [Managed Identity] Error Code: invalid_request Error Message: Timeout waiting for token from portal. Audience: https://api.loganalytics.io`nSee the troubleshooting guide for more information. https://aka.ms/azsdk/net/identity/managedidentitycredential/troubleshoot"
    if ($global:LaTokenMode -eq 'dead') { throw $cloudShellError }
    if ($global:LaTokenCalls -le 2) { throw $cloudShellError }
    [pscustomobject]@{ Token = 'mock-token'; ExpiresOn = [DateTimeOffset]::Now.AddHours(1) }
}
function Invoke-RestMethod {
    param($Method, $Uri, $Headers, $ContentType, $Body, $TimeoutSec)
    if ("$Uri" -match 'modeler-avd/VERSION') { return 'v0.23.1' }   # stale-copy self-check: report current
    if ("$Uri" -match 'prices\.azure\.com') {
        # v0.21: public retail prices by meter id. D8s v5 retail 0.2533/h (billed 0.2026 -> 20% under);
        # E20 LRS Disk retail 38.40/month (billed 30.60 -> 20.3% under); the files meter has no entry.
        $items = @()
        if ("$Uri" -match "meterId eq 'm-d8s-v5'") { $items = @(@{ retailPrice = 0.2533; unitOfMeasure = '1 Hour'; serviceName = 'Virtual Machines'; productName = 'Virtual Machines Dsv5 Series'; skuName = 'D8s v5'; armRegionName = 'eastus'; meterName = 'D8s v5'; type = 'Consumption'; effectiveStartDate = '2025-01-01T00:00:00Z' }) }
        elseif ("$Uri" -match "meterId eq 'm-e20'") { $items = @(@{ retailPrice = 38.40; unitOfMeasure = '1/Month'; serviceName = 'Storage'; productName = 'Standard SSD Managed Disks'; skuName = 'E20 LRS'; armRegionName = 'eastus'; meterName = 'E20 LRS Disk'; type = 'Consumption'; effectiveStartDate = '2025-01-01T00:00:00Z' }) }
        return [pscustomobject]@{ Items = $items; NextPageLink = $null }
    }
    if ("$Uri" -notmatch 'api\.loganalytics\.io') { throw "unexpected Invoke-RestMethod uri in test: $Uri" }
    if ("$Uri" -match '22222222') { throw 'Response status code does not indicate success: 403 (Forbidden). NspValidationFailedError: Access to workspace ws2 from 1.2.3.4 is denied. To allow access from public networks, change the workspace Networking settings or add it to a Network Security Perimeter.' }
    $q = ($Body | ConvertFrom-Json).query
    $pid_ = $poolAId.ToLower()
    $b1 = $poolB1Id.ToLower(); $b2 = $poolB2Id.ToLower()
    if ($q -match 'H = tostring\(hash\(') {
        # v0.21: per-user tokens (never names). PoolA 120 users; slot-one u1,u2,u121; Slot-Two u1,u121,u122
        # -> family MAU 4, tenant-wide distinct 122. The first ask on ws1 dies with a transport error.
        $global:HashWs1Calls++
        if ($global:HashWs1Calls -eq 1) { throw 'The underlying connection was closed: An unexpected error occurred on a send.' }
        if ($q -notmatch [regex]::Escape("Salt = '")) { throw 'hash query carries no salt' }
        $rows = @(); foreach ($i in 1..120) { $rows += ,@($pid_, "t$i") }
        foreach ($t in 't1', 't2', 't121') { $rows += ,@($b1, $t) }
        foreach ($t in 't1', 't121', 't122') { $rows += ,@($b2, $t) }
        return [pscustomobject]@{ tables = @([pscustomobject]@{ name = 'PrimaryResult'; columns = @(@{ name = 'HostPoolId' }, @{ name = 'H' }); rows = $rows }) }
    }
    if ($q -match 'Buckets \| project HostPoolId, SlotUtc') {
        return ('{"tables":[{"name":"PrimaryResult","columns":[{"name":"HostPoolId"},{"name":"SlotUtc"},{"name":"ConcurrentUsers"}],"rows":[["PID","2026-08-05T13:00:00Z","5"],["PID","2026-08-05T13:15:00Z","7"],["PID","2026-08-05T13:30:00Z","6"],["B1","2026-08-05T13:00:00Z","30"],["B1","2026-08-05T13:15:00Z","30"],["B2","2026-08-05T13:15:00Z","20"],["B2","2026-08-05T13:30:00Z","20"]]}]}'.Replace('PID', $pid_).Replace('B1', $b1).Replace('B2', $b2) | ConvertFrom-Json)
    }
    if ($q -match 'WVDAgentHealthStatus') {
        return ('{"tables":[{"name":"PrimaryResult","columns":[{"name":"HostPoolId"},{"name":"PeakSessions"}],"rows":[["PID","60"]]}]}'.Replace('PID', $pid_) | ConvertFrom-Json)
    }
    if ($q -match 'StorageFileLogs') {
        # share evidence rows: one caller-IP row for profiles01 (strong), plus two username rows (would be fallback)
        return ('{"tables":[{"name":"PrimaryResult","columns":[{"name":"RowType"},{"name":"AccountName"},{"name":"Share"},{"name":"Ip"},{"name":"UserGuess"},{"name":"OpsCount"}],"rows":[["shareip","stprofiles","profiles01","10.0.0.4","","50"],["shareuser","stprofiles","profiles01","","user1","20"],["shareuser","stprofiles","profiles01","","user2","20"]]}]}' | ConvertFrom-Json)
    }
    if ($q -match "'hostip'") {
        return ('{"tables":[{"name":"PrimaryResult","columns":[{"name":"RowType"},{"name":"Ip"},{"name":"UserGuess"},{"name":"HostPoolId"}],"rows":[["hostip","10.0.0.4","","PID"],["pooluser","","user1","PID"],["pooluser","","user2","PID"]]}]}'.Replace('PID', $pid_) | ConvertFrom-Json)
    }
    return ('{"tables":[{"name":"PrimaryResult","columns":[{"name":"HostPoolId"},{"name":"PeakConcurrentUsers"},{"name":"StartHour"},{"name":"WorkDurationMinutes"},{"name":"WorkDaysJson"},{"name":"WeeklyOffUH"},{"name":"PeakUsersPerHost"},{"name":"Mau"}],"rows":[["PID","40","8","600","[1,2,3,4,5]","84","9","120"],["B1","30","9","540","[1,2,3,4,5]","10","8","3"],["B2","20","9","540","[1,2,3,4,5]","5","7","3"]]}]}'.Replace('PID', $pid_).Replace('B1', $b1).Replace('B2', $b2) | ConvertFrom-Json)
}

Remove-Item /tmp/test-model*.* -Force -ErrorAction SilentlyContinue
$env:MODELER_FAST_RETRY = '1'   # v0.19: skip every throttle wait and the 90s cooldown in the harness
& "$PSScriptRoot/../Get-NerdioModelerJson.ps1" -SkipDownload -OutFile /tmp/test-model.json -ModelName 'TEST'
# snapshot run 1's counters, then run again with a token relay that never answers (v0.20)
$run1 = @{ LaTokenCalls = $global:LaTokenCalls; CostS1SubCalls = $global:CostS1SubCalls; CostS2SubCalls = $global:CostS2SubCalls; CostAnfCalls = $global:CostAnfCalls; CostFilterRGs = @($global:CostFilterRGs); CostFilterSvcs = @($global:CostFilterSvcs); TenantCalls = $global:TenantCalls; HashWs1Calls = $global:HashWs1Calls; MeterCalls = $global:MeterCalls; DetailChargeTypeCalls = $global:DetailChargeTypeCalls; ProfListCalls = $global:ProfListCalls; BigStatsCalls = $global:BigStatsCalls; MetricMapCalls = $global:MetricMapCalls }
# v0.21: the same tenant with -NoSlotMerge - the slot pools stay separate deployments
$global:LaTokenCalls = 3; $global:CostS1SubCalls = 0; $global:CostS2SubCalls = 0; $global:CostAnfCalls = 0; $global:TenantCalls = 1; $global:HashWs1Calls = 1
Write-Host "`n--- NO-MERGE RUN: -NoSlotMerge ---"
& "$PSScriptRoot/../Get-NerdioModelerJson.ps1" -SkipDownload -OutFile /tmp/test-model-nomerge.json -ModelName 'TEST-NOMERGE' -NoSlotMerge
$global:LaTokenMode = 'dead'; $global:LaTokenCalls = 0
$global:CostS1SubCalls = 0; $global:CostS2SubCalls = 0; $global:CostAnfCalls = 0; $global:CostFilterRGs = @(); $global:TenantCalls = 1; $global:HashWs1Calls = 1
Write-Host "`n--- SECOND RUN: Log Analytics token never issued ---"
& "$PSScriptRoot/../Get-NerdioModelerJson.ps1" -SkipDownload -OutFile /tmp/test-model-dead.json -ModelName 'TEST-DEAD'
# v0.20.2: third run with no Az.Accounts at all (Get-AzContext undefined) - must stop
# cleanly with the install instructions, never a raw CommandNotFound.
Remove-Item Function:Get-AzContext -ErrorAction SilentlyContinue
# A dev box with Az.Accounts installed would otherwise expose the REAL Get-AzContext here
# (and the real token path), so the run carries on instead of stopping: unload it and
# block autoloading for this run, then restore.
Remove-Module Az.Accounts -Force -ErrorAction SilentlyContinue
$prevAutoload = $PSModuleAutoLoadingPreference; $PSModuleAutoLoadingPreference = 'None'
Write-Host "`n--- THIRD RUN: Az.Accounts not installed ---"
& "$PSScriptRoot/../Get-NerdioModelerJson.ps1" -SkipDownload -OutFile /tmp/test-model-nomod.json -ModelName 'TEST-NOMOD'
$PSModuleAutoLoadingPreference = $prevAutoload
$log3 = if (Test-Path /tmp/test-model-nomod-console.log) { Get-Content /tmp/test-model-nomod-console.log -Raw } else { '' }
Remove-Item Env:MODELER_FAST_RETRY -ErrorAction SilentlyContinue

Write-Host "`n--- VALIDATION ---"
$m = Get-Content /tmp/test-model.json -Raw | ConvertFrom-Json
$csv = Import-Csv /tmp/test-model-review.csv
$ledger = if (Test-Path /tmp/test-model-storage-ledger.csv) { Import-Csv /tmp/test-model-storage-ledger.csv } else { @() }
$a = $m.deployments | Where-Object { $_.name -eq 'PoolA' }
$tiny = $m.deployments | Where-Object { $_.name -like 'PoolTiny*' }
$single = $m.deployments | Where-Object { $_.name -like 'PoolSingle*' }
$rowPoolA = $csv | Where-Object { $_.Pool -eq 'PoolA' }
$rowEmpty = $csv | Where-Object { $_.Pool -eq 'PoolEmpty' }
$rowTiny = $csv | Where-Object { $_.Pool -eq 'PoolTiny' }
$rowSingle = $csv | Where-Object { $_.Pool -eq 'PoolSingle' }
$famDep = $m.deployments | Where-Object { $_.name -like 'PoolB (slots merged:*' }
$rowB1 = $csv | Where-Object { $_.Pool -eq 'PoolB-slot-one' }
$rowB2 = $csv | Where-Object { $_.Pool -eq 'PoolB-Slot-Two' }
$mNoMerge = Get-Content /tmp/test-model-nomerge.json -Raw | ConvertFrom-Json
$csvNoMerge = Import-Csv /tmp/test-model-nomerge-review.csv
$logNoMerge = if (Test-Path /tmp/test-model-nomerge-console.log) { Get-Content /tmp/test-model-nomerge-console.log -Raw } else { '' }
$m2 = Get-Content /tmp/test-model-dead.json -Raw | ConvertFrom-Json
$csv2 = Import-Csv /tmp/test-model-dead-review.csv
$row2PoolA = $csv2 | Where-Object { $_.Pool -eq 'PoolA' }
$raw2 = Get-Content /tmp/test-model-dead-rawdata.json -Raw | ConvertFrom-Json
$log2 = if (Test-Path /tmp/test-model-dead-console.log) { Get-Content /tmp/test-model-dead-console.log -Raw } else { '' }
$lProf = $ledger | Where-Object { $_.Share -eq 'profiles01' }
$lUser = $ledger | Where-Object { $_.Share -eq 'userprofiles' }
$lMsix = $ledger | Where-Object { $_.Share -eq 'msixapps' }
$lAnf  = $ledger | Where-Object { $_.Share -eq 'pool1' }
$lAnf2 = $ledger | Where-Object { $_.Share -eq 'pool2' }
$lBig  = $ledger | Where-Object { $_.Share -eq 'bigprofiles' }   # v0.23.1
Remove-Item /tmp/zipcheck -Recurse -Force -ErrorAction SilentlyContinue
$zipOk = Test-Path /tmp/test-model.zip
if ($zipOk) { Expand-Archive /tmp/test-model.zip -DestinationPath /tmp/zipcheck -Force }
$logPath = '/tmp/zipcheck/test-model-console.log'
$rawJson = if (Test-Path /tmp/zipcheck/test-model-rawdata.json) { Get-Content /tmp/zipcheck/test-model-rawdata.json -Raw | ConvertFrom-Json } else { $null }
$rawBucketsCsv = if (Test-Path /tmp/zipcheck/test-model-usage-buckets.csv) { Import-Csv /tmp/zipcheck/test-model-usage-buckets.csv } else { @() }
$log = if (Test-Path $logPath) { Get-Content $logPath -Raw } else { '' }

$checks = [ordered]@{
    'schema=4'                          = ($m.schema -eq 4)
    '4 deployments (3 pools + 1 family)' = (@($m.deployments).Count -eq 4)
    'PoolA users=40 abs=0'              = ($a.users.total -eq 40 -and $a.users.absentPercent -eq 0)
    'PoolA density 1.13 (obs 9/8)'      = ($a.workload.maxUsersPerVCpu -eq 1.13)
    'PoolA window 8+10h M-F'            = ($a.autoScale.workStartHour -eq 8 -and $a.autoScale.workDurationMinutes -eq 600)
    'PoolA fsLogix stays off'           = ($a.fsLogix.enabled -eq $false)
    'review: MAU column (PoolA 120)'    = ($rowPoolA.MAU -eq '120')
    'session flag fires (60 vs 40)'     = ($rowPoolA.Flags -match 'sessions incl\. disconnected peaked at 60 vs 40 connected')
    'review has NO storage rows'        = (@($csv | Where-Object { $_.Pool -like 'FSLogix*' -or $_.Pool -like 'AppAttach*' }).Count -eq 0)
    'NO storage deployments at all'     = (@($m.deployments | Where-Object { $_.name -like '*FSLogix*' -or $_.name -like '*storage*' }).Count -eq 0)
    'every deployment fsLogix off'      = (@($m.deployments | Where-Object { $_.fsLogix.enabled -eq $true }).Count -eq 0)
    'data share never a candidate'      = (@($ledger | Where-Object { $_.Share -eq 'data' }).Count -eq 0)
    'ledger: 6 rows, all classified'    = (@($ledger).Count -eq 6 -and @($ledger | Where-Object { $_.Classification }).Count -eq 6)
    'ledger: profiles01 high logs-ip'   = ($lProf.Classification -eq 'Profiles' -and $lProf.Evidence -eq 'logs-ip' -and $lProf.Confidence -eq 'high' -and $lProf.ServesPools -eq 'PoolA')
    'ledger: userprofiles used-basis'   = ($lUser.Classification -eq 'Profiles' -and $lUser.BillingModel -eq 'Used' -and $lUser.Evidence -eq 'name-match')
    'ledger: msix classified appattach' = ($lMsix.Classification -eq 'AppAttach')
    'ledger: anf capacity pool 4096'    = ($lAnf.Classification -eq 'Profiles' -and $lAnf.ProvisionedGb -eq '4096' -and $lAnf.BillingUnit -match 'capacity pool' -and $lAnf.Notes -match 'anfprof')
    'ledger: stprofiles ActualMo 42'    = ($lProf.ActualMo -eq '42')
    'census line printed'               = ($log -match 'Storage census: 3 account\(s\) found, 1 with no file service \(not checked\), 0 blocked by the token failure, 0 skipped' -and $log -notmatch 'stblobonly')
    'ledger-only policy line printed'   = ($log -match 'Storage policy: all 6 store\(s\) recorded in the storage ledger')
    'ActualMo: PoolA 195.75 (id + naming)'  = ($rowPoolA.ActualMo -eq '195.75' -and $rowPoolA.ActualBasis -eq 'by id + host naming (hosts rebuilt)' -and $rowPoolA.Flags -match 'ActualMo includes 35 for 1 VM\(s\) \(and their disks\) named like this pool.s hosts that are not current hosts - hosts rebuilt since the billing month' -and $rowPoolA.Flags -notmatch 'split by host count')
    'ActualMo: rg2 shared stem split 15/15' = ($rowTiny.ActualMo -eq '35' -and $rowSingle.ActualMo -eq '25' -and $rowTiny.ActualBasis -eq 'by id + host naming (hosts rebuilt; part split across pools sharing a name pattern)' -and $rowSingle.Flags -match 'ActualMo includes 15 for 1 VM\(s\).*; 15 of it split by host count with other pools sharing the name pattern \(estimate\)')
    'ActualMo: empty pool blank basis'      = ($rowEmpty.ActualMo -eq '0' -and $rowEmpty.ActualBasis -eq '')
    'ActualMo: image VM never swept in'     = ($log -match 'VM/disk spend matching no pool.s host naming: 54 \(listed below\)' -and $log -match 'Not attributed: 54 of VM/disk spend in rg1 matches no pool.s host naming \(2 item\(s\); top: img-builder 50, img-builder-osdisk 4\)' -and @($rawJson.costUnattributed).Count -eq 1 -and $rawJson.costUnattributed[0].total -eq 54)
    'cost: summary explains the split'      = ($log -match 'Attributed to session hosts \+ disks: 935\.75 \(870\.75 by resource id; 65 by host naming to VMs that were rebuilt since the billing month, of which 30 is split by host count across pools sharing a name pattern\)' -and $log -match 'Storage accounts and NetApp capacity pools in those groups: 174\.5' -and $log -match 'Hosts were rebuilt since the billing month in 3 pool\(s\)')
    'token: retried, then cached (3 asks)'  = ($run1.LaTokenCalls -eq 3 -and $log -match 'Azure did not issue a Log Analytics token \(ManagedIdentityCredential authentication failed' -and $log -match 'waiting 5s, then asking again \(attempt 1 of 6\)' -and $log -match 'waiting 10s, then asking again \(attempt 2 of 6\)' -and $log -match 'Log Analytics token issued on attempt 3')
    'PoolTiny: density floored to 0.1'      = ($tiny.workload.maxUsersPerVCpu -eq 0.1 -and $tiny.experience -eq 1 -and $rowTiny.Density -eq '0.1' -and $rowTiny.Flags -match 'density raised to the Modeler minimum 0\.1')
    'PoolSingle: exp 3, density 1.0'        = ($single.experience -eq 3 -and $single.workload.maxUsersPerVCpu -eq 1 -and $single.workload.disk.size -eq 128 -and $single.workload.disk.type -eq 'Standard_LRS' -and $rowSingle.Flags -notmatch 'density from session limit' -and $rowSingle.Flags -match 'disk 127GB snapped up to 128GB tier')
    'import pre-flight: 4/4 pass, no fixes' = ($log -match 'Import pre-flight: 4/4 deployments pass the Modeler.s import checks\.' -and $log -notmatch 'Import pre-flight corrected')
    'rawdata: costAttribution + telemetry'  = (@($rawJson.costAttribution).Count -eq 6 -and (@($rawJson.costAttribution | Where-Object { $_.poolId -eq $poolAId })[0].byHostNaming -eq 35) -and (@($rawJson.costAttribution | Where-Object { $_.poolId -eq $poolAId })[0].rebuiltVmsBilled -eq 1) -and $rawJson.telemetry.collected -eq $true -and @($rawJson.telemetry.workspacesBlockedByNetwork).Count -eq 1)
    'dead run: TELEMETRY NOT COLLECTED'     = ($log2 -match 'TELEMETRY NOT COLLECTED - the usage queries never ran: Azure would not issue a Log Analytics token' -and $log2 -match 'RE-RUN THIS COMMAND' -and $log2 -notmatch 'no WVDConnections data found')
    'dead run: workspaces named NOT QUERIED' = (([regex]::Matches($log2, 'NOT QUERIED - Azure would not issue a Log Analytics token')).Count -eq 2 -and $log2 -match 'Share->pool evidence NOT COLLECTED')
    'dead run: gave up after 2 budgets (12)' = ($global:LaTokenCalls -eq 12 -and $log2 -match 'attempt 5 of 6' -and $log2 -notmatch 'attempt 6 of 6')
    'dead run: file says so everywhere'     = ($m2.description -match 'USAGE NOT COLLECTED' -and $m2.description.Length -le 60 -and $row2PoolA.Flags -match 'usage NOT collected this run \(no Log Analytics token - re-run\); users set to 1' -and $row2PoolA.PeakUsers -eq '0' -and (@($m2.deployments | Where-Object { $_.name -eq 'PoolA (no usage data)' })).Count -eq 1)
    'dead run: rawdata telemetry block'     = ($raw2.telemetry.collected -eq $false -and @($raw2.telemetry.workspacesNotQueried_tokenFailure).Count -eq 2 -and @($raw2.telemetry.poolWorkspaces).Count -eq 2)
    'no module: install steps, clean stop'  = ($log3 -match 'The Az.Accounts PowerShell module is not installed on this machine' -and $log3 -match 'Install-Module Az.Accounts -Scope CurrentUser' -and $log3 -match 'Connect-AzAccount' -and $log3 -notmatch 'not recognized' -and -not (Test-Path /tmp/test-model-nomod.json))
    'dead run: rest of the run completed'   = ((Test-Path /tmp/test-model-dead.zip) -and $log2 -match 'Import pre-flight: 4/4 deployments pass' -and $log2 -match 'Storage ledger written' -and $log2 -match 'Model written')
    'admin tasks on pool deployment'    = (@($a.administrative.tasks.'2').Count -eq 16)
    'zip holds json+csv+ledger+log'     = ($zipOk -and (Test-Path /tmp/zipcheck/test-model.json) -and (Test-Path /tmp/zipcheck/test-model-review.csv) -and (Test-Path /tmp/zipcheck/test-model-storage-ledger.csv) -and (Test-Path $logPath))
    'console log captured + clean'      = ($log -match 'Assembling deployments' -and $log -notmatch [char]27)
    'no raw-export failure in log'      = ($log -notmatch 'Raw data export failed' -and $log -match 'Raw decision data written')
    'counters exclude storage rows'     = ($log -match 'Usage found for 3 of 6 pool')
    'rawdata sane + version + evidence' = ($null -ne $rawJson -and @($rawJson.pools).Count -eq 6 -and $rawJson.meta.version -eq 'v0.23.1' -and @($rawJson.storageCandidates).Count -eq 6 -and @($rawJson.mapEvidence).Count -ge 1)
    'version is the first output line'  = ($log -match '(?m)^\[i\] Get-NerdioModelerJson v0\.23\.1' -and ($log.IndexOf('Get-NerdioModelerJson v0.23.1') -lt $log.IndexOf('Signed in as')))
    'mixed-size pool: mode wins'        = ($a.workload.vmSize -eq 'Standard_D8s_v5' -and $a.image.type -eq 1 -and $a.workload.disk.size -eq 128 -and $a.workload.disk.type -eq 'Premium_LRS')
    'no stale-copy warning (current)'   = ($log -notmatch 'THIS COPY IS STALE')
    'empty pool: out of JSON, reported' = (@($m.deployments | Where-Object { $_.name -like 'PoolEmpty*' }).Count -eq 0 -and @($m.deployments).Count -eq 4 -and $rowEmpty.Flags -match '^EMPTY - excluded' -and $rowEmpty.VmSize -eq '-' -and $rowEmpty.Window -eq '-' -and $rowEmpty.ActualMo -eq '0' -and @($rawJson.emptyPools).Count -eq 1 -and $rawJson.emptyPools[0].name -eq 'PoolEmpty' -and $log -match '1 EMPTY host pool\(s\) excluded' -and $log -match '4 deployments; 1 empty pool\(s\) excluded')
    'NSP workspace named + fix given'   = ($log -match 'BLOCKED BY ITS NETWORK SETTINGS' -and $log -match 'inside the customer network')
    'cost: ONE sub query for s1, filtered'  = ($run1.CostS1SubCalls -eq 2 -and @($run1.CostFilterRGs).Count -eq 4 -and ($run1.CostFilterRGs -contains 'rg1') -and ($run1.CostFilterRGs -contains 'rg2') -and ($run1.CostFilterRGs -contains 'rg3') -and ($run1.CostFilterRGs -contains 'rg-stor'))
    'cost: Retry-After honored (7s)'        = ($log -match 'Cost Management is throttling \(HTTP 429\) and asked for a 7s pause - honoring it')
    'cost: s2 403 -> per-RG fallback'       = ($run1.CostS2SubCalls -le 2 -and $log -match 'Subscription-level cost query for s2 was refused \(HTTP 403' -and $log -match 'falling back to one query per resource group')
    'cost: rg-anf 6 tries, then 2nd pass'   = ($run1.CostAnfCalls -eq 7 -and $log -match 'Cooling down 90s' -and $log -match 'Recovered on the second pass: resource group rg-anf' -and $log -match 'asked for a 3s pause')
    'cost: NOTHING skipped or lost'         = ($log -notmatch 'Cost query skipped' -and $log -match 'Nothing was lost to throttling' -and $log -notmatch 'Common causes')
    'ledger: anf ActualMo 77 (recovered)'   = ($lAnf.ActualMo -eq '77')
    'rawdata: throttle history recorded'    = ($rawJson.throttle.hits -eq 7 -and $rawJson.throttle.waitedSeconds -eq 22 -and $rawJson.throttle.byService.'Cost Management' -eq 7 -and @($rawJson.throttle.recoveredOnSecondPass).Count -eq 1 -and $rawJson.throttle.recoveredOnSecondPass[0] -eq 'rg-anf' -and @($rawJson.costSkipped).Count -eq 0)
    'ARG pinned to enabled subs s1+s2'  = $(
        $ok = (@($global:ArgSubScopes).Count -ge 5)
        foreach ($sc in $global:ArgSubScopes) { if (@($sc).Count -ne 2 -or @($sc)[0] -ne 's1' -or @($sc)[1] -ne 's2') { $ok = $false } }
        $ok)
    'identity banner + scope printed'   = ($log -match 'Signed in as an account in mock\.test - tenant ten-1' -and $log -notmatch 'don@mock' -and $log -match 'Scope: 2 enabled subscription\(s\)' -and $log -match 'Sub One  \(s1\)' -and $log -match 'Sub Two  \(s2\)')
    'other-tenant warning printed'      = ($log -match 'can also reach 1 other tenant' -and $log -match 'Connect-AzAccount -TenantId ten-2')
    'rawdata identity block'            = ($rawJson.meta.identity.account -eq 'an account in mock.test' -and $rawJson.meta.identity.accountMasked -eq $true -and $rawJson.meta.identity.tenantId -eq 'ten-1' -and @($rawJson.meta.identity.scopeSubscriptions).Count -eq 2)
    'per-sub pool counts printed'       = ($log -match 'Found 6 host pool\(s\) across 1 subscription\(s\)' -and $log -match 'Sub One : 6 pool\(s\)')
    'usage buckets csv in zip'          = (@($rawBucketsCsv).Count -eq 7 -and $rawBucketsCsv[1].ConcurrentUsers -eq '7' -and $rawBucketsCsv[0].SlotUtc -eq '2026-08-05T13:00:00Z')
    'no cmdlet-missing / skip errors'   = ($log -notmatch 'not recognized' -and $log -notmatch 'storage account\(s\) skipped \(slow')
    # ---- v0.21
    'family: one deployment, peak 50'       = ($null -ne $famDep -and @($famDep).Count -eq 1 -and $famDep.name -eq 'PoolB (slots merged: PoolB-slot-one + PoolB-Slot-Two)' -and $famDep.users.total -eq 50 -and $famDep.workload.vmSize -eq 'Standard_D8s_v5' -and $famDep.workload.disk.size -eq 512 -and @($m.deployments | Where-Object { $_.name -like 'PoolB-*' }).Count -eq 0)
    'family: review keeps both rows'        = ($rowB1.MergedInto -eq 'PoolB' -and $rowB2.MergedInto -eq 'PoolB' -and $rowPoolA.MergedInto -eq '' -and $rowB1.PeakUsers -eq '30' -and $rowB2.PeakUsers -eq '20' -and $rowB1.Hosts -eq '4' -and $rowB2.Hosts -eq '6' -and $rowPoolA.Hosts -eq '3' -and $rowEmpty.Hosts -eq '0')
    'family: table + rawdata'               = ($log -match 'BLUE/GREEN SLOT FAMILIES \(one deployment each' -and $log -match 'Blue/green slot families merged: 1 family \(2 slot pools\)' -and @($rawJson.slotFamilies).Count -eq 1 -and $rawJson.slotFamilies[0].family -eq 'PoolB' -and $rawJson.slotFamilies[0].hosts -eq 10 -and $rawJson.slotFamilies[0].peakConcurrentUsers -eq 50 -and $rawJson.slotFamilies[0].mau -eq 4 -and $rawJson.slotFamilies[0].merged -eq $true -and $rawJson.slotFamilies[0].actualMo -eq 680 -and $rawJson.slotFamilies[0].actualDisk -eq 180 -and (Get-Content /tmp/zipcheck/test-model-rawdata.json -Raw) -match '"peakAtUtc":\s*"2026-08-05T13:15:00Z"')   # raw text: ConvertFrom-Json turns ISO strings into local-time DateTimes
    'family: over-provisioned flag'         = ($rawJson.slotFamilies[0].flags -match 'over-provisioned: 10 hosts registered for a peak of 50 users \(25 per host\); 3 would carry it with 10% headroom' -and $rowB1.Flags -match 'over-provisioned: 4 hosts registered for a peak of 30 users \(25 per host\); 2 would carry it' -and $rowPoolA.Flags -notmatch 'over-provisioned')
    'family: description says merged'       = ($m.description -match '; 1 slot family merged$' -and $m.description.Length -le 60 -and $m.name.Length -le 30 -and $mNoMerge.description -match '^Generated from actuals, lookback \d+d, \d{4}-\d\d-\d\d$')
    'no-merge run: slots stay separate'     = (@($mNoMerge.deployments).Count -eq 5 -and @($mNoMerge.deployments | Where-Object { $_.name -eq 'PoolB-slot-one' }).Count -eq 1 -and @($mNoMerge.deployments | Where-Object { $_.name -like '*slots merged*' }).Count -eq 0 -and (@($csvNoMerge | Where-Object { $_.MergedInto })).Count -eq 0 -and $logNoMerge -match 'kept as separate deployments \(-NoSlotMerge\)')
    'tenant: peak 57 + 122 distinct users'  = ($log -match 'TENANT-WIDE, COUNTS ONLY: peak 57 concurrent user\(s\) at Wed Aug 5, 9:15 AM \(America/New_York\); 122 distinct user\(s\) connected in the 30-day lookback \(the per-pool MAU column adds to 126' -and $log -match '15 session host\(s\) registered' -and $rawJson.tenant.peakConcurrentUsers -eq 57 -and $rawJson.tenant.distinctUsers -eq 122 -and $rawJson.tenant.perPoolMauSum -eq 126 -and $rawJson.tenant.hostsRegistered -eq 15)
    'pii: no names, no sign-in, salted'     = ($rawJson.meta.identity.account -notmatch '@' -and (Get-Content /tmp/zipcheck/test-model-rawdata.json -Raw) -notmatch 'don@mock|user1|user2' -and $log -notmatch 'don@mock|user1|user2' -and $rawJson.meta.notes -match 'No user identifiers are exported' -and $run1.HashWs1Calls -eq 2)
    'pii: transcript header redacted'       = ($log -match '(?m)^Username: \[redacted\]' -and $log -match '(?m)^Machine: \[redacted\]' -and $log -notmatch '(?m)^RunAs User: (?!\[redacted\])')
    'cost: ActualVm/ActualDisk + disk flag' = ($rowB1.ActualMo -eq '380' -and $rowB1.ActualVm -eq '200' -and $rowB1.ActualDisk -eq '180' -and $rowB1.Flags -match 'OS disks are 47% of this pool.s bill' -and $rowB2.ActualMo -eq '300' -and $rowB2.Flags -notmatch 'OS disks are' -and $rowPoolA.ActualVm -eq '180.75' -and $rowPoolA.ActualDisk -eq '15')
    'discount: measured, printed, entered'  = ($log -match 'AZURE AGREEMENT DISCOUNT TO ENTER IN THE MODELER: 20%' -and $log -match 'compute meters: 20% under retail across 1 meter\(s\), 1507\.44 spend' -and $log -match 'OS disk meters: 20\.3% under retail across 1 meter\(s\), 306 spend' -and $log -match '1 meter\(s\) left out of the average' -and $m.globalSettings.enterpriseDiscount -eq 20 -and $rawJson.discount.enteredInModel -eq 20 -and $rawJson.discount.compute.discountPct -eq 20 -and @($rawJson.discount.meters).Count -eq 3 -and $run1.MeterCalls -eq 2 -and $log -match 'Meter-level cost query for subscription s2 was refused')
    'transport: ARM + LA retried once'      = ($run1.TenantCalls -eq 2 -and $log -match 'Azure call hit a transport error \(An error occurred while sending the request\.\) - waiting 3s, then trying again \(1 of 3\)' -and $log -match 'Log Analytics call hit a transport error \(The underlying connection was closed' -and $log -match 'can also reach 1 other tenant')
    # ---- v0.22
    'view: both recorded, refusal kept'     = (@($rawJson.costView).Count -eq 2 -and @($rawJson.costView | Where-Object { $_.scope -eq '/subscriptions/s1' -and $_.view -eq 'AmortizedCost' -and $null -eq $_.amortizedRefused }).Count -eq 1 -and @($rawJson.costView | Where-Object { $_.scope -like '*rg-anf' -and $_.view -eq 'ActualCost' -and $_.amortizedRefused -match 'Amortized cost is not supported' }).Count -eq 1)
    'view: ActualCost fallback is loud'     = ($log -match 'Cost view: ActualCost on 1 of 2 scope\(s\)' -and $log -match 'bills at ZERO on the VM' -and $log -match 'ActualCost: /subscriptions/s2/resourcegroups/rg-anf - Amortized refused: HTTP 400')
    'detail: hours + pricing model per VM'  = (@($rawJson.costDetail).Count -eq 5 -and @($rawJson.costDetail | Where-Object { $_.resourceId -like '*/virtualmachines/vm1' -and $_.pricingModel -eq 'Reservation' -and $_.chargeType -eq 'Usage' -and $_.quantity -eq 500 -and $_.cost -eq 40 -and $_.view -eq 'AmortizedCost' }).Count -eq 1 -and @($rawJson.costDetail | Where-Object { $_.pricingModel -eq 'SavingsPlan' -and $_.quantity -eq 300 }).Count -eq 2 -and @($rawJson.costDetail | Where-Object { $_.chargeType -eq 'UnusedSavingsPlan' }).Count -eq 1)
    'detail: printed by pricing model'      = ($log -match 'Billed hours pulled for 3 VM\(s\) in 2 scope\(s\)' -and $log -match 'Compute by pricing model \(USD, every VM in the session-host resource groups, hours from Usage rows\): OnDemand 60\.5 for 200 h; Reservation 40 for 500 h; SavingsPlan 80\.25 for 1740 h' -and $log -match 'Charge types in the billed-hours rows: UnusedSavingsPlan 1 row\(s\); Usage 4 row\(s\)' -and $log -match 'reservation and savings plan INVENTORY')
    'detail: refused grouping -> hours only' = (@($rawJson.costDetailStatus).Count -eq 2 -and @($rawJson.costDetailStatus | Where-Object { $_.scope -eq '/subscriptions/s1' -and $_.grouping -eq 'ResourceId+PricingModel+ChargeType' -and $_.ok -and $_.rows -eq 5 -and $null -eq $_.pricingModelRefused }).Count -eq 1 -and @($rawJson.costDetailStatus | Where-Object { $_.scope -like '*rg-anf' -and $_.grouping -eq 'ResourceId' -and $_.ok -and $_.view -eq 'ActualCost' -and $_.pricingModelRefused -match "ResourceId\+PricingModel\+ChargeType: HTTP 400" -and $_.pricingModelRefused -match "ResourceId\+PricingModel: HTTP 400" -and $_.pricingModelRefused -match 'LastValidValue' }).Count -eq 1 -and $run1.DetailChargeTypeCalls -eq 2)
    'ledger + review csv columns'           = ((($csv[0].PSObject.Properties.Name) -join ',') -match 'Pool,RG,Type,Exp,Region,VmSize,Hosts,Limit,Density,PerHostPeak,PeakUsers,MAU,Window,Days,Overtime,MergedInto,Flags,Assigned,Unavailable,Telemetry,ActualMo,ActualVm,ActualDisk,ActualBasis' -and (($ledger[0].PSObject.Properties.Name) -join ',') -match 'ThroughputMibps,VolumeQuotaGb,Volumes,SmbVolumes,ProfileVolumes,NetworkFeatures,Classification')
    # ---- v0.23
    'netapp: in the cost filter'            = (@($run1.CostFilterSvcs).Count -eq 3 -and ($run1.CostFilterSvcs -contains 'Azure NetApp Files') -and ($run1.CostFilterSvcs -contains 'Virtual Machines') -and ($run1.CostFilterSvcs -contains 'Storage'))
    'netapp: pool2 rolled up from volumes'  = ($lAnf2.ActualMo -eq '55.5' -and $lAnf2.ProvisionedGb -eq '4096' -and $lAnf2.BillingUnit -match 'capacity pool')
    'netapp: volume detail on the ledger'   = ($lAnf.VolumeQuotaGb -eq '2048' -and $lAnf.Volumes -eq '1' -and $lAnf.SmbVolumes -eq '1' -and $lAnf.ProfileVolumes -eq '1' -and $lAnf.NetworkFeatures -eq 'Standard' -and $lAnf.Notes -match 'anfprof \(2048 GB quota\)' -and $lAnf2.VolumeQuotaGb -eq '3584' -and $lAnf2.Volumes -eq '4' -and $lAnf2.SmbVolumes -eq '3' -and $lAnf2.ProfileVolumes -eq '1' -and $lAnf2.NetworkFeatures -eq 'Basic, Standard' -and $lAnf2.Notes -match 'app-nfs \(512 GB quota, not SMB\)' -and $lAnf2.Notes -match 'capacity pool shared with 1 non-SMB volume' -and $lAnf2.Notes -match '1 of 3 SMB volumes named for profiles')
    'netapp: one UPD volume is not Profiles' = ($lAnf.Classification -eq 'Profiles' -and $lAnf2.Classification -eq 'Unknown' -and $lAnf2.Evidence -eq 'none')
    'hours: over-month VM reported'         = ($log -match '1 VM\(s\) report more billed hours than the month holds \(\d+ h; the most is 1440 h\), every one with SavingsPlan hours on it' -and $rawJson.hoursInMonth -ge 672 -and $rawJson.hoursInMonth -le 744 -and $log -match 'hoursInMonth is recorded so a reader caps')
    'hosts: assigned + unavailable counts'  = ($rowPoolA.Assigned -eq '' -and $rowPoolA.Unavailable -eq '1' -and $rowTiny.Unavailable -eq '0' -and $rowEmpty.Telemetry -eq 'empty' -and @($rawJson.hostStatus | Where-Object { $_.poolId -eq $poolAId.ToLower() -and $_.hosts -eq 3 -and $_.assigned -eq 1 -and $_.statuses.Unavailable -eq 1 -and $_.statuses.Available -eq 2 }).Count -eq 1 -and (Get-Content /tmp/zipcheck/test-model-rawdata.json -Raw) -notmatch 'assignedUser')
    # ---- v0.23.1
    'timeout: stats asked once, share named' = ($run1.BigStatsCalls -eq 1 -and $log -match 'Azure did not finish sizing share stgen/bigprofiles inside its 100 s limit' -and $log -notmatch 'transport error \(The request was canceled' -and $log -match 'Storage census: 3 account\(s\) found, 1 with no file service \(not checked\), 0 blocked by the token failure, 0 skipped \(slow/unreadable\), 6 candidate store\(s\), 3 sized, 3 without a size \(1 share\(s\) Azure could not size inside 100 s: stgen/bigprofiles\)' -and $lBig.UsedGb -eq '' -and $lBig.UsedSource -eq '' -and $lBig.ProvisionedGb -eq '5120' -and $lBig.Classification -eq 'Profiles' -and $rawJson.throttle.clientTimeouts -eq 2 -and @($rawJson.throttle.sharesNotSizedInTime).Count -eq 1 -and $rawJson.throttle.sharesNotSizedInTime[0] -eq 'stgen/bigprofiles')
    'timeout: ordinary call tried once more' = ($run1.ProfListCalls -eq 2 -and $log -match "Azure Files call outlived the Azure client's 100 s limit \(The request was canceled due to the configured HttpClient\.Timeout of 100 seconds elapsing\.\) - Azure was still working on it; trying once more \(1 of 1\)" -and $lProf.UsedGb -eq '400' -and $lProf.UsedSource -eq 'stats' -and ([regex]::Matches($log, 'trying once more')).Count -eq 1)
    'metric first: one call per account'    = ($run1.MetricMapCalls -eq 2 -and $lUser.UsedGb -eq '150' -and $lUser.UsedSource -eq 'metrics' -and $lMsix.UsedGb -eq '200' -and $lMsix.UsedSource -eq 'stats' -and (@($ledger | Where-Object { $_.Share -eq 'data' }).Count -eq 0) -and $log -match '3 storage account\(s\) in scope\. Share sizes come from the FileCapacity metric')
    'telemetry: why a pool has none'        = ($rowPoolA.Telemetry -eq 'logs' -and $rowTiny.Telemetry -eq 'no-setting' -and $rowTiny.Flags -match 'no telemetry \(users set to 1\): no diagnostic setting on the host pool' -and $rowSingle.Telemetry -eq 'no-connection-category' -and $rowSingle.Flags -match 'does not include the Connection log category' -and $row2PoolA.Telemetry -eq 'not-collected' -and @($rawJson.telemetry.poolDiagnostics).Count -eq 6 -and @($rawJson.telemetry.poolDiagnostics | Where-Object { $_.poolId -eq $poolSingleId.ToLower() -and $_.settings -eq 1 -and $_.workspaceSettings -eq 1 -and $_.connectionEnabled -eq $false }).Count -eq 1 -and @($rawJson.telemetry.poolDiagnostics | Where-Object { $_.poolId -eq $poolAId.ToLower() -and $_.settings -eq 2 -and $_.connectionEnabled -eq $true }).Count -eq 1)
}
$fail = 0
foreach ($k in $checks.Keys) {
    if ($checks[$k]) { Write-Host "PASS  $k" -ForegroundColor Green }
    else { Write-Host "FAIL  $k" -ForegroundColor Red; $fail++ }
}
if ($fail -eq 0) { Write-Host "`nALL CHECKS PASSED" -ForegroundColor Green } else { Write-Host "`n$fail CHECK(S) FAILED" -ForegroundColor Red; exit 1 }
