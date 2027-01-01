# Temporary: one line on machine load every 30 seconds. Names and counts only.
$ErrorActionPreference = 'Continue'
function Raw {
  $t = @{}
  Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object { $_.Name -notin '_Total', 'Idle' } | ForEach-Object {
    $n = $_.Name -replace '#\d+$', ''
    $t["$n|$($_.IDProcess)"] = [double]$_.PercentProcessorTime
  }
  $t
}
$cores = [Environment]::ProcessorCount
$before = Raw; $clock = [Diagnostics.Stopwatch]::StartNew()
while ($true) {
  Start-Sleep -Seconds 30
  $now = Raw; $secs = $clock.Elapsed.TotalSeconds; $clock.Restart()
  $use = @{}; $count = @{}; $all = 0
  foreach ($k in $now.Keys) {
    $n = $k.Split('|')[0]; $count[$n] = 1 + $count[$n]
    $old = if ($before.ContainsKey($k)) { $before[$k] } else { 0 }
    $d = [Math]::Max(0, $now[$k] - $old) / 1e7; $use[$n] = $d + $use[$n]; $all += $d
  }
  $before = $now
  $sys = Get-CimInstance Win32_PerfFormattedData_PerfOS_System
  $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
  $disk = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
  $mem = (Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024
  $roots = @(Get-CimInstance Win32_Process -Filter "Name='msedge.exe' OR Name='chrome.exe'" | Where-Object { $_.CommandLine -notmatch '--type=' })
  $driven = @($roots | Where-Object { $_.CommandLine -match 'remote-debugging|enable-automation' }).Count
  $top = ($use.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8 | ForEach-Object {
    '{0}x{1}={2:N0}%' -f $_.Key, $count[$_.Key], (100 * $_.Value / $secs / $cores) }) -join ' '
  'LOAD {0:HH:mm:ss} cpu={1}% seen={2:N0}% queue={3} free={4:N0}MB diskq={5} procs={6} browsers={7} driven={8} | {9}' -f (Get-Date), $cpu.PercentProcessorTime, (100 * $all / $secs / $cores), $sys.ProcessorQueueLength, $mem, $disk.CurrentDiskQueueLength, $now.Count, $roots.Count, $driven, $top
}
