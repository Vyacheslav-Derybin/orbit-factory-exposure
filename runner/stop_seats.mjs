import { execFileSync } from "node:child_process";
const script = `
$procs = Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'node.exe' -and $_.CommandLine -match 'band-work' -and $_.CommandLine -match 'seat\\.ts' }
foreach ($p in $procs) { try { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } catch {} }
Write-Output ("stopped " + $procs.Count + " seat process(es)")
`;
console.log(execFileSync("powershell.exe", ["-NoProfile", "-Command", script], { encoding: "utf8" }).trim());
