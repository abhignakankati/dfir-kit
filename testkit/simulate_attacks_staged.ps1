<#
 simulate_attacks_staged.ps1  -  SAFE lab attack simulation, split in two stages.
 Run ONLY inside the isolated Windows test VM, as Administrator, after taking a snapshot.

 Why two stages?  The original script clears the Security log (Event 1102) as its last
 step. That also ERASES the brute-force (4625) and new-user (4720) events, so those two
 detections can never be seen. Splitting it lets you test every detection.

   .\simulate_attacks_staged.ps1 -Stage Plant   # steps 1-6 (nothing is erased)
   .\simulate_attacks_staged.ps1 -Stage Clear   # step 7 only (clears Security log)
   .\simulate_attacks_staged.ps1 -Stage Cleanup # removes everything this script created
#>
param([Parameter(Mandatory=$true)][ValidateSet("Plant","Clear","Cleanup")][string]$Stage)

$ErrorActionPreference = "Continue"
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "ERROR: run PowerShell as Administrator." -ForegroundColor Red; exit 1
}

if ($Stage -eq "Plant") {
    Write-Host "[1/6] EICAR test file in C:\TestLab (harmless; Defender may delete it - see guide)"
    New-Item -ItemType Directory -Force -Path "C:\TestLab" | Out-Null
    $eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    Set-Content -Path "C:\TestLab\eicar.txt" -Value $eicar -NoNewline -Encoding ASCII

    Write-Host "[2/6] Run key persistence (TestUpdater)"
    reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestUpdater /t REG_SZ /d "C:\Windows\System32\calc.exe" /f

    Write-Host "[3/6] Scheduled task (TestTask)"
    schtasks /create /tn TestTask /tr calc.exe /sc daily /st 09:00 /f

    Write-Host "[4/6] Brute force: 8 failed logons (Event 4625)"
    1..8 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeuser wrongpass 2>$null }

    Write-Host "[5/6] Test service (TestSvc -> Event 7045)"
    sc.exe create TestSvc binPath= "C:\Windows\System32\calc.exe"

    Write-Host "[6/6] Test user (TestAttacker -> Event 4720)"
    net user TestAttacker "P@ssw0rd123!" /add

    Write-Host "`nPLANTED. Wait 2-3 minutes (lets registry/event logs flush to disk), then run the kit." -ForegroundColor Green
}
elseif ($Stage -eq "Clear") {
    Write-Host "[7] Clearing the Security log (Event 1102)"
    wevtutil cl Security
    Write-Host "CLEARED. Brute-force and new-user events are now gone - that is expected." -ForegroundColor Yellow
}
else {
    Write-Host "Cleaning up lab artifacts..."
    reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestUpdater /f 2>$null
    schtasks /delete /tn TestTask /f 2>$null
    sc.exe delete TestSvc 2>$null
    net user TestAttacker /delete 2>$null
    Remove-Item -Recurse -Force "C:\TestLab" -ErrorAction SilentlyContinue
    Write-Host "Done. (Reverting to the clean-base snapshot is still the safest cleanup.)" -ForegroundColor Green
}
