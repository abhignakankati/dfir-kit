# Run as Administrator inside the isolated Windows VM ONLY (after snapshot clean-base).
# Use -Stage Plant before running Mode A to preserve Event 4625/4720, then -Stage Clear for Event 1102.
param(
    [ValidateSet("All", "Plant", "Clear")]
    [string]$Stage = "All"
)

$ErrorActionPreference = "Continue"

if ($Stage -in @("All", "Plant")) {
    Write-Host "[1/7] Creating C:\TestLab and harmless EICAR test file..."
    New-Item -ItemType Directory -Force -Path "C:\TestLab" | Out-Null
    $eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}' + '$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    Set-Content -Path "C:\TestLab\eicar.txt" -Value $eicar -NoNewline -Encoding ASCII

    Write-Host "[2/7] Adding Run key persistence (TestUpdater)..."
    reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v TestUpdater /t REG_SZ /d "C:\Windows\System32\calc.exe" /f

    Write-Host "[3/7] Creating scheduled task (TestTask)..."
    schtasks /create /tn TestTask /tr calc.exe /sc daily /st 09:00 /f

    Write-Host "[4/7] Simulating brute force (8x Event 4625)..."
    1..8 | ForEach-Object { net use \\127.0.0.1\IPC$ /user:fakeuser wrongpass 2>$null }

    Write-Host "[5/7] Creating test service (TestSvc -> Event 7045)..."
    sc.exe create TestSvc binPath= "C:\Windows\System32\calc.exe"

    Write-Host "[6/7] Creating test user (TestAttacker -> Event 4720)..."
    net user TestAttacker "P@ssw0rd123!" /add
}

if ($Stage -in @("All", "Clear")) {
    Write-Host "[7/7] Clearing Security log (Event 1102)..."
    wevtutil cl Security
}

Write-Host "Done! Stage '$Stage' complete."
