# Tools (not stored in Git)

All third-party binaries and KAPE config files under `tools/` (everything except this `README.md`) are ignored by `.gitignore`. Share them privately and keep this table up to date so both laptops and VMs use the **same versions**.

| Tool | Version | Source | Folder | Used by |
|------|---------|--------|--------|---------|
| WinPmem | go-winpmem_amd64_1.0-rc2_signed | GitHub: Velocidex/WinPmem releases | `tools/winpmem/` | `modules/memory.py` (`resolve_winpmem` auto-detects `*.exe` and invokes `acquire`) |
| KAPE | 1.3.0.2 | Kroll website (free registration) | `tools/kape/` | `modules/artifacts.py` (`!BasicCollection`) |
| Volatility 3 (optional) | 2.x CLI (`vol`) | GitHub: volatilityfoundation/volatility3 | On `PATH` | `modules/memory.py` (`analyze_memory_dump`, skipped cleanly if absent) |
| Ventoy | Ventoy-1.1.19 | ventoy.net | USB drive | Mode B |
| Linux live ISO | (Ubuntu/Debian version) | distro website | Ventoy USB | Mode B |
| Portable Python (optional) | 3.11+ embeddable | python.org | `python/` | `RUN_ME.bat` |

SHA-256 of each downloaded file (verify with `Get-FileHash -Algorithm SHA256 <file>`):

| File | SHA-256 |
|------|---------|
| `go-winpmem_amd64_1.0-rc2_signed.exe` | `86691bb4af2c17dd9ec4834c04a99ad51e04f780a07d1b05bc382a5d1892e0c4` |
| `kape.exe` | `6167472179d0b5b028560dcc84ea1a2e3cb2d7128dd18e4e9278263b86a4318b` |
| `ventoy-1.1.19-windows.zip` | `08c5b2ffabcb81da89eb24fc3607842cb58ada3ee67579f16682208aef685b00` |
