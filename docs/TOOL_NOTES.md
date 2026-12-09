# Tool notes (Person 2)

Record the exact commands that worked, with screenshots in `docs/screenshots/`. Template:

## WinPmem
- Version / file name:
- Command that worked (run as Administrator):
  ```
  winpmem.exe <output path>
  ```
- Dump size / time taken:
- Problems and fixes (antivirus, driver, wrong version):

## KAPE
- Version:
- Command that worked:
  ```
  kape.exe --tsource C: --tdest <case>\artifacts --target !BasicCollection
  ```
- Folder structure produced (confirm hives and `.evtx` are under `artifacts/C/...`):
- Optional extra target for browsers: `WebBrowsers`
- Problems and fixes:

## Built-in Windows commands (volatile data)
| File | Command |
|------|---------|
| processes.txt | `tasklist /v` |
| connections.txt | `netstat -ano` |
| network_config.txt | `ipconfig /all` |
| logged_in_users.txt | `query user` |
| scheduled_tasks.txt | `schtasks /query /fo LIST /v` |
| services.txt | `sc query state= all` |
| local_users.txt | `net user` |

## Ventoy / Mode B
- Ventoy version, ISO used:
- Disk name seen in the live system (`lsblk`):
- Mount command:
  ```
  sudo mount -t ntfs-3g -o ro,norecover /dev/sdXN /mnt/target
  ```
- Limits noticed: BitLocker, Secure Boot, hibernated/dirty NTFS volumes (Fast Startup).