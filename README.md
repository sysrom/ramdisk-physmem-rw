# Microsoft Ramdisk.sys Arbitrary Physical Memory Read/Write PoC

PoC for a Windows `ramdisk.sys` vulnerability.
Tested on Windows 11 25H2 and Windows 10 22H2; the vulnerability remains exploitable on the latest versions of Windows (unless Microsoft has updated the ramdisk).

## Vulnerability

`IOCTL_CREATE_RAMDISK` (`0x240000`) accepts a caller-controlled base PFN for physical-memory-backed ramdisks without sufficient validation. Operations on the resulting device can access physical memory outside the intended region, allowing local physical-memory reads and writes. 
~~Another one driver mapper~~

## PoC
Requirements: The ramdisk service must be running, and ReportDetectedDevice must be enabled. PoC must be run as an administrator(goodbye LPE).
```
reg add "HKLM\SYSTEM\CurrentControlSet\Services\ramdisk\Parameters" /v ReportDetectedDevice /t REG_DWORD /d 1
sc start ramdisk
```

The PoC creates a malicious ramdisk, uses Superfetch for VA-to-PA translation, and resolves `ExAllocatePool2` in `ntoskrnl.exe`.

```text
Ramdisk_PoC.exe r
Ramdisk_PoC.exe w
```

- `r`: read and print 20 bytes from `ExAllocatePool2`.
- `w`: overwrite its first byte with `0xCC`.

