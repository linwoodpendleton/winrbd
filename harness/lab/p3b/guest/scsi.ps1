# SPDX-License-Identifier: MIT
# scsi.ps1 - E4: SCSI commands straight to the winrbd disk, and the flush-barrier check under back-pressure. One mode per call; every result is a
# "P3B-LAB <step> INFO|PASS|FAIL ..." line. Needs an elevated Windows PowerShell 5.1 (it compiles a few lines of C# with Add-Type).
#
#   scsi.ps1 sync [-Sixteen]                 SYNCHRONIZE CACHE(10) (or (16)) as an SCSI pass-through: status, sense, milliseconds
#   scsi.ps1 unmap -Lba N -Count N           UNMAP with one descriptor of Count blocks at Lba; status, sense, milliseconds. A descriptor above the cap of
#                                            the block-limits page must give ILLEGAL REQUEST 26h/00h (design 7.6); inside the cap it must end GOOD
#   scsi.ps1 barrier -OffsetMB N -Writes W -SizeKB K     W overlapped write-through writes of K KiB (each filled with the byte (index + 1)), at OffsetMB + index * K KiB,
#                                            then one SYNCHRONIZE CACHE issued while they are still in flight. The driver holds back the writes for which it has no bounce
#                                            slot; the barrier says the flush completes after every write issued before it. Prints the completion order and times, and
#                                            the expected SHA-256 of every write (python-free: the host compares them with the cluster after the guest is killed).
#                                            -Stream prints a line "DONE <index|S> <ms>" the moment a request completes (the host kills the guest after some of them)
#   scsi.ps1 rangehash -OffsetMB N -Writes W -SizeKB K   the SHA-256 of what the barrier mode wrote, read back through the disk (a control)
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet('sync', 'unmap', 'barrier', 'rangehash')][string]$Mode,
    [uint64]$Lba = 0, [uint64]$Count = 0, [switch]$Sixteen,
    [uint64]$OffsetMB = 256, [int]$Writes = 32, [int]$SizeKB = 1024, [int]$Disk = -1, [switch]$Stream
)
$ErrorActionPreference = 'Stop'
function Say($step, $s) { "P3B-LAB $step INFO $s" }
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class WrbScsi
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr inb, uint inlen, IntPtr outb, uint outlen, out uint ret, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteFile(SafeFileHandle h, IntPtr buf, uint len, IntPtr written, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadFile(SafeFileHandle h, IntPtr buf, uint len, out uint read, IntPtr ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateIoCompletionPort(IntPtr file, IntPtr port, UIntPtr key, uint threads);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetQueuedCompletionStatus(IntPtr port, out uint bytes, out UIntPtr key, out IntPtr ov, uint ms);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint prot);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualFree(IntPtr addr, UIntPtr size, uint type);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFilePointerEx(SafeFileHandle h, long dist, out long newpos, uint method);

    const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000, FILE_SHARE_RW = 3, OPEN_EXISTING = 3;
    const uint FILE_FLAG_OVERLAPPED = 0x40000000, FILE_FLAG_NO_BUFFERING = 0x20000000, FILE_FLAG_WRITE_THROUGH = 0x80000000;
    const uint IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x4D014;
    const int SPTD_SIZE = 56, SENSE_OFF = 64, SENSE_LEN = 32, TOTAL = 96;   // header (x64: 56 bytes), filler, 32 bytes of sense

    static SafeFileHandle Open(int disk, bool overlapped)
    {
        uint fl = overlapped ? (FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH) : 0;
        SafeFileHandle h = CreateFileW(@"\\.\PhysicalDrive" + disk, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_RW, IntPtr.Zero, OPEN_EXISTING, fl, IntPtr.Zero);
        if (h.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "cannot open PhysicalDrive" + disk);
        return h;
    }

    // the request block, in unmanaged memory, for one pass-through: cdb, direction (0 = out, 1 = in, 2 = none), data
    static IntPtr Build(byte[] cdb, byte dir, IntPtr data, uint dlen, uint timeoutS)
    {
        IntPtr p = Marshal.AllocHGlobal(TOTAL);
        for (int i = 0; i < TOTAL; i++) Marshal.WriteByte(p, i, 0);
        Marshal.WriteInt16(p, 0, (short)SPTD_SIZE);                 // Length
        Marshal.WriteByte(p, 6, (byte)cdb.Length);                   // CdbLength
        Marshal.WriteByte(p, 7, (byte)SENSE_LEN);                    // SenseInfoLength
        Marshal.WriteByte(p, 8, dir == 0 ? (byte)0 : dir == 1 ? (byte)1 : (byte)2);   // DataIn: 0 out, 1 in, 2 unspecified
        Marshal.WriteInt32(p, 12, (int)dlen);                        // DataTransferLength
        Marshal.WriteInt32(p, 16, (int)timeoutS);                    // TimeOutValue
        Marshal.WriteInt64(p, 24, data.ToInt64());                   // DataBuffer
        Marshal.WriteInt32(p, 32, SENSE_OFF);                        // SenseInfoOffset
        for (int i = 0; i < cdb.Length; i++) Marshal.WriteByte(p, 36 + i, cdb[i]);
        return p;
    }

    static string Describe(IntPtr p, bool ok, int err)
    {
        byte st = Marshal.ReadByte(p, 2);
        StringBuilder sb = new StringBuilder();
        sb.Append("ioctl=" + (ok ? "ok" : "err" + err) + " scsi_status=0x" + st.ToString("x2"));
        byte k = (byte)(Marshal.ReadByte(p, SENSE_OFF + 2) & 0xf);
        if (st != 0) sb.Append(" sense=" + k + "/" + Marshal.ReadByte(p, SENSE_OFF + 12).ToString("x2") + "/" + Marshal.ReadByte(p, SENSE_OFF + 13).ToString("x2"));
        return sb.ToString();
    }

    // one synchronous pass-through; returns "ioctl=... scsi_status=... ms=..."
    public static string Pass(int disk, byte[] cdb, byte dir, byte[] data, uint timeoutS, out bool good)
    {
        IntPtr d = IntPtr.Zero;
        uint dlen = 0;
        if (data != null) { dlen = (uint)data.Length; d = Marshal.AllocHGlobal(data.Length); Marshal.Copy(data, 0, d, data.Length); }
        IntPtr p = Build(cdb, dir, d, dlen, timeoutS);
        try
        {
            using (SafeFileHandle h = Open(disk, false))
            {
                uint ret;
                Stopwatch sw = Stopwatch.StartNew();
                bool ok = DeviceIoControl(h, IOCTL_SCSI_PASS_THROUGH_DIRECT, p, (uint)TOTAL, p, (uint)TOTAL, out ret, IntPtr.Zero);
                int err = Marshal.GetLastWin32Error();
                sw.Stop();
                good = ok && Marshal.ReadByte(p, 2) == 0;
                return Describe(p, ok, err) + " ms=" + sw.Elapsed.TotalMilliseconds.ToString("F1");
            }
        }
        finally { Marshal.FreeHGlobal(p); if (d != IntPtr.Zero) Marshal.FreeHGlobal(d); }
    }

    static void Be32(byte[] b, int o, uint v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }
    static void Be64(byte[] b, int o, ulong v) { Be32(b, o, (uint)(v >> 32)); Be32(b, o + 4, (uint)v); }

    public static string Sync(int disk, bool sixteen, out bool good)
    {
        byte[] cdb = sixteen ? new byte[16] : new byte[10];
        cdb[0] = sixteen ? (byte)0x91 : (byte)0x35;
        return Pass(disk, cdb, 2, null, 120, out good);
    }

    public static string Unmap(int disk, ulong lba, ulong count, out bool good)
    {
        byte[] data = new byte[24];
        data[1] = 22; data[3] = 16;                                  // UNMAP data length, block descriptor data length
        Be64(data, 8, lba); Be32(data, 16, (uint)count);
        byte[] cdb = new byte[10];
        cdb[0] = 0x42; cdb[7] = 0; cdb[8] = 24;
        return Pass(disk, cdb, 0, data, 600, out good);
    }

    // W overlapped writes of size bytes, write i at offset + i * size, filled with byte (i + 1); then one SYNCHRONIZE CACHE; report the completion order.
    public static string Barrier(int disk, ulong offset, int writes, int size, bool stream, out bool good)
    {
        good = false;
        StringBuilder sb = new StringBuilder();
        SafeFileHandle h = Open(disk, true);
        IntPtr port = CreateIoCompletionPort(h.DangerousGetHandle(), IntPtr.Zero, UIntPtr.Zero, 0);
        if (port == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "CreateIoCompletionPort");
        int n = writes + 1;
        IntPtr[] ov = new IntPtr[n];
        IntPtr[] buf = new IntPtr[writes];
        for (int i = 0; i < n; i++) { ov[i] = Marshal.AllocHGlobal(32); for (int j = 0; j < 32; j++) Marshal.WriteByte(ov[i], j, 0); }
        for (int i = 0; i < writes; i++)
        {
            buf[i] = VirtualAlloc(IntPtr.Zero, (UIntPtr)(uint)size, 0x3000, 0x04);
            if (buf[i] == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "VirtualAlloc");
            for (int j = 0; j < size; j += 8) Marshal.WriteInt64(buf[i], j, 0x0101010101010101L * (i + 1));
            ulong off = offset + (ulong)i * (ulong)size;
            Marshal.WriteInt32(ov[i], 16, (int)(off & 0xffffffffUL)); Marshal.WriteInt32(ov[i], 20, (int)(off >> 32));
        }
        byte[] cdb = new byte[10]; cdb[0] = 0x35;
        IntPtr sp = Build(cdb, 2, IntPtr.Zero, 0, 600);
        Stopwatch sw = Stopwatch.StartNew();
        double[] tsub = new double[n];
        int pending = 0, failed = 0;
        for (int i = 0; i < writes; i++)
        {
            tsub[i] = sw.Elapsed.TotalMilliseconds;
            if (!WriteFile(h, buf[i], (uint)size, IntPtr.Zero, ov[i]))
            {
                int e = Marshal.GetLastWin32Error();
                if (e != 997) { failed++; sb.Append("write " + i + " submit error " + e + "\n"); continue; }
            }
            pending++;
        }
        tsub[writes] = sw.Elapsed.TotalMilliseconds;
        uint ret;
        if (!DeviceIoControl(h, IOCTL_SCSI_PASS_THROUGH_DIRECT, sp, (uint)TOTAL, sp, (uint)TOTAL, out ret, ov[writes]))
        {
            int e = Marshal.GetLastWin32Error();
            if (e != 997) { failed++; sb.Append("sync submit error " + e + "\n"); } else pending++;
        }
        else pending++;
        double submitted = sw.Elapsed.TotalMilliseconds;
        List<int> order = new List<int>();
        double[] tdone = new double[n];
        int syncRank = -1;
        int got = 0;
        while (got < pending)
        {
            uint bytes; UIntPtr key; IntPtr o;
            if (!GetQueuedCompletionStatus(port, out bytes, out key, out o, 600000))
            {
                int e = Marshal.GetLastWin32Error();
                if (o == IntPtr.Zero) { sb.Append("completion wait error " + e + "\n"); failed++; break; }
                int idx0 = Array.IndexOf(ov, o); if (idx0 >= 0) { failed++; sb.Append("request " + idx0 + " failed, error " + e + "\n"); tdone[idx0] = sw.Elapsed.TotalMilliseconds; order.Add(idx0); }
                got++; continue;
            }
            int idx = Array.IndexOf(ov, o);
            tdone[idx] = sw.Elapsed.TotalMilliseconds;
            if (stream) { Console.WriteLine("DONE " + (idx == writes ? "S" : idx.ToString()) + " " + tdone[idx].ToString("F1")); Console.Out.Flush(); }
            if (idx == writes) syncRank = order.Count;
            order.Add(idx);
            got++;
        }
        int after = 0; double lastWrite = 0, firstWrite = double.MaxValue;
        for (int i = 0; i < writes; i++)
        {
            if (syncRank >= 0 && order.IndexOf(i) > syncRank) after++;
            if (tdone[i] > lastWrite) lastWrite = tdone[i];
            if (tdone[i] < firstWrite) firstWrite = tdone[i];
        }
        string st = Marshal.ReadByte(sp, 2).ToString("x2");
        sb.Append("writes=" + writes + " size=" + size + " submitted_in_ms=" + submitted.ToString("F1") + " first_write_done_ms=" + firstWrite.ToString("F1") + " last_write_done_ms=" + lastWrite.ToString("F1") +
                  " sync_done_ms=" + tdone[writes].ToString("F1") + " sync_scsi_status=0x" + st + " sync_rank=" + syncRank + "_of_" + n + " writes_completed_after_the_sync=" + after + " failed=" + failed + "\n");
        sb.Append("order=" + string.Join(",", order.ConvertAll(x => x == writes ? "S" : x.ToString()).ToArray()) + "\n");
        // the expected SHA-256 of every write: size bytes of the value (index + 1)
        using (SHA256 sha = SHA256.Create())
        {
            for (int i = 0; i < writes; i++)
            {
                byte[] one = new byte[size];
                for (int j = 0; j < size; j++) one[j] = (byte)(i + 1);
                ulong off = offset + (ulong)i * (ulong)size;
                sb.Append("expect " + off + ":" + size + " " + BitConverter.ToString(sha.ComputeHash(one)).Replace("-", "").ToLower() + "\n");
            }
        }
        good = (failed == 0 && syncRank == n - 1 && after == 0 && Marshal.ReadByte(sp, 2) == 0);
        for (int i = 0; i < writes; i++) VirtualFree(buf[i], UIntPtr.Zero, 0x8000);
        for (int i = 0; i < n; i++) Marshal.FreeHGlobal(ov[i]);
        Marshal.FreeHGlobal(sp);
        h.Dispose();
        return sb.ToString();
    }
}
'@
function Winrbd { Get-Disk | Where-Object { $_.FriendlyName -like 'WINRBD*' -or $_.Model -like 'WINRBD*' -or $_.Manufacturer -like 'WINRBD*' } | Select-Object -First 1 }
if ($Disk -lt 0) { $d = Winrbd; if (-not $d) { "P3B-LAB $Mode FAIL no WINRBD disk"; exit 1 }; $Disk = $d.Number }
$good = $false
switch ($Mode) {
    'sync' {
        $r = [WrbScsi]::Sync($Disk, [bool]$Sixteen, [ref]$good); Say sync $r
        if ($good) { 'P3B-LAB sync PASS SYNCHRONIZE CACHE ended GOOD' } else { 'P3B-LAB sync FAIL SYNCHRONIZE CACHE did not end GOOD'; exit 1 }
    }
    'unmap' {
        $r = [WrbScsi]::Unmap($Disk, $Lba, $Count, [ref]$good); Say unmap ("lba $Lba count $Count : $r")
        if ($good) { 'P3B-LAB unmap PASS ended GOOD' } else { 'P3B-LAB unmap INFO did not end GOOD (a refusal is the expected answer above the cap: read the sense)' }
    }
    'barrier' {
        $r = [WrbScsi]::Barrier($Disk, $OffsetMB * 1MB, $Writes, $SizeKB * 1KB, [bool]$Stream, [ref]$good)
        $r -split "`r?`n" | Where-Object { $_ } | ForEach-Object { Say barrier $_ }
        if ($good) { 'P3B-LAB barrier PASS the flush completed after every write issued before it' } else { 'P3B-LAB barrier FAIL see the lines above'; exit 1 }
    }
    'rangehash' {
        # a control: read the same ranges back through the disk and hash them
        $h = & 'C:\lab\p3b\bin\rbdsmoke.exe' hash --disk $Disk --ranges (((0..($Writes - 1)) | ForEach-Object { '{0}:{1}' -f (($OffsetMB * 1MB) + $_ * $SizeKB * 1KB), ($SizeKB * 1KB) }) -join ',') --io 0 --step rangehash
        $h | ForEach-Object { Say rangehash $_ }
    }
}
