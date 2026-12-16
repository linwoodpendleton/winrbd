// SPDX-License-Identifier: MIT
// wrbverify.cs - LAB TOOL (Phase 5 part A, step 2): a verified read / write workload for the system disk of a throwaway guest.
//
// What it does: it makes a file on the disk under test, fills it with blocks whose every byte follows from (block number, generation, seed), and then,
// with several threads, writes new generations of random blocks (runs of 1 to 4 blocks) and reads random blocks back and compares them byte by byte
// with what the in-memory table says the block must hold. A scanner thread reads the whole file again and again in order, so that data written long before
// a fault is checked after it. The main file is opened with FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH: every operation goes to the disk driver (no cache
// answers a read). A second, memory-mapped file (--mmap-mb) is written and read through a mapped view: its pages are written by the memory manager's
// modified page writer and read back by page faults, which is paging I/O of the disk under test (it is what the paging-path runs of design 30.9 H1 want).
//
// A write that FAILS (a Win32 error) leaves the block "uncertain": a later read may find the old or the new generation (never anything else) and the table follows
// what was read. A read that finds neither is a MISMATCH, which is the verdict that matters: data the disk acknowledged is not what the disk returns.
//
// Output: one line per second on stdout and in --log (UTC time, ops, MB/s, the slowest operation of the second in ms, errors, mismatches), every error and
// every mismatch with its block and what was found, and a final line "RESULT ...". The exit code is 0 only when there was no mismatch and the final scan was clean.
// Build (in the guest): csc /unsafe /optimize /out:wrbverify.exe wrbverify.cs
//
// Usage: wrbverify.exe --file C:\lab\p5\data.bin --size-mb 2048 --block-kb 64 --threads 4 --secs 600 [--mmap-mb 512 --mmap-threads 2] [--seed N]
//                      [--log FILE] [--stop-file FILE] [--no-scan] [--max-run 4] [--init-only]
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

static unsafe class Native
{
    public const uint GENERIC_READ = 0x80000000, GENERIC_WRITE = 0x40000000;
    public const uint FILE_SHARE_RW = 3, OPEN_ALWAYS = 4;
    public const uint FILE_FLAG_NO_BUFFERING = 0x20000000, FILE_FLAG_WRITE_THROUGH = 0x80000000;
    public const uint MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, PAGE_READWRITE = 4;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool ReadFile(IntPtr h, IntPtr buf, uint n, out uint got, ref NativeOverlapped ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteFile(IntPtr h, IntPtr buf, uint n, out uint put, ref NativeOverlapped ov);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetFilePointerEx(IntPtr h, long dist, out long newPos, uint method);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetEndOfFile(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool SetFileValidData(IntPtr h, long n);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint prot);
}

// The content of block k at generation g: a 16 byte header (magic, k, g, seed) and a xorshift64* stream seeded from (seed, k, g) for the rest.
static unsafe class Pattern
{
    public const uint Magic = 0x56425257; // "WRBV"

    static ulong Mix(ulong x)
    {
        x ^= x >> 33; x *= 0xff51afd7ed558ccdUL; x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53UL; x ^= x >> 33;
        return x;
    }

    public static void Fill(byte* p, int len, uint k, uint g, uint seed)
    {
        uint* h = (uint*)p;
        h[0] = Magic; h[1] = k; h[2] = g; h[3] = seed;
        ulong s = Mix(((ulong)k << 32) ^ g ^ ((ulong)seed << 17) ^ 0x9E3779B97F4A7C15UL);
        if (s == 0) s = 1;
        ulong* q = (ulong*)(p + 16);
        int n = (len - 16) / 8;
        for (int i = 0; i < n; i++)
        {
            s ^= s >> 12; s ^= s << 25; s ^= s >> 27;
            q[i] = s * 0x2545F4914F6CDD1DUL;
        }
    }

    // 0 = equal; otherwise the byte offset of the first difference + 1
    public static int Compare(byte* a, byte* b, int len)
    {
        ulong* x = (ulong*)a; ulong* y = (ulong*)b;
        int n = len / 8;
        for (int i = 0; i < n; i++) if (x[i] != y[i]) { for (int j = 0; j < 8; j++) if (a[i * 8 + j] != b[i * 8 + j]) return i * 8 + j + 1; }
        return 0;
    }

    public static string Describe(byte* p, uint seed)
    {
        uint* h = (uint*)p;
        if (h[0] != Magic) return string.Format("no header (first 16 bytes {0:x8} {1:x8} {2:x8} {3:x8})", h[0], h[1], h[2], h[3]);
        return string.Format("header block {0} generation {1} seed {2}{3}", h[1], h[2], h[3], h[3] != seed ? " (another seed)" : "");
    }
}

sealed class Table
{
    public readonly int Blocks;
    public readonly uint[] Gen;          // the generation the disk must hold (acknowledged)
    public readonly uint[] Alt;          // after a failed write: the generation that may also be there (0 = none)
    public readonly object[] Stripes = new object[256];
    public Table(int blocks)
    {
        Blocks = blocks; Gen = new uint[blocks]; Alt = new uint[blocks];
        for (int i = 0; i < Stripes.Length; i++) Stripes[i] = new object();
    }
    public static int Stripe(int blk) { return (blk >> 2) & 255; }
}

sealed class Stats
{
    public long Ops, Bytes, Errors, Mismatches, MaxUs, ScanBlocks, ScanPasses, Written, Verified;
    public long MapOps, MapMismatches;
}

static unsafe class Program
{
    static string file = @"C:\lab\p5\data.bin", logFile = null, stopFile = null;
    static int sizeMb = 1024, blockKb = 64, threads = 4, secs = 600, mmapMb = 0, mmapThreads = 2, maxRun = 4;
    static uint seed = 1;
    static bool noScan, initOnly;
    static Stats st = new Stats();
    static volatile bool stop;
    static StreamWriter log;
    static readonly object logLock = new object();
    static int errLines, mmLines;
    static readonly Stopwatch clock = Stopwatch.StartNew();

    static void Log(string s)
    {
        string line = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " " + s;
        lock (logLock)
        {
            Console.WriteLine(line);
            if (log != null) { log.WriteLine(line); log.Flush(); }
        }
    }

    static void Note(long us) { long old; while (us > (old = Interlocked.Read(ref st.MaxUs))) Interlocked.CompareExchange(ref st.MaxUs, us, old); }
    static long Us() { return clock.ElapsedTicks * 1000000L / Stopwatch.Frequency; }

    static IntPtr Alloc(int n)
    {
        IntPtr p = Native.VirtualAlloc(IntPtr.Zero, (UIntPtr)(uint)n, Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_READWRITE);
        if (p == IntPtr.Zero) throw new OutOfMemoryException("VirtualAlloc " + n);
        return p;
    }

    static bool Io(bool write, IntPtr h, long off, IntPtr buf, int len, out int err)
    {
        NativeOverlapped ov = new NativeOverlapped();
        ov.OffsetLow = (int)(off & 0xffffffffL); ov.OffsetHigh = (int)(off >> 32);
        uint n;
        bool ok = write ? Native.WriteFile(h, buf, (uint)len, out n, ref ov) : Native.ReadFile(h, buf, (uint)len, out n, ref ov);
        err = ok ? 0 : Marshal.GetLastWin32Error();
        if (ok && n != (uint)len) { err = -1; return false; }
        return ok;
    }

    static void Error(string what, int blk, int err)
    {
        Interlocked.Increment(ref st.Errors);
        if (Interlocked.Increment(ref errLines) <= 40) Log("ERROR " + what + " block " + blk + " win32 " + err);
    }

    static void Mismatch(string what, int blk, uint wantGen, uint altGen, byte* got, int firstDiff)
    {
        Interlocked.Increment(ref st.Mismatches);
        if (Interlocked.Increment(ref mmLines) <= 60)
            Log("MISMATCH " + what + " block " + blk + " expected generation " + wantGen + (altGen != 0 ? " or " + altGen : "") + ", found " + Pattern.Describe(got, seed) + ", first differing byte " + (firstDiff - 1));
    }

    // check one block that was read into buf against the table (the caller holds the stripe lock); expect is scratch of block size
    static void CheckBlock(Table t, int blk, byte* got, byte* expect, int bsz, string what)
    {
        uint g = t.Gen[blk], a = t.Alt[blk];
        Pattern.Fill(expect, bsz, (uint)blk, g, seed);
        int d = Pattern.Compare(got, expect, bsz);
        if (d == 0) { if (a != 0) { t.Alt[blk] = 0; } return; }
        if (a != 0)
        {
            Pattern.Fill(expect, bsz, (uint)blk, a, seed);
            if (Pattern.Compare(got, expect, bsz) == 0) { t.Gen[blk] = a; t.Alt[blk] = 0; return; } // the failed write did land
        }
        Mismatch(what, blk, g, a, got, d);
    }

    static void LockRun(Table t, int first, int n, List<int> held)
    {
        held.Clear();
        for (int i = 0; i < n; i++) { int s = Table.Stripe(first + i); if (!held.Contains(s)) held.Add(s); }
        held.Sort();
        foreach (int s in held) Monitor.Enter(t.Stripes[s]);
    }
    static void UnlockRun(Table t, List<int> held) { for (int i = held.Count - 1; i >= 0; i--) Monitor.Exit(t.Stripes[held[i]]); }

    static IntPtr OpenMain(long bytes)
    {
        IntPtr h = Native.CreateFileW(file, Native.GENERIC_READ | Native.GENERIC_WRITE, Native.FILE_SHARE_RW, IntPtr.Zero, Native.OPEN_ALWAYS,
            Native.FILE_FLAG_NO_BUFFERING | Native.FILE_FLAG_WRITE_THROUGH, IntPtr.Zero);
        if (h == new IntPtr(-1)) throw new IOException("CreateFile " + file + " win32 " + Marshal.GetLastWin32Error());
        return h;
    }

    static void InitFile(IntPtr h, Table t, int bsz)
    {
        IntPtr buf = Alloc(bsz * 16);
        long t0 = Environment.TickCount;
        int per = 16;
        for (int b = 0; b < t.Blocks; b += per)
        {
            int n = Math.Min(per, t.Blocks - b);
            for (int i = 0; i < n; i++) Pattern.Fill((byte*)buf + (long)i * bsz, bsz, (uint)(b + i), 1, seed);
            int err;
            if (!Io(true, h, (long)b * bsz, buf, n * bsz, out err)) { Error("initial write", b, err); for (int i = 0; i < n; i++) t.Alt[b + i] = 1; }
            for (int i = 0; i < n; i++) t.Gen[b + i] = (t.Alt[b + i] != 0) ? 0u : 1u;
        }
        Log("init: " + t.Blocks + " blocks of " + bsz + " bytes written in " + (Environment.TickCount - t0) / 1000 + " s");
    }

    static void Worker(object o)
    {
        object[] a = (object[])o;
        Table t = (Table)a[0]; IntPtr h = (IntPtr)a[1]; int bsz = (int)a[2]; int id = (int)a[3];
        Random rnd = new Random((int)seed * 7919 + id);
        IntPtr buf = Alloc(bsz * maxRun), exp = Alloc(bsz);
        List<int> held = new List<int>();
        while (!stop)
        {
            int n = 1 + rnd.Next(maxRun);
            int first = rnd.Next(t.Blocks - n + 1);
            bool write = rnd.Next(2) == 0;
            LockRun(t, first, n, held);
            try
            {
                int err;
                long u0 = Us();
                if (write)
                {
                    uint[] ng = new uint[n];
                    for (int i = 0; i < n; i++) { ng[i] = t.Gen[first + i] + 1; Pattern.Fill((byte*)buf + (long)i * bsz, bsz, (uint)(first + i), ng[i], seed); }
                    bool ok = Io(true, h, (long)first * bsz, buf, n * bsz, out err);
                    Note(Us() - u0);
                    if (ok) { for (int i = 0; i < n; i++) { t.Gen[first + i] = ng[i]; t.Alt[first + i] = 0; } Interlocked.Add(ref st.Written, n); }
                    else
                    {
                        Error("write", first, err);
                        for (int i = 0; i < n; i++) { t.Alt[first + i] = ng[i]; } // the disk holds the old or the new generation of each block (a write may be partial)
                    }
                }
                else
                {
                    bool ok = Io(false, h, (long)first * bsz, buf, n * bsz, out err);
                    Note(Us() - u0);
                    if (!ok) Error("read", first, err);
                    else
                    {
                        for (int i = 0; i < n; i++) CheckBlock(t, first + i, (byte*)buf + (long)i * bsz, (byte*)exp, bsz, "read");
                        Interlocked.Add(ref st.Verified, n);
                    }
                }
                Interlocked.Increment(ref st.Ops); Interlocked.Add(ref st.Bytes, (long)n * bsz);
            }
            finally { UnlockRun(t, held); }
        }
    }

    // Reads the whole file again and again in order, a block at a time under its lock, and compares with the table.
    static void Scanner(object o)
    {
        object[] a = (object[])o;
        Table t = (Table)a[0]; IntPtr h = (IntPtr)a[1]; int bsz = (int)a[2];
        IntPtr buf = Alloc(bsz), exp = Alloc(bsz);
        List<int> held = new List<int>();
        while (!stop)
        {
            for (int b = 0; b < t.Blocks && !stop; b++)
            {
                LockRun(t, b, 1, held);
                try
                {
                    int err;
                    if (!Io(false, h, (long)b * bsz, buf, bsz, out err)) Error("scan read", b, err);
                    else CheckBlock(t, b, (byte*)buf, (byte*)exp, bsz, "scan");
                }
                finally { UnlockRun(t, held); }
                Interlocked.Increment(ref st.ScanBlocks);
                if ((b & 7) == 0) Thread.Sleep(1);   // the scan is a background reader, not the main load
            }
            Interlocked.Increment(ref st.ScanPasses);
        }
    }

    // The mapped file: write a block through the view, flush now and then, read blocks back through the view (a page the memory manager took away is read
    // from the disk by a page fault) and compare.
    static void MapWorker(object o)
    {
        object[] a = (object[])o;
        Table t = (Table)a[0]; byte* view = (byte*)(IntPtr)a[1]; int bsz = (int)a[2]; int id = (int)a[3];
        Random rnd = new Random((int)seed * 104729 + id);
        IntPtr exp = Alloc(bsz);
        List<int> held = new List<int>();
        while (!stop)
        {
            int blk = rnd.Next(t.Blocks);
            bool write = rnd.Next(3) == 0;
            LockRun(t, blk, 1, held);
            try
            {
                byte* p = view + (long)blk * bsz;
                if (write)
                {
                    uint g = t.Gen[blk] + 1;
                    Pattern.Fill(p, bsz, (uint)blk, g, seed);
                    t.Gen[blk] = g;
                }
                else
                {
                    Pattern.Fill((byte*)exp, bsz, (uint)blk, t.Gen[blk], seed);
                    int d = Pattern.Compare(p, (byte*)exp, bsz);
                    if (d != 0)
                    {
                        Interlocked.Increment(ref st.MapMismatches);
                        Interlocked.Increment(ref st.Mismatches);
                        if (Interlocked.Increment(ref mmLines) <= 60) Log("MISMATCH mapped block " + blk + " expected generation " + t.Gen[blk] + ", found " + Pattern.Describe(p, seed) + ", first differing byte " + (d - 1));
                    }
                }
                Interlocked.Increment(ref st.MapOps);
            }
            finally { UnlockRun(t, held); }
        }
    }

    static void Main(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--file": file = args[++i]; break;
                case "--size-mb": sizeMb = int.Parse(args[++i]); break;
                case "--block-kb": blockKb = int.Parse(args[++i]); break;
                case "--threads": threads = int.Parse(args[++i]); break;
                case "--secs": secs = int.Parse(args[++i]); break;
                case "--mmap-mb": mmapMb = int.Parse(args[++i]); break;
                case "--mmap-threads": mmapThreads = int.Parse(args[++i]); break;
                case "--max-run": maxRun = int.Parse(args[++i]); break;
                case "--seed": seed = uint.Parse(args[++i]); break;
                case "--log": logFile = args[++i]; break;
                case "--stop-file": stopFile = args[++i]; break;
                case "--no-scan": noScan = true; break;
                case "--init-only": initOnly = true; break;
                default: Console.WriteLine("unknown option " + args[i]); Environment.Exit(2); break;
            }
        }
        if (logFile != null) log = new StreamWriter(new FileStream(logFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite));
        int bsz = blockKb * 1024;
        int blocks = (int)((long)sizeMb * 1024 * 1024 / bsz);
        Log("start: file " + file + " " + sizeMb + " MiB, block " + blockKb + " KiB, " + threads + " threads, " + secs + " s, mmap " + mmapMb + " MiB x " + mmapThreads + ", seed " + seed + ", max run " + maxRun);
        Table t = new Table(blocks);
        IntPtr h = OpenMain((long)blocks * bsz);
        InitFile(h, t, bsz);

        Table mt = null; MemoryMappedFile mmf = null; MemoryMappedViewAccessor acc = null; byte* mview = null;
        string mfile = file + ".map";
        if (mmapMb > 0)
        {
            int mblocks = (int)((long)mmapMb * 1024 * 1024 / bsz);
            mt = new Table(mblocks);
            using (FileStream fs = new FileStream(mfile, FileMode.Create, FileAccess.ReadWrite, FileShare.ReadWrite)) { fs.SetLength((long)mblocks * bsz); }
            mmf = MemoryMappedFile.CreateFromFile(mfile, FileMode.Open, null, (long)mblocks * bsz);
            acc = mmf.CreateViewAccessor(0, (long)mblocks * bsz);
            acc.SafeMemoryMappedViewHandle.AcquirePointer(ref mview);
            for (int b = 0; b < mblocks; b++) { Pattern.Fill(mview + (long)b * bsz, bsz, (uint)b, 1, seed); mt.Gen[b] = 1; }
            Log("mapped file " + mfile + ": " + mblocks + " blocks written through the view");
        }
        if (initOnly) { Log("init only: done"); return; }

        List<Thread> ths = new List<Thread>();
        for (int i = 0; i < threads; i++) { Thread th = new Thread(Worker); th.IsBackground = true; th.Start(new object[] { t, h, bsz, i }); ths.Add(th); }
        if (!noScan) { Thread sc = new Thread(Scanner); sc.IsBackground = true; sc.Start(new object[] { t, h, bsz }); ths.Add(sc); }
        if (mt != null)
            for (int i = 0; i < mmapThreads; i++) { Thread th = new Thread(MapWorker); th.IsBackground = true; th.Start(new object[] { mt, (IntPtr)mview, bsz, 100 + i }); ths.Add(th); }

        long lastOps = 0, lastBytes = 0, lastErr = 0, lastMm = 0, lastMap = 0;
        for (int s = 1; s <= secs && !stop; s++)
        {
            Thread.Sleep(1000);
            if (stopFile != null && File.Exists(stopFile)) { Log("stop file seen"); break; }
            long ops = Interlocked.Read(ref st.Ops), by = Interlocked.Read(ref st.Bytes), er = Interlocked.Read(ref st.Errors), mm = Interlocked.Read(ref st.Mismatches), mp = Interlocked.Read(ref st.MapOps);
            long mx = Interlocked.Exchange(ref st.MaxUs, 0);
            Log("t=" + s + " ops " + (ops - lastOps) + " MB/s " + ((by - lastBytes) / 1048576.0).ToString("F1") + " slowest " + (mx / 1000.0).ToString("F0") + " ms errors " + (er - lastErr)
                + " mismatches " + (mm - lastMm) + " mapped ops " + (mp - lastMap) + " scan blocks " + Interlocked.Read(ref st.ScanBlocks) + " passes " + Interlocked.Read(ref st.ScanPasses)
                + " total errors " + er + " total mismatches " + mm);
            lastOps = ops; lastBytes = by; lastErr = er; lastMm = mm; lastMap = mp;
        }
        stop = true;
        foreach (Thread th in ths) th.Join(120000);

        // the final full check: every block of the main file, then the mapped file
        long finalBad = 0;
        {
            IntPtr buf = Alloc(bsz), exp = Alloc(bsz);
            long before = st.Mismatches;
            for (int b = 0; b < blocks; b++)
            {
                int err;
                if (!Io(false, h, (long)b * bsz, buf, bsz, out err)) { Error("final read", b, err); finalBad++; }
                else CheckBlock(t, b, (byte*)buf, (byte*)exp, bsz, "final");
            }
            finalBad += st.Mismatches - before;
        }
        if (mt != null)
        {
            IntPtr exp = Alloc(bsz);
            for (int b = 0; b < mt.Blocks; b++)
            {
                Pattern.Fill((byte*)exp, bsz, (uint)b, mt.Gen[b], seed);
                int d = Pattern.Compare(mview + (long)b * bsz, (byte*)exp, bsz);
                if (d != 0) { finalBad++; Interlocked.Increment(ref st.Mismatches); if (Interlocked.Increment(ref mmLines) <= 60) Log("MISMATCH final mapped block " + b + " found " + Pattern.Describe(mview + (long)b * bsz, seed)); }
            }
            acc.SafeMemoryMappedViewHandle.ReleasePointer();
            acc.Dispose(); mmf.Dispose();
        }
        Native.CloseHandle(h);
        Log("RESULT ops " + st.Ops + " bytes " + st.Bytes + " blocks written " + st.Written + " blocks verified " + st.Verified + " scan blocks " + st.ScanBlocks + " scan passes " + st.ScanPasses
            + " mapped ops " + st.MapOps + " errors " + st.Errors + " mismatches " + st.Mismatches + " (mapped " + st.MapMismatches + ") final-check problems " + finalBad);
        Environment.Exit(st.Mismatches == 0 && finalBad == 0 ? 0 : 3);
    }
}
