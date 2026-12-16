// SPDX-License-Identifier: MIT
// wrbmem.cs - LAB TOOL (Phase 5 part A, step 2): memory pressure for a throwaway guest, an allocator that commits more than the machine has and keeps
// touching it, so that the memory manager has to write pages to the pagefile and read them back all the time.
//
// What it does: it commits --commit-mb in 64 MiB pieces over --ramp-secs (a piece that cannot be committed is noted, the run goes on with what it got), then
// --threads threads touch random pages for --secs: most of them write one byte (a page that changes must be written to the pagefile when it is trimmed), some read
// a page of another place (a page that was written out comes back with a hard fault, and the first byte of every page is checked against what was written there,
// so a pagefile page that comes back wrong is a MISMATCH). --spin N adds N threads that only burn CPU at normal priority (the hazard of a disk thread that waits
// behind compute-bound threads). A line every 5 s: UTC time, committed and working set of this process, the machine's free physical memory and commit charge.
// Build (in the guest): csc /unsafe /optimize /out:wrbmem.exe wrbmem.cs
// Usage: wrbmem.exe --commit-mb 5000 --ramp-secs 120 --secs 2100 --threads 4 [--spin 0] [--log FILE] [--stop-file FILE]
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

static unsafe class Program
{
    [StructLayout(LayoutKind.Sequential)]
    struct MEMORYSTATUSEX
    {
        public uint dwLength, dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }
    [DllImport("kernel32.dll")] static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX m);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr VirtualAlloc(IntPtr addr, UIntPtr size, uint type, uint prot);

    const uint MEM_COMMIT = 0x1000, MEM_RESERVE = 0x2000, PAGE_READWRITE = 4;
    const long Piece = 64L * 1024 * 1024;
    const int Page = 4096;

    static int commitMb = 4096, rampSecs = 60, secs = 600, threads = 4, spin = 0;
    static string logFile, stopFile;
    static StreamWriter log;
    static readonly object logLock = new object();
    static List<IntPtr> pieces = new List<IntPtr>();
    static long committed;           // bytes
    static long touches, reads, bad;
    static volatile bool stop;

    static void Log(string s)
    {
        string line = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + " " + s;
        lock (logLock) { Console.WriteLine(line); if (log != null) { log.WriteLine(line); log.Flush(); } }
    }

    // what is written into the first 8 bytes of every page: the page's own number and a counter that this thread owns for the page (no sharing: a page belongs to one thread)
    static ulong Tag(long page, uint ver) { return ((ulong)page << 20) ^ ver ^ 0xA5A5000000000000UL; }

    static void Toucher(object o)
    {
        int id = (int)o;
        Random rnd = new Random(1234 + id);
        long pagesTotal = committed / Page;
        long perThread = pagesTotal / threads;
        long lo = id * perThread;
        uint[] ver = new uint[perThread];
        // first touch of this thread's share
        for (long i = 0; i < perThread && !stop; i++)
        {
            long pg = lo + i;
            byte* p = (byte*)pieces[(int)(pg * Page / Piece)] + (pg * Page % Piece);
            *(ulong*)p = Tag(pg, 0);
        }
        while (!stop)
        {
            long i = (long)(rnd.NextDouble() * perThread);
            long pg = lo + i;
            byte* p = (byte*)pieces[(int)(pg * Page / Piece)] + (pg * Page % Piece);
            if (rnd.Next(4) != 0)
            {
                ver[i]++;
                *(ulong*)p = Tag(pg, ver[i]);
                Interlocked.Increment(ref touches);
            }
            else
            {
                ulong want = Tag(pg, ver[i]);
                ulong got = *(ulong*)p;
                if (got != want)
                {
                    if (Interlocked.Increment(ref bad) <= 40) Log("MISMATCH page " + pg + " expected " + want.ToString("x16") + " found " + got.ToString("x16"));
                }
                Interlocked.Increment(ref reads);
            }
            if ((touches & 0x3ff) == 0) Thread.Sleep(0);
        }
    }

    static void Spinner() { long x = 0; while (!stop) { x++; if ((x & 0xfffff) == 0) Thread.Sleep(0); } }

    static void Main(string[] args)
    {
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--commit-mb": commitMb = int.Parse(args[++i]); break;
                case "--ramp-secs": rampSecs = int.Parse(args[++i]); break;
                case "--secs": secs = int.Parse(args[++i]); break;
                case "--threads": threads = int.Parse(args[++i]); break;
                case "--spin": spin = int.Parse(args[++i]); break;
                case "--log": logFile = args[++i]; break;
                case "--stop-file": stopFile = args[++i]; break;
                default: Console.WriteLine("unknown option " + args[i]); Environment.Exit(2); break;
            }
        }
        if (logFile != null) log = new StreamWriter(new FileStream(logFile, FileMode.Append, FileAccess.Write, FileShare.ReadWrite));
        MEMORYSTATUSEX m = new MEMORYSTATUSEX(); m.dwLength = (uint)sizeof(MEMORYSTATUSEX);
        GlobalMemoryStatusEx(ref m);
        Log("start: want " + commitMb + " MiB committed over " + rampSecs + " s, then " + threads + " touching threads and " + spin + " spinning threads for " + secs + " s; physical " + (m.ullTotalPhys >> 20)
            + " MiB, commit limit " + (m.ullTotalPageFile >> 20) + " MiB, commit available " + (m.ullAvailPageFile >> 20) + " MiB");
        long want = (long)commitMb * 1024 * 1024 / Piece;
        long gap = rampSecs * 1000L / Math.Max(1, want);
        for (long i = 0; i < want && !stop; i++)
        {
            IntPtr p = VirtualAlloc(IntPtr.Zero, (UIntPtr)(ulong)Piece, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (p == IntPtr.Zero) { Log("commit refused at " + (committed >> 20) + " MiB (win32 " + Marshal.GetLastWin32Error() + "): the run goes on with that"); break; }
            // touch every page once now, so that the commit is real (physical pages, then the pagefile as the pressure grows)
            for (long off = 0; off < Piece; off += Page) *(ulong*)((byte*)p + off) = 0;
            pieces.Add(p); committed += Piece;
            Thread.Sleep((int)gap);
            if (i % 8 == 7) { GlobalMemoryStatusEx(ref m); Log("ramp: " + (committed >> 20) + " MiB committed, free physical " + (m.ullAvailPhys >> 20) + " MiB, commit available " + (m.ullAvailPageFile >> 20) + " MiB"); }
        }
        Log("ramp done: " + (committed >> 20) + " MiB committed");
        List<Thread> ths = new List<Thread>();
        for (int i = 0; i < threads; i++) { Thread th = new Thread(Toucher); th.IsBackground = true; th.Start(i); ths.Add(th); }
        for (int i = 0; i < spin; i++) { Thread th = new Thread(Spinner); th.IsBackground = true; th.Start(); ths.Add(th); }
        Process me = Process.GetCurrentProcess();
        for (int s = 5; s <= secs && !stop; s += 5)
        {
            Thread.Sleep(5000);
            if (stopFile != null && File.Exists(stopFile)) { Log("stop file seen"); break; }
            me.Refresh(); GlobalMemoryStatusEx(ref m);
            Log("t=" + s + " committed " + (committed >> 20) + " MiB, working set " + (me.WorkingSet64 >> 20) + " MiB, free physical " + (m.ullAvailPhys >> 20) + " MiB, commit available " + (m.ullAvailPageFile >> 20)
                + " MiB, writes " + Interlocked.Read(ref touches) + " reads " + Interlocked.Read(ref reads) + " mismatches " + Interlocked.Read(ref bad));
        }
        stop = true;
        foreach (Thread th in ths) th.Join(180000);
        Log("RESULT committed " + (committed >> 20) + " MiB, writes " + touches + " reads " + reads + " mismatches " + bad);
        Environment.Exit(bad == 0 ? 0 : 3);
    }
}
