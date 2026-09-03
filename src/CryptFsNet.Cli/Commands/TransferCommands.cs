using System.Diagnostics;
using CryptFsNet.Fs;

namespace CryptFsNet.Cli.Commands;

/// <summary>Bulk commands: extract a subtree to plaintext, or import a directory tree.</summary>
public static class TransferCommands
{
    public static int Extract(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv, extraFlags: ["v", "verbose"]);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string outDir = args.Required(1, "OUTDIR");
        string subPath = args.Optional(2);
        args.RejectExtra(3);

        bool verbose = args.Flag("v", "verbose");
        bool quiet = args.Flag("q", "quiet");

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));

        long totalBytes = 0;
        var stopwatch = Stopwatch.StartNew();
        int count = fs.ExportTo(outDir, subPath, (path, bytes) =>
        {
            totalBytes += bytes;
            if (verbose) Console.Error.WriteLine($"  {path} ({bytes} bytes)");
        });
        stopwatch.Stop();

        if (!quiet) Console.Error.WriteLine($"Decrypted {count} files ({FormatBytes(totalBytes)}) to {outDir} in {stopwatch.Elapsed.TotalSeconds:F1}s");
        return ExitCodes.Success;
    }

    public static int Import(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv, extraFlags: ["v", "verbose"]);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string sourceDir = args.Required(1, "SRCDIR");
        string destPath = args.Optional(2);
        args.RejectExtra(3);

        bool verbose = args.Flag("v", "verbose");
        bool quiet = args.Flag("q", "quiet");

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args));

        long totalBytes = 0;
        var stopwatch = Stopwatch.StartNew();
        int count = fs.ImportFrom(sourceDir, destPath, (path, bytes) =>
        {
            totalBytes += bytes;
            if (verbose) Console.Error.WriteLine($"  {path} ({bytes} bytes)");
        });
        stopwatch.Stop();

        if (!quiet) Console.Error.WriteLine($"Encrypted {count} files ({FormatBytes(totalBytes)}) into {cipherDir} in {stopwatch.Elapsed.TotalSeconds:F1}s");
        return ExitCodes.Success;
    }

    internal static string FormatBytes(long bytes)
    {
        string[] units = ["B", "KiB", "MiB", "GiB", "TiB"];
        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < units.Length - 1)
        {
            value /= 1024;
            unit++;
        }
        return unit == 0 ? $"{bytes} B" : $"{value:F1} {units[unit]}";
    }
}
