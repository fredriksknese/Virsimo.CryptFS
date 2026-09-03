using System.Diagnostics;
using CryptFsNet.Crypto;
using CryptFsNet.Fs;

namespace CryptFsNet.Cli.Commands;

/// <summary>Diagnostic commands: xray, fsck and speed.</summary>
public static class DiagnosticCommands
{
    /// <summary>
    /// Dumps the structure of a single ciphertext file without needing any key, in the same layout
    /// as gocryptfs-xray.
    /// </summary>
    public static int Xray(string[] argv)
    {
        ArgParser args = ArgParser.Parse(argv,
            new HashSet<string>(),
            new HashSet<string>(["aessiv", "xchacha"]));
        string file = args.Required(0, "FILE");
        args.RejectExtra(1);

        AeadBackend backend = args.Flag("aessiv") ? AeadBackend.AesSiv512
            : args.Flag("xchacha") ? AeadBackend.XChaCha20Poly1305
            : AeadBackend.AesGcm256;

        int nonceSize = backend switch
        {
            AeadBackend.XChaCha20Poly1305 => XChaCha20Poly1305Cipher.NonceLen,
            _ => 16,
        };
        int blockSize = nonceSize + ContentEnc.DefaultPlainBlockSize + CryptoCore.AuthTagLen;

        byte[] raw = File.ReadAllBytes(file);
        if (raw.Length == 0)
        {
            Console.WriteLine("empty file");
            return ExitCodes.Success;
        }
        if (raw.Length < FileHeader.HeaderLen)
        {
            Console.Error.WriteLine($"incomplete file header: read {raw.Length} bytes, want {FileHeader.HeaderLen}");
            return ExitCodes.Usage;
        }

        FileHeader header = FileHeader.Parse(raw.AsSpan(0, FileHeader.HeaderLen));
        Console.WriteLine($"Header: Version: {header.Version}, Id: {Hex(header.Id)}, assuming {VaultCommands.AlgorithmName(backend)} mode");

        for (long i = 0; ; i++)
        {
            long offset = FileHeader.HeaderLen + i * blockSize;
            if (offset >= raw.Length) break;

            int length = (int)Math.Min(blockSize, raw.Length - offset);
            if (length < nonceSize + CryptoCore.AuthTagLen + 1)
            {
                Console.Error.WriteLine($"corrupt block: truncated data, len={length}");
                return ExitCodes.Other;
            }

            ReadOnlySpan<byte> block = raw.AsSpan((int)offset, length);
            ReadOnlySpan<byte> iv = block[..nonceSize];
            // AES-SIV puts the synthetic IV right after the nonce; the others append the tag.
            ReadOnlySpan<byte> tag = backend == AeadBackend.AesSiv512
                ? block.Slice(nonceSize, CryptoCore.AuthTagLen)
                : block[^CryptoCore.AuthTagLen..];

            Console.WriteLine($"Block {i,2}: IV: {Hex(iv)}, Tag: {Hex(tag)}, Offset: {offset,5} Len: {length}");
        }
        return ExitCodes.Success;
    }

    private static string Hex(ReadOnlySpan<byte> data) => Convert.ToHexString(data).ToLowerInvariant();

    /// <summary>Reads and authenticates every file in the filesystem, reporting anything corrupt.</summary>
    public static int Fsck(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        args.RejectExtra(1);

        bool quiet = args.Flag("q", "quiet");
        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));

        int files = 0, dirs = 0, symlinks = 0, problems = 0;
        long bytes = 0;
        var buffer = new byte[64 * 1024];

        void CheckDirectory(string path)
        {
            IReadOnlyList<CryptFsEntry> entries;
            try
            {
                entries = fs.ListDirectory(path, out IReadOnlyList<CryptFsBadEntry> bad);
                foreach (CryptFsBadEntry badEntry in bad)
                {
                    Console.Error.WriteLine($"{Join(path, badEntry.CipherName)}: undecryptable name: {badEntry.Reason}");
                    problems++;
                }
            }
            catch (Exception e) when (e is CryptFsException or IOException)
            {
                Console.Error.WriteLine($"{path}: {e.Message}");
                problems++;
                return;
            }

            foreach (CryptFsEntry entry in entries)
            {
                string childPath = Join(path, entry.Name);
                switch (entry.Type)
                {
                    case CryptFsEntryType.Directory:
                        dirs++;
                        CheckDirectory(childPath);
                        break;

                    case CryptFsEntryType.Symlink:
                        symlinks++;
                        try { fs.ReadSymlink(childPath); }
                        catch (Exception e) when (e is CryptFsException or IOException or FormatException)
                        {
                            Console.Error.WriteLine($"{childPath}: bad symlink target: {e.Message}");
                            problems++;
                        }
                        break;

                    default:
                        files++;
                        try
                        {
                            using CryptFileStream stream = fs.OpenRead(childPath);
                            int n;
                            while ((n = stream.Read(buffer)) > 0) bytes += n;
                        }
                        catch (Exception e) when (e is CryptFsException or IOException)
                        {
                            Console.Error.WriteLine($"{childPath}: {e.Message}");
                            problems++;
                        }
                        break;
                }
            }
        }

        var stopwatch = Stopwatch.StartNew();
        CheckDirectory(string.Empty);
        stopwatch.Stop();

        if (!quiet)
        {
            Console.WriteLine($"Checked {files} files, {dirs} directories, {symlinks} symlinks "
                + $"({TransferCommands.FormatBytes(bytes)}) in {stopwatch.Elapsed.TotalSeconds:F1}s");
        }
        if (problems > 0)
        {
            Console.Error.WriteLine($"{problems} problem(s) found");
            return ExitCodes.FsckErrors;
        }
        if (!quiet) Console.WriteLine("No problems found.");
        return ExitCodes.Success;
    }

    private static string Join(string dir, string name) => dir.Length == 0 ? name : dir + "/" + name;

    /// <summary>Benchmarks the content-encryption backends on 4 KiB blocks, like "gocryptfs -speed".</summary>
    public static int Speed(string[] argv)
    {
        ArgParser args = ArgParser.Parse(argv, new HashSet<string>(["seconds"]), new HashSet<string>());
        double seconds = double.TryParse(args.Value("seconds"), out double s) ? s : 1.0;

        byte[] masterKey = RandomBytes.Get(CryptoCore.KeyLen);
        Console.WriteLine($"{"algorithm",-24} {"throughput",12}");

        foreach ((AeadBackend backend, int ivBits) in new[]
        {
            (AeadBackend.AesGcm256, 128),
            (AeadBackend.AesSiv512, 128),
            (AeadBackend.XChaCha20Poly1305, XChaCha20Poly1305Cipher.NonceLen * 8),
        })
        {
            using CryptoCore core = CryptoCore.Create(masterKey, backend, ivBits, useHkdf: true);
            var contentEnc = new ContentEnc(core);
            byte[] block = RandomBytes.Get(ContentEnc.DefaultPlainBlockSize);
            byte[] fileId = RandomBytes.Get(FileHeader.IdLen);

            // Warm up so JIT and table setup do not land in the measurement.
            contentEnc.EncryptBlock(block, 0, fileId);

            long blocks = 0;
            var stopwatch = Stopwatch.StartNew();
            while (stopwatch.Elapsed.TotalSeconds < seconds)
            {
                for (int i = 0; i < 64; i++) contentEnc.EncryptBlock(block, (ulong)blocks + (ulong)i, fileId);
                blocks += 64;
            }
            stopwatch.Stop();

            double mib = blocks * ContentEnc.DefaultPlainBlockSize / (1024.0 * 1024.0) / stopwatch.Elapsed.TotalSeconds;
            Console.WriteLine($"{VaultCommands.AlgorithmName(backend),-24} {mib,9:F1} MiB/s");
        }
        return ExitCodes.Success;
    }
}
