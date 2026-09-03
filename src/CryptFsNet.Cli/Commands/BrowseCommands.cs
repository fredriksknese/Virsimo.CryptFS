using CryptFsNet.Fs;

namespace CryptFsNet.Cli.Commands;

/// <summary>Read-only commands: ls, tree, cat, get, encpath, decpath.</summary>
public static class BrowseCommands
{
    public static int Ls(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv, extraFlags: ["l", "long", "c", "cipher"]);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string path = args.Optional(1);
        args.RejectExtra(2);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));
        IReadOnlyList<CryptFsEntry> entries = fs.ListDirectory(path, out IReadOnlyList<CryptFsBadEntry> bad);

        bool longFormat = args.Flag("l", "long");
        bool showCipher = args.Flag("c", "cipher");

        foreach (CryptFsEntry entry in entries)
        {
            string name = entry.Name + (entry.IsDirectory ? "/" : string.Empty);
            if (longFormat)
            {
                char kind = entry.Type switch
                {
                    CryptFsEntryType.Directory => 'd',
                    CryptFsEntryType.Symlink => 'l',
                    _ => '-',
                };
                Console.WriteLine($"{kind} {entry.Length,12}  {entry.LastWriteTimeUtc:yyyy-MM-dd HH:mm:ss}  {name}");
            }
            else
            {
                Console.WriteLine(name);
            }
            if (showCipher) Console.WriteLine($"    -> {entry.CipherName}");
        }

        foreach (CryptFsBadEntry entry in bad)
        {
            Console.Error.WriteLine($"warning: undecryptable entry {entry.CipherName}: {entry.Reason}");
        }
        return bad.Count == 0 ? ExitCodes.Success : ExitCodes.Other;
    }

    public static int Tree(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string path = args.Optional(1);
        args.RejectExtra(2);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));

        long files = 0, dirs = 0, bytes = 0;
        foreach ((string entryPath, CryptFsEntry entry) in fs.Walk(path))
        {
            int depth = entryPath.Count(c => c == '/');
            string indent = new(' ', depth * 2);
            Console.WriteLine($"{indent}{entry.Name}{(entry.IsDirectory ? "/" : string.Empty)}");
            if (entry.IsDirectory) dirs++;
            else { files++; bytes += entry.Length; }
        }
        Console.WriteLine();
        Console.WriteLine($"{dirs} directories, {files} files, {bytes} bytes");
        return ExitCodes.Success;
    }

    public static int Cat(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string path = args.Required(1, "PATH");
        args.RejectExtra(2);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));
        using CryptFileStream source = fs.OpenRead(path);
        using Stream stdout = Console.OpenStandardOutput();
        source.CopyTo(stdout);
        return ExitCodes.Success;
    }

    public static int Get(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string path = args.Required(1, "PATH");
        string outFile = args.Optional(2, Path.GetFileName(path));
        args.RejectExtra(3);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));
        using CryptFileStream source = fs.OpenRead(path);
        using var dest = new FileStream(outFile, FileMode.Create, FileAccess.Write, FileShare.None);
        source.CopyTo(dest);

        if (!args.Flag("q", "quiet")) Console.Error.WriteLine($"wrote {source.Length} bytes to {outFile}");
        return ExitCodes.Success;
    }

    public static int EncPath(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        if (args.Positional.Count < 2) throw new UsageException("missing argument: PATH");

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));
        foreach (string path in args.Positional.Skip(1))
        {
            Console.WriteLine(fs.EncryptPath(path).Replace(Path.DirectorySeparatorChar, '/'));
        }
        return ExitCodes.Success;
    }

    public static int DecPath(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        if (args.Positional.Count < 2) throw new UsageException("missing argument: CIPHERPATH");

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));
        int exitCode = ExitCodes.Success;
        foreach (string path in args.Positional.Skip(1))
        {
            string? plain = fs.DecryptPath(path);
            if (plain is null)
            {
                Console.Error.WriteLine($"warning: could not resolve {path}");
                exitCode = ExitCodes.Other;
                continue;
            }
            Console.WriteLine(plain);
        }
        return exitCode;
    }

    public static int ReadLink(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string path = args.Required(1, "PATH");
        args.RejectExtra(2);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args, readOnly: true));
        Console.WriteLine(fs.ReadSymlink(path));
        return ExitCodes.Success;
    }
}
