using CryptFsNet.Fs;

namespace CryptFsNet.Cli.Commands;

/// <summary>Commands that change the contents of a filesystem: put, mkdir, rm, rmdir, mv, ln.</summary>
public static class ModifyCommands
{
    public static int Put(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string inFile = args.Required(1, "INFILE");
        string path = args.Optional(2, Path.GetFileName(inFile));
        args.RejectExtra(3);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args));

        long written;
        if (inFile == "-")
        {
            using Stream stdin = Console.OpenStandardInput();
            using CryptFileStream dest = fs.OpenWrite(path);
            stdin.CopyTo(dest);
            written = dest.Length;
        }
        else
        {
            using var source = new FileStream(inFile, FileMode.Open, FileAccess.Read, FileShare.Read);
            using CryptFileStream dest = fs.OpenWrite(path);
            source.CopyTo(dest);
            written = dest.Length;
        }

        if (!args.Flag("q", "quiet")) Console.Error.WriteLine($"wrote {written} bytes to {path}");
        return ExitCodes.Success;
    }

    public static int Mkdir(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        if (args.Positional.Count < 2) throw new UsageException("missing argument: PATH");

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args));
        foreach (string path in args.Positional.Skip(1)) fs.CreateDirectory(path);
        return ExitCodes.Success;
    }

    public static int Rm(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv, extraFlags: ["r", "recursive"]);
        string cipherDir = args.Required(0, "CIPHERDIR");
        if (args.Positional.Count < 2) throw new UsageException("missing argument: PATH");

        bool recursive = args.Flag("r", "recursive");
        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args));

        foreach (string path in args.Positional.Skip(1))
        {
            if (fs.DirectoryExists(path))
            {
                if (!recursive) throw new CryptFsException($"{path} is a directory; pass -r to remove it");
                fs.DeleteDirectory(path, recursive: true);
            }
            else
            {
                fs.DeleteFile(path);
            }
        }
        return ExitCodes.Success;
    }

    public static int Mv(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string from = args.Required(1, "FROM");
        string to = args.Required(2, "TO");
        args.RejectExtra(3);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args));
        fs.Move(from, to);
        return ExitCodes.Success;
    }

    public static int Ln(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string cipherDir = args.Required(0, "CIPHERDIR");
        string target = args.Required(1, "TARGET");
        string path = args.Required(2, "LINKPATH");
        args.RejectExtra(3);

        using CryptFs fs = CryptFs.Open(cipherDir, PasswordSource.BuildOpenOptions(args));
        fs.CreateSymlink(path, target);
        return ExitCodes.Success;
    }
}
