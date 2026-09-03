using CryptFsNet.Cli.Commands;

namespace CryptFsNet.Cli;

/// <summary>One command the CLI can dispatch to.</summary>
/// <param name="Name">The name typed on the command line.</param>
/// <param name="Usage">Argument list shown in the help text.</param>
/// <param name="Summary">One-line description.</param>
/// <param name="Run">The implementation, returning a process exit code.</param>
public sealed record Command(string Name, string Usage, string Summary, Func<string[], int> Run);

/// <summary>The command table and the argument conventions shared across commands.</summary>
public static class CommandSet
{
    /// <summary>
    /// Parses a command's arguments, adding the password and config options every filesystem
    /// command understands.
    /// </summary>
    public static ArgParser ParseArgs(string[] argv, IEnumerable<string>? extraValues = null, IEnumerable<string>? extraFlags = null)
    {
        var values = new HashSet<string>(PasswordSource.ValueOptions, StringComparer.Ordinal);
        var flags = new HashSet<string>(PasswordSource.FlagOptions, StringComparer.Ordinal);
        if (extraValues is not null) values.UnionWith(extraValues);
        if (extraFlags is not null) flags.UnionWith(extraFlags);
        return ArgParser.Parse(argv, values, flags);
    }

    /// <summary>All commands, in the order the help text lists them.</summary>
    public static readonly IReadOnlyList<Command> All =
    [
        new("init", "CIPHERDIR", "Create a new encrypted directory", VaultCommands.Init),
        new("info", "CIPHERDIR", "Show information about an encrypted directory", VaultCommands.Info),
        new("passwd", "CIPHERDIR", "Change the password", VaultCommands.Passwd),
        new("dumpmasterkey", "CIPHERDIR", "Decrypt and print the master key", VaultCommands.DumpMasterKey),

        new("ls", "CIPHERDIR [PATH]", "List a directory", BrowseCommands.Ls),
        new("tree", "CIPHERDIR [PATH]", "List a directory recursively", BrowseCommands.Tree),
        new("cat", "CIPHERDIR PATH", "Write a decrypted file to stdout", BrowseCommands.Cat),
        new("get", "CIPHERDIR PATH [OUTFILE]", "Decrypt one file to the local disk", BrowseCommands.Get),
        new("readlink", "CIPHERDIR PATH", "Print the target of a symlink", BrowseCommands.ReadLink),

        new("put", "CIPHERDIR INFILE [PATH]", "Encrypt one file into the filesystem ('-' reads stdin)", ModifyCommands.Put),
        new("mkdir", "CIPHERDIR PATH...", "Create directories", ModifyCommands.Mkdir),
        new("rm", "CIPHERDIR PATH...", "Delete files, or directories with -r", ModifyCommands.Rm),
        new("mv", "CIPHERDIR FROM TO", "Rename or move an entry", ModifyCommands.Mv),
        new("ln", "CIPHERDIR TARGET LINKPATH", "Create a symlink", ModifyCommands.Ln),

        new("extract", "CIPHERDIR OUTDIR [PATH]", "Decrypt a whole subtree into a plain directory", TransferCommands.Extract),
        new("import", "CIPHERDIR SRCDIR [PATH]", "Encrypt a directory tree into the filesystem", TransferCommands.Import),

        new("encpath", "CIPHERDIR PATH...", "Show the encrypted form of a path", BrowseCommands.EncPath),
        new("decpath", "CIPHERDIR CIPHERPATH...", "Show the plaintext form of an encrypted path", BrowseCommands.DecPath),

        new("fsck", "CIPHERDIR", "Verify that every file decrypts and authenticates", DiagnosticCommands.Fsck),
        new("xray", "FILE", "Dump the block structure of a ciphertext file (no key needed)", DiagnosticCommands.Xray),
        new("speed", "", "Benchmark the content encryption backends", DiagnosticCommands.Speed),
    ];

    /// <summary>Looks up a command by name.</summary>
    public static Command? Find(string name) =>
        All.FirstOrDefault(c => string.Equals(c.Name, name, StringComparison.OrdinalIgnoreCase));
}
