using System.Diagnostics;
using System.Text;
using CryptFsNet.Fs;

namespace CryptFsNet.Cli;

/// <summary>
/// Gets the password (or master key) from wherever the user asked for it, mirroring gocryptfs's
/// -extpass / -passfile / -masterkey options.
/// </summary>
public static class PasswordSource
{
    /// <summary>Option names that take a value, shared by every command that unlocks a filesystem.</summary>
    public static readonly string[] ValueOptions = ["p", "password", "passfile", "extpass", "masterkey", "config"];

    /// <summary>Switch names shared by every command that unlocks a filesystem.</summary>
    public static readonly string[] FlagOptions = ["zerokey", "q", "quiet"];

    /// <summary>Environment variable checked when no password option is given.</summary>
    public const string PasswordEnvVar = "CRYPTFS_PASSWORD";

    /// <summary>
    /// Builds the options for opening a filesystem from the parsed command line.
    /// </summary>
    public static CryptFsOpenOptions BuildOpenOptions(ArgParser args, bool readOnly = false)
    {
        var options = new CryptFsOpenOptions
        {
            ConfigPath = args.Value("config"),
            ReadOnly = readOnly,
        };

        byte[]? masterKey = TryGetMasterKey(args);
        if (masterKey is not null)
        {
            options.MasterKey = masterKey;
            return options;
        }

        options.PasswordBytes = Read(args, "Password: ");
        return options;
    }

    /// <summary>Returns the master key if -masterkey or -zerokey was given, otherwise null.</summary>
    public static byte[]? TryGetMasterKey(ArgParser args)
    {
        if (args.Flag("zerokey"))
        {
            Console.Error.WriteLine("Using all-zero dummy master key. This provides no security at all.");
            return new byte[CryptoCore.KeyLen];
        }

        string? hex = args.Value("masterkey");
        if (hex is null) return null;
        if (hex == "stdin") hex = Console.In.ReadLine() ?? string.Empty;
        return ParseMasterKey(hex);
    }

    /// <summary>Parses a master key in gocryptfs's dash-grouped hex form.</summary>
    public static byte[] ParseMasterKey(string text)
    {
        string hex = text.Replace("-", string.Empty).Trim();
        byte[] key;
        try
        {
            key = Convert.FromHexString(hex);
        }
        catch (FormatException e)
        {
            throw new UsageException($"could not parse master key: {e.Message}");
        }
        if (key.Length != CryptoCore.KeyLen)
            throw new UsageException($"master key has length {key.Length} but we require length {CryptoCore.KeyLen}");
        return key;
    }

    /// <summary>Formats a master key the way gocryptfs prints it, in dash-separated groups of four bytes.</summary>
    public static string FormatMasterKey(byte[] key)
    {
        var groups = new List<string>();
        for (int i = 0; i < key.Length; i += 4) groups.Add(Convert.ToHexString(key, i, 4).ToLowerInvariant());
        return string.Join('-', groups);
    }

    /// <summary>
    /// Reads a password from the option the user chose, falling back to an interactive prompt.
    /// </summary>
    public static byte[] Read(ArgParser args, string prompt, bool confirm = false)
    {
        string? inline = args.Value("p", "password");
        if (inline is not null) return Encoding.UTF8.GetBytes(inline);

        string? passfile = args.Value("passfile");
        if (passfile is not null) return ReadFromFile(passfile);

        string? extpass = args.Value("extpass");
        if (extpass is not null) return ReadFromCommand(extpass);

        string? fromEnv = Environment.GetEnvironmentVariable(PasswordEnvVar);
        if (!string.IsNullOrEmpty(fromEnv)) return Encoding.UTF8.GetBytes(fromEnv);

        byte[] first = Prompt(prompt);
        if (!confirm) return first;

        byte[] second = Prompt("Repeat: ");
        if (!first.AsSpan().SequenceEqual(second)) throw new CryptFsPasswordException("passwords do not match");
        return first;
    }

    /// <summary>Reads the first line of a file, the way gocryptfs -passfile does.</summary>
    private static byte[] ReadFromFile(string path)
    {
        string firstLine;
        try
        {
            using var reader = new StreamReader(path, Encoding.UTF8);
            firstLine = reader.ReadLine() ?? string.Empty;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CryptFsException($"could not read passfile {path}: {e.Message}");
        }
        if (firstLine.Length == 0) throw new CryptFsPasswordException($"passfile {path} is empty");
        return Encoding.UTF8.GetBytes(firstLine);
    }

    /// <summary>Runs a helper program and uses its first line of output, the way gocryptfs -extpass does.</summary>
    private static byte[] ReadFromCommand(string command)
    {
        var psi = new ProcessStartInfo
        {
            FileName = OperatingSystem.IsWindows() ? "cmd.exe" : "/bin/sh",
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(OperatingSystem.IsWindows() ? "/c" : "-c");
        psi.ArgumentList.Add(command);

        using Process process = Process.Start(psi) ?? throw new CryptFsException($"could not run extpass command: {command}");
        string output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0) throw new CryptFsException($"extpass command failed with exit code {process.ExitCode}");

        string password = output.TrimEnd('\r', '\n');
        if (password.Length == 0) throw new CryptFsPasswordException("extpass command returned an empty password");
        return Encoding.UTF8.GetBytes(password);
    }

    /// <summary>Prompts on the terminal, echoing nothing. Reads a plain line if stdin is redirected.</summary>
    private static byte[] Prompt(string prompt)
    {
        if (Console.IsInputRedirected)
        {
            string line = Console.In.ReadLine() ?? string.Empty;
            if (line.Length == 0) throw new CryptFsPasswordException("received an empty password");
            return Encoding.UTF8.GetBytes(line);
        }

        Console.Error.Write(prompt);
        var builder = new StringBuilder();
        while (true)
        {
            ConsoleKeyInfo key = Console.ReadKey(intercept: true);
            if (key.Key == ConsoleKey.Enter) break;
            if (key.Key == ConsoleKey.Backspace)
            {
                if (builder.Length > 0) builder.Length--;
                continue;
            }
            if (key.KeyChar != '\0') builder.Append(key.KeyChar);
        }
        Console.Error.WriteLine();

        if (builder.Length == 0) throw new CryptFsPasswordException("received an empty password");
        return Encoding.UTF8.GetBytes(builder.ToString());
    }
}
