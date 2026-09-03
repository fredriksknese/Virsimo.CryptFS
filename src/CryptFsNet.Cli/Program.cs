using CryptFsNet;
using CryptFsNet.Cli;

return CliMain.Run(args);

namespace CryptFsNet.Cli
{
    /// <summary>
    /// Entry point for the <c>cryptfs</c> command line tool: a gocryptfs-compatible encrypted
    /// directory manager built on the CryptFsNet library.
    /// </summary>
    public static class CliMain
    {
        public static int Run(string[] args)
        {
            if (args.Length == 0)
            {
                PrintUsage(Console.Out);
                return ExitCodes.Usage;
            }

            string commandName = args[0];
            string[] rest = args[1..];

            switch (commandName.TrimStart('-').ToLowerInvariant())
            {
                case "help":
                case "h":
                case "?":
                    if (rest.Length > 0 && CommandSet.Find(rest[0]) is { } topic)
                    {
                        PrintCommandHelp(topic);
                        return ExitCodes.Success;
                    }
                    PrintUsage(Console.Out);
                    return ExitCodes.Success;

                case "version":
                case "v":
                    PrintVersion();
                    return ExitCodes.Success;
            }

            Command? command = CommandSet.Find(commandName);
            if (command is null)
            {
                Console.Error.WriteLine($"cryptfs: unknown command \"{commandName}\"");
                Console.Error.WriteLine("Run \"cryptfs help\" for a list of commands.");
                return ExitCodes.Usage;
            }

            try
            {
                return command.Run(rest);
            }
            catch (UsageException e)
            {
                Console.Error.WriteLine($"cryptfs {command.Name}: {e.Message}");
                PrintCommandHelp(command, Console.Error);
                return ExitCodes.Usage;
            }
            catch (CryptFsPasswordException e)
            {
                Console.Error.WriteLine($"cryptfs: {e.Message}");
                return e.Message.Contains("empty", StringComparison.OrdinalIgnoreCase)
                    ? ExitCodes.PasswordEmpty
                    : ExitCodes.PasswordIncorrect;
            }
            catch (CryptFsConfigException e)
            {
                Console.Error.WriteLine($"cryptfs: {e.Message}");
                return ExitCodes.LoadConf;
            }
            catch (CryptFsFormatException e)
            {
                Console.Error.WriteLine($"cryptfs: {e.Message}");
                return ExitCodes.Other;
            }
            catch (CryptFsException e)
            {
                Console.Error.WriteLine($"cryptfs: {e.Message}");
                return ExitCodes.Other;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException)
            {
                Console.Error.WriteLine($"cryptfs: {e.Message}");
                return ExitCodes.Other;
            }
        }

        private static void PrintVersion()
        {
            Console.WriteLine($"cryptfs {BuildInfo.Version} (CryptFsNet, a C# port of gocryptfs); "
                + $"on-disk format {BuildInfo.FormatVersion}; {Environment.OSVersion.Platform} "
                + $"{System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant()}");
        }

        private static void PrintCommandHelp(Command command, TextWriter? writer = null)
        {
            writer ??= Console.Out;
            writer.WriteLine();
            writer.WriteLine($"Usage: cryptfs {command.Name} {command.Usage}".TrimEnd());
            writer.WriteLine();
            writer.WriteLine("  " + command.Summary);
            writer.WriteLine();
            if (command.Name is "xray" or "speed") return;
            writer.WriteLine("Password options: -p PASS, --passfile FILE, --extpass CMD, --masterkey HEX, --zerokey");
        }

        private static void PrintUsage(TextWriter writer)
        {
            PrintVersion();
            writer.WriteLine();
            writer.WriteLine("Usage: cryptfs COMMAND [OPTIONS] ...");
            writer.WriteLine();
            writer.WriteLine("Commands:");
            foreach (Command command in CommandSet.All)
            {
                string invocation = $"{command.Name} {command.Usage}".TrimEnd();
                writer.WriteLine($"  {invocation,-34} {command.Summary}");
            }
            writer.WriteLine("  version                            Print version information");
            writer.WriteLine("  help [COMMAND]                     Show this help");
            writer.WriteLine();
            writer.WriteLine("Password options (any command that unlocks a filesystem):");
            writer.WriteLine("  -p, --password PASS   Password on the command line (visible in the process list)");
            writer.WriteLine("      --passfile FILE   Read the password from the first line of FILE");
            writer.WriteLine("      --extpass CMD     Run CMD and use its first line of output");
            writer.WriteLine("      --masterkey HEX   Use an explicit master key instead of a password");
            writer.WriteLine("      --zerokey         Use an all-zero master key (testing only)");
            writer.WriteLine("      --config PATH     Path to gocryptfs.conf");
            writer.WriteLine($"  The {PasswordSource.PasswordEnvVar} environment variable is used if no option is given;");
            writer.WriteLine("  otherwise the password is read from the terminal.");
            writer.WriteLine();
            writer.WriteLine("Options for init:");
            writer.WriteLine("      --aessiv              Use AES-SIV content encryption");
            writer.WriteLine("      --xchacha             Use XChaCha20-Poly1305 content encryption");
            writer.WriteLine("      --plaintextnames      Do not encrypt file names");
            writer.WriteLine("      --deterministic-names Do not use gocryptfs.diriv files");
            writer.WriteLine("      --longnamemax N       Hash names longer than N characters (default 255)");
            writer.WriteLine("      --scryptn N           scrypt cost as log2(N) (default 16)");
            writer.WriteLine("      --force               Initialise even if the directory is not empty");
            writer.WriteLine();
            writer.WriteLine("Filesystems created here are readable by gocryptfs, and gocryptfs filesystems");
            writer.WriteLine("are readable here. Mounting is not supported; use extract/import instead.");
        }
    }
}
