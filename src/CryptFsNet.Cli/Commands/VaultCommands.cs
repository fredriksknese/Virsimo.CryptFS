using CryptFsNet.Config;
using CryptFsNet.Fs;

namespace CryptFsNet.Cli.Commands;

/// <summary>Commands that act on the filesystem as a whole: init, info, passwd, dumpmasterkey.</summary>
public static class VaultCommands
{
    public static int Init(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv,
            extraValues: ["scryptn", "longnamemax"],
            extraFlags: ["aessiv", "xchacha", "plaintextnames", "deterministic-names", "force"]);
        string cipherDir = args.Required(0, "CIPHERDIR");
        args.RejectExtra(1);

        var options = new CryptFsInitOptions
        {
            PasswordBytes = PasswordSource.Read(args, "New password: ", confirm: true),
            AesSiv = args.Flag("aessiv"),
            XChaCha20Poly1305 = args.Flag("xchacha"),
            PlaintextNames = args.Flag("plaintextnames"),
            DeterministicNames = args.Flag("deterministic-names"),
            ScryptLogN = args.IntValue(ScryptKdf.DefaultLogN, "scryptn"),
            LongNameMax = (byte)args.IntValue(0, "longnamemax"),
            AllowNonEmpty = args.Flag("force"),
            MasterKey = PasswordSource.TryGetMasterKey(args),
        };

        bool quiet = args.Flag("q", "quiet");
        using CryptFs fs = CryptFs.Create(cipherDir, options);

        if (!quiet)
        {
            byte[] masterKey = fs.ExportMasterKey();
            Console.WriteLine();
            Console.WriteLine("Your master key is:");
            Console.WriteLine();
            Console.WriteLine("    " + PasswordSource.FormatMasterKey(masterKey));
            Console.WriteLine();
            Console.WriteLine("If the gocryptfs.conf file becomes corrupted or you ever forget your password,");
            Console.WriteLine("there is only one hope for recovery: The master key. Print it to a piece of");
            Console.WriteLine("paper and store it in a drawer.");
            Console.WriteLine();
            Console.WriteLine($"The filesystem has been created successfully in {fs.CipherDir}");
        }
        return ExitCodes.Success;
    }

    public static int Info(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv);
        string target = args.Required(0, "CIPHERDIR");
        args.RejectExtra(1);

        string configPath = Directory.Exists(target) ? Path.Combine(target, ConfigFile.DefaultName) : target;
        ConfigFile config = ConfigFile.Load(configPath);

        ScryptKdf s = config.ScryptObject;
        Console.WriteLine($"Creator:           {config.Creator ?? "(not set)"}");
        Console.WriteLine($"FeatureFlags:      {string.Join(' ', config.FeatureFlags)}");
        Console.WriteLine($"EncryptedKey:      {config.EncryptedKey.Length}B");
        Console.WriteLine($"ScryptObject:      Salt={s.Salt.Length}B N={s.N} R={s.R} P={s.P} KeyLen={s.KeyLen}");
        Console.WriteLine($"contentEncryption: {AlgorithmName(config.ContentEncryption())}");
        if (config.LongNameMax != 0) Console.WriteLine($"LongNameMax:       {config.LongNameMax}");
        return ExitCodes.Success;
    }

    internal static string AlgorithmName(AeadBackend backend) => backend switch
    {
        AeadBackend.AesGcm256 => "AES-GCM-256",
        AeadBackend.AesSiv512 => "AES-SIV-512",
        AeadBackend.XChaCha20Poly1305 => "XChaCha20-Poly1305",
        _ => backend.ToString(),
    };

    public static int Passwd(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv, extraValues: ["scryptn"]);
        string cipherDir = args.Required(0, "CIPHERDIR");
        args.RejectExtra(1);

        // The old password (or a master key) unlocks the filesystem; then it is re-wrapped.
        CryptFsOpenOptions openOptions = PasswordSource.BuildOpenOptions(args);
        using CryptFs fs = CryptFs.Open(cipherDir, openOptions);

        Console.Error.WriteLine("Please enter your new password.");
        byte[] newPassword = PromptNewPassword();
        int logN = args.IntValue(fs.Config?.ScryptObject.LogN ?? ScryptKdf.DefaultLogN, "scryptn");
        fs.ChangePassword(System.Text.Encoding.UTF8.GetString(newPassword), logN);

        Console.WriteLine("Password changed.");
        return ExitCodes.Success;
    }

    private static byte[] PromptNewPassword()
    {
        // The new password always comes from the terminal: reusing -password here would silently
        // set the new password to the old one.
        ArgParser empty = ArgParser.Parse([], new HashSet<string>(), new HashSet<string>());
        return PasswordSource.Read(empty, "New password: ", confirm: true);
    }

    public static int DumpMasterKey(string[] argv)
    {
        ArgParser args = CommandSet.ParseArgs(argv, extraFlags: ["grouped"]);
        string target = args.Required(0, "CIPHERDIR");
        args.RejectExtra(1);

        string configPath = Directory.Exists(target) ? Path.Combine(target, ConfigFile.DefaultName) : target;
        ConfigFile config = ConfigFile.Load(configPath);
        byte[] password = PasswordSource.Read(args, "Password: ");
        byte[] masterKey = config.DecryptMasterKey(password);

        Console.WriteLine(args.Flag("grouped")
            ? PasswordSource.FormatMasterKey(masterKey)
            : Convert.ToHexString(masterKey).ToLowerInvariant());
        return ExitCodes.Success;
    }
}
