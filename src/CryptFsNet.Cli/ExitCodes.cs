namespace CryptFsNet.Cli;

/// <summary>
/// Process exit codes. The values are taken from gocryptfs's <c>internal/exitcodes</c> so that
/// scripts written against gocryptfs keep working.
/// </summary>
public static class ExitCodes
{
    public const int Success = 0;
    /// <summary>Wrong command line syntax.</summary>
    public const int Usage = 1;
    /// <summary>CIPHERDIR does not exist, is not empty, or is not a directory.</summary>
    public const int CipherDir = 6;
    /// <summary>Filesystem initialisation failed.</summary>
    public const int Init = 7;
    /// <summary>gocryptfs.conf could not be loaded.</summary>
    public const int LoadConf = 8;
    /// <summary>Reading the password failed.</summary>
    public const int ReadPassword = 9;
    /// <summary>Any other error; see the message.</summary>
    public const int Other = 11;
    /// <summary>The password was incorrect.</summary>
    public const int PasswordIncorrect = 12;
    /// <summary>Bad scrypt parameters.</summary>
    public const int ScryptParams = 13;
    /// <summary>The -masterkey option could not be parsed.</summary>
    public const int MasterKey = 14;
    /// <summary>An empty password was supplied.</summary>
    public const int PasswordEmpty = 22;
    /// <summary>gocryptfs.conf could not be written.</summary>
    public const int WriteConf = 24;
    /// <summary>The filesystem check found errors.</summary>
    public const int FsckErrors = 26;
}
