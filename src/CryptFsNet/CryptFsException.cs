namespace CryptFsNet;

/// <summary>Base class for all errors raised by this library.</summary>
public class CryptFsException : Exception
{
    public CryptFsException(string message) : base(message) { }
    public CryptFsException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>The on-disk data is malformed or fails authentication.</summary>
public sealed class CryptFsFormatException : CryptFsException
{
    public CryptFsFormatException(string message) : base(message) { }
    public CryptFsFormatException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>The supplied password (or master key) could not unlock the filesystem.</summary>
public sealed class CryptFsPasswordException : CryptFsException
{
    public CryptFsPasswordException(string message) : base(message) { }
}

/// <summary>The configuration file is not supported or is internally inconsistent.</summary>
public sealed class CryptFsConfigException : CryptFsException
{
    public CryptFsConfigException(string message) : base(message) { }
}
