using System.Reflection;

namespace CryptFsNet;

/// <summary>Version information about this library.</summary>
public static class BuildInfo
{
    /// <summary>Short product name.</summary>
    public const string ProgramName = "cryptfs";

    /// <summary>The library version.</summary>
    public static string Version { get; } =
        typeof(BuildInfo).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0]
        ?? typeof(BuildInfo).Assembly.GetName().Version?.ToString()
        ?? "0.0.0";

    /// <summary>
    /// The string written into the "Creator" field of a new gocryptfs.conf. gocryptfs itself puts
    /// its version there; we identify ourselves so the origin of a filesystem stays traceable.
    /// </summary>
    public static string Creator { get; } = $"CryptFsNet {Version}";

    /// <summary>The on-disk format this library implements, as reported by gocryptfs -version.</summary>
    public const int FormatVersion = FileHeader.CurrentVersion;
}
