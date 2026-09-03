using System.Buffers.Binary;
using CryptFsNet.Crypto;

namespace CryptFsNet;

/// <summary>
/// The per-file header that precedes the content of every non-empty file:
/// 2 bytes big-endian version, then a 16-byte random file ID.
/// </summary>
public sealed class FileHeader
{
    /// <summary>The current on-disk-format version.</summary>
    public const ushort CurrentVersion = 2;

    internal const int VersionLen = 2;
    /// <summary>Length of the random per-file ID.</summary>
    public const int IdLen = 16;
    /// <summary>Total header length in bytes.</summary>
    public const int HeaderLen = VersionLen + IdLen;

    public FileHeader(ushort version, byte[] id)
    {
        Version = version;
        Id = id;
    }

    public ushort Version { get; }

    /// <summary>The 16-byte file ID, mixed into the associated data of every block.</summary>
    public byte[] Id { get; }

    /// <summary>Creates a header with a fresh random file ID.</summary>
    public static FileHeader CreateRandom() => new(CurrentVersion, RandomBytes.Get(IdLen));

    public byte[] Pack()
    {
        if (Id.Length != IdLen || Version != CurrentVersion) throw new InvalidOperationException("FileHeader not properly initialized");
        var buf = new byte[HeaderLen];
        BinaryPrimitives.WriteUInt16BigEndian(buf, Version);
        Id.CopyTo(buf, VersionLen);
        return buf;
    }

    /// <summary>Parses a header, rejecting all-zero and unknown-version headers like gocryptfs does.</summary>
    public static FileHeader Parse(ReadOnlySpan<byte> buf)
    {
        if (buf.Length != HeaderLen)
            throw new CryptFsFormatException($"ParseHeader: invalid length, want={HeaderLen} have={buf.Length}");
        if (!buf.ContainsAnyExcept((byte)0))
            throw new CryptFsFormatException($"ParseHeader: header is all-zero. Header hexdump: {Convert.ToHexString(buf)}");

        ushort version = BinaryPrimitives.ReadUInt16BigEndian(buf);
        if (version != CurrentVersion)
            throw new CryptFsFormatException($"ParseHeader: invalid version, want={CurrentVersion} have={version}. Header hexdump: {Convert.ToHexString(buf)}");

        ReadOnlySpan<byte> id = buf[VersionLen..];
        if (!id.ContainsAnyExcept((byte)0))
            throw new CryptFsFormatException($"ParseHeader: file id is all-zero. Header hexdump: {Convert.ToHexString(buf)}");

        return new FileHeader(version, id.ToArray());
    }
}
