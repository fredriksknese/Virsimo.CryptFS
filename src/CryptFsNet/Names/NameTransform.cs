using System.Security.Cryptography;
using System.Text;
using CryptFsNet.Crypto;

namespace CryptFsNet.Names;

/// <summary>
/// Encrypts and decrypts file names. Port of gocryptfs's <c>internal/nametransform</c>.
///
/// A name is PKCS#7-padded to a multiple of 16 bytes, encrypted with EME using the directory IV
/// as the tweak, and base64url encoded. Names that come out longer than the limit are replaced by
/// "gocryptfs.longname." plus the base64 SHA-256 of the encrypted name, with the full encrypted
/// name stored in a companion ".name" file.
/// </summary>
public sealed class NameTransform
{
    /// <summary>Like ext4, at most 255 bytes are allowed for a file name.</summary>
    public const int NameMax = 255;

    // xattr names are encrypted like file names, but with this fixed IV.
    private static readonly byte[] XattrNameIv = "xattr_name_iv_xx"u8.ToArray();

    private readonly EmeCipher _eme;
    private readonly bool _normalizeUnicode;

    /// <summary>
    /// Creates a name transformer.
    /// </summary>
    /// <param name="eme">The EME cipher keyed for file names.</param>
    /// <param name="longNames">Whether over-long names are hashed (the LongNames feature flag).</param>
    /// <param name="longNameMax">Custom length limit; 0 means the default of 255.</param>
    /// <param name="raw64">Whether names use unpadded base64 (the Raw64 feature flag).</param>
    /// <param name="deterministicNames">Whether an all-zero directory IV is used (no gocryptfs.diriv files).</param>
    /// <param name="normalizeUnicode">
    /// Convert names to NFC before encrypting and to NFD after decrypting. gocryptfs enables this
    /// on macOS only; the default here follows the same rule.
    /// </param>
    public NameTransform(EmeCipher eme, bool longNames, byte longNameMax, bool raw64, bool deterministicNames, bool? normalizeUnicode = null)
    {
        _eme = eme;
        LongNameMax = longNames ? (longNameMax == 0 ? NameMax : longNameMax) : int.MaxValue;
        B64 = raw64 ? Base64Url.Raw : Base64Url.Padded;
        DeterministicNames = deterministicNames;
        _normalizeUnicode = normalizeUnicode ?? OperatingSystem.IsMacOS();
    }

    /// <summary>Encrypted names longer than this are hashed. int.MaxValue when long names are off.</summary>
    public int LongNameMax { get; }

    /// <summary>The base64 variant in use.</summary>
    public Base64Url B64 { get; }

    /// <summary>True when directory IVs are all-zero instead of stored in gocryptfs.diriv files.</summary>
    public bool DeterministicNames { get; }

    // ---- padding -----------------------------------------------------------

    /// <summary>PKCS#7 padding to the AES block size (RFC 5652 section 6.3).</summary>
    internal static byte[] Pad16(ReadOnlySpan<byte> orig)
    {
        if (orig.Length == 0) throw new ArgumentException("padding a zero-length string makes no sense", nameof(orig));
        int padLen = EmeCipher.BlockSize - orig.Length % EmeCipher.BlockSize;
        var padded = new byte[orig.Length + padLen];
        orig.CopyTo(padded);
        padded.AsSpan(orig.Length).Fill((byte)padLen);
        return padded;
    }

    /// <summary>Removes PKCS#7 padding, rejecting every malformed form.</summary>
    internal static ReadOnlySpan<byte> UnPad16(ReadOnlySpan<byte> padded)
    {
        int oldLen = padded.Length;
        if (oldLen == 0) throw new CryptFsFormatException("empty input");
        if (oldLen % EmeCipher.BlockSize != 0) throw new CryptFsFormatException("unaligned size");

        int padLen = padded[oldLen - 1];
        if (padLen == 0) throw new CryptFsFormatException("padding cannot be zero-length");
        if (padLen > EmeCipher.BlockSize) throw new CryptFsFormatException($"padding too long, padLen={padLen} > 16");
        if (padLen >= oldLen) throw new CryptFsFormatException($"padding too long, oldLen={oldLen} >= padLen={padLen}");

        for (int i = oldLen - padLen; i < oldLen; i++)
        {
            if (padded[i] != padLen) throw new CryptFsFormatException($"padding byte at i={i} is invalid");
        }
        return padded[..(oldLen - padLen)];
    }

    // ---- name validity -----------------------------------------------------

    /// <summary>
    /// Checks that a decrypted name is usable: not empty, not too long, no NUL or "/", not "." or "..".
    /// </summary>
    public static void ValidateName(string name)
    {
        if (name.Length == 0) throw new CryptFsFormatException("empty input");
        if (Encoding.UTF8.GetByteCount(name) > NameMax) throw new CryptFsFormatException("too long");
        if (name.Contains('\0') || name.Contains('/')) throw new CryptFsFormatException("contains forbidden bytes");
        if (name is "." or "..") throw new CryptFsFormatException(". and .. are forbidden names");
    }

    /// <summary>True if the name passes <see cref="ValidateName"/>.</summary>
    public static bool IsValidName(string name)
    {
        try
        {
            ValidateName(name);
            return true;
        }
        catch (CryptFsFormatException)
        {
            return false;
        }
    }

    // ---- encryption --------------------------------------------------------

    /// <summary>Encrypts a file name and base64-encodes it. Does not hash over-long names.</summary>
    public string EncryptName(string plainName, ReadOnlySpan<byte> iv)
    {
        ValidateName(plainName);
        if (_normalizeUnicode) plainName = plainName.Normalize(NormalizationForm.FormC);
        return EncryptNameUnchecked(plainName, iv);
    }

    private string EncryptNameUnchecked(string plainName, ReadOnlySpan<byte> iv)
    {
        byte[] bin = Pad16(Encoding.UTF8.GetBytes(plainName));
        byte[] encrypted = _eme.Encrypt(iv, bin);
        return B64.EncodeToString(encrypted);
    }

    /// <summary>
    /// Encrypts a name and, if the result exceeds <see cref="LongNameMax"/>, replaces it by its
    /// long-name hash. This is the name to use on disk.
    /// </summary>
    public string EncryptAndHashName(string name, ReadOnlySpan<byte> iv)
    {
        if (Encoding.UTF8.GetByteCount(name) > NameMax)
            throw new CryptFsException($"name is longer than {NameMax} bytes: {name}");

        string cName = EncryptName(name, iv);
        return cName.Length > LongNameMax ? HashLongName(cName) : cName;
    }

    /// <summary>Decrypts a base64-encoded file name.</summary>
    public string DecryptName(string cipherName, ReadOnlySpan<byte> iv)
    {
        string plainName = DecryptNameRaw(cipherName, iv);
        ValidateName(plainName);
        // macOS expects names in NFD; they are converted back to NFC when encrypting.
        return _normalizeUnicode ? plainName.Normalize(NormalizationForm.FormD) : plainName;
    }

    /// <summary>Decrypts a name, returning false instead of throwing on corrupt input.</summary>
    public bool TryDecryptName(string cipherName, ReadOnlySpan<byte> iv, out string? plainName)
    {
        plainName = null;
        try
        {
            plainName = DecryptName(cipherName, iv);
            return true;
        }
        catch (CryptFsException)
        {
            return false;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private string DecryptNameRaw(string cipherName, ReadOnlySpan<byte> iv)
    {
        // Go's strict base64 still ignores CR and LF, so check for them explicitly.
        if (cipherName.Contains('\r') || cipherName.Contains('\n'))
            throw new CryptFsFormatException("characters CR or LF in base64");

        if (!B64.TryDecodeString(cipherName, out byte[]? bin, out string? error))
            throw new CryptFsFormatException($"decryptName {cipherName}: {error}");
        if (bin!.Length == 0) throw new CryptFsFormatException("decryptName: empty input");
        if (bin.Length % EmeCipher.BlockSize != 0)
            throw new CryptFsFormatException($"decryptName {cipherName}: decoded length {bin.Length} is not a multiple of 16");

        byte[] decrypted = _eme.Decrypt(iv, bin);
        ReadOnlySpan<byte> unpadded = UnPad16(decrypted);
        return Encoding.UTF8.GetString(unpadded);
    }

    // ---- long names --------------------------------------------------------

    /// <summary>
    /// Hashes an encrypted name into "gocryptfs.longname.[base64 sha256]". No I/O.
    /// </summary>
    public string HashLongName(string cName)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(cName));
        return LongNames.Prefix + B64.EncodeToString(hash);
    }

    // ---- xattr names -------------------------------------------------------

    /// <summary>Encrypts an extended attribute name, which uses a fixed IV and looser name rules.</summary>
    public string EncryptXattrName(string plainName)
    {
        if (plainName.Length == 0) throw new CryptFsFormatException("empty input");
        if (plainName.Contains('\0')) throw new CryptFsFormatException("contains forbidden null byte");
        return EncryptNameUnchecked(plainName, XattrNameIv);
    }

    /// <summary>Decrypts an extended attribute name.</summary>
    public string DecryptXattrName(string cipherName)
    {
        string plainName = DecryptNameRaw(cipherName, XattrNameIv);
        if (plainName.Length == 0) throw new CryptFsFormatException("empty input");
        if (plainName.Contains('\0')) throw new CryptFsFormatException("contains forbidden null byte");
        return plainName;
    }

    /// <summary>Base64-encodes with the configured variant.</summary>
    public string B64EncodeToString(ReadOnlySpan<byte> data) => B64.EncodeToString(data);

    /// <summary>Base64-decodes with the configured variant.</summary>
    public byte[] B64DecodeString(string s) => B64.DecodeString(s);
}
