using System.Security.Cryptography;
using CryptFsNet.Crypto;

namespace CryptFsNet;

/// <summary>Which AEAD is used for file content.</summary>
public enum AeadBackend
{
    /// <summary>AES-256-GCM. The gocryptfs default.</summary>
    AesGcm256,
    /// <summary>AES-SIV-512 (feature flag <c>AESSIV</c>).</summary>
    AesSiv512,
    /// <summary>XChaCha20-Poly1305 (feature flag <c>XChaCha20Poly1305</c>).</summary>
    XChaCha20Poly1305,
}

/// <summary>
/// The low-level crypto bundle for one key: the EME cipher for file names and the AEAD for
/// file content. Port of gocryptfs's <c>internal/cryptocore</c>.
/// </summary>
public sealed class CryptoCore : IDisposable
{
    /// <summary>Master key length in bytes. All backends use 32.</summary>
    public const int KeyLen = 32;
    /// <summary>Authentication tag length in bytes. All backends use 16.</summary>
    public const int AuthTagLen = 16;

    // "info" strings HKDF mixes in to make each derived key unique. These are part of the
    // on-disk format and must never change.
    private const string HkdfInfoEmeNames = "EME filename encryption";
    private const string HkdfInfoGcmContent = "AES-GCM file content encryption";
    private const string HkdfInfoSivContent = "AES-SIV file content encryption";
    private const string HkdfInfoXChaChaContent = "XChaCha20-Poly1305 file content encryption";

    private CryptoCore(EmeCipher eme, IAeadCipher content, AeadBackend backend, int ivLen)
    {
        EmeCipher = eme;
        ContentCipher = content;
        Backend = backend;
        IvLen = ivLen;
    }

    /// <summary>EME cipher used for file name encryption.</summary>
    public EmeCipher EmeCipher { get; }

    /// <summary>AEAD used for file content encryption.</summary>
    public IAeadCipher ContentCipher { get; }

    /// <summary>Which AEAD backend is in use.</summary>
    public AeadBackend Backend { get; }

    /// <summary>Nonce/IV length in bytes.</summary>
    public int IvLen { get; }

    /// <summary>
    /// Builds a <see cref="CryptoCore"/> from a 32-byte key.
    /// </summary>
    /// <param name="key">
    /// Either the master key (when mounting) or the scrypt hash of the password (when unwrapping
    /// the master key from gocryptfs.conf).
    /// </param>
    /// <param name="backend">Content encryption algorithm.</param>
    /// <param name="ivBitLen">
    /// IV length in bits. 128 for everything modern; 96 is only used for the master key of
    /// filesystems created by gocryptfs v1.2 and older; 192 for XChaCha20-Poly1305.
    /// </param>
    /// <param name="useHkdf">Whether the <c>HKDF</c> feature flag is set.</param>
    public static CryptoCore Create(ReadOnlySpan<byte> key, AeadBackend backend, int ivBitLen, bool useHkdf)
    {
        if (key.Length != KeyLen) throw new ArgumentException($"unsupported key length of {key.Length} bytes", nameof(key));
        if (ivBitLen != 96 && ivBitLen != 128 && ivBitLen != XChaCha20Poly1305Cipher.NonceLen * 8)
            throw new ArgumentException($"unsupported IV length of {ivBitLen} bits", nameof(ivBitLen));

        EmeCipher eme;
        if (useHkdf)
        {
            byte[] emeKey = HkdfDerive(key, HkdfInfoEmeNames, KeyLen);
            eme = new EmeCipher(emeKey);
            CryptographicOperations.ZeroMemory(emeKey);
        }
        else
        {
            eme = new EmeCipher(key);
        }

        IAeadCipher content;
        switch (backend)
        {
            case AeadBackend.AesGcm256:
            {
                byte[] gcmKey = useHkdf ? HkdfDerive(key, HkdfInfoGcmContent, KeyLen) : key.ToArray();
                content = new AesGcmCipher(gcmKey, ivBitLen / 8);
                CryptographicOperations.ZeroMemory(gcmKey);
                break;
            }
            case AeadBackend.AesSiv512:
            {
                if (ivBitLen != 128) throw new ArgumentException($"AES-SIV must use 128-bit IVs, you wanted {ivBitLen}", nameof(ivBitLen));
                // SIV needs a 64-byte key: half for authentication, half for encryption. Derive it
                // with HKDF, or, for older filesystems, with SHA-512 of the master key.
                byte[] key64 = useHkdf ? HkdfDerive(key, HkdfInfoSivContent, AesSivCipher.KeyLen) : SHA512.HashData(key);
                content = new AesSivCipher(key64);
                CryptographicOperations.ZeroMemory(key64);
                break;
            }
            case AeadBackend.XChaCha20Poly1305:
            {
                if (ivBitLen != XChaCha20Poly1305Cipher.NonceLen * 8)
                    throw new ArgumentException($"XChaCha20-Poly1305 must use 192-bit IVs, you wanted {ivBitLen}", nameof(ivBitLen));
                if (!useHkdf) throw new ArgumentException("XChaCha20-Poly1305 must use HKDF, but it is disabled", nameof(useHkdf));
                byte[] chachaKey = HkdfDerive(key, HkdfInfoXChaChaContent, XChaCha20Poly1305Cipher.KeyLen);
                content = new XChaCha20Poly1305Cipher(chachaKey);
                CryptographicOperations.ZeroMemory(chachaKey);
                break;
            }
            default:
                throw new ArgumentOutOfRangeException(nameof(backend));
        }

        if (content.NonceSize * 8 != ivBitLen)
            throw new InvalidOperationException($"mismatched nonce size {content.NonceSize * 8} and IV length {ivBitLen} bits");

        return new CryptoCore(eme, content, backend, ivBitLen / 8);
    }

    /// <summary>HKDF-SHA256 (RFC 5869) with an empty salt, as used by gocryptfs.</summary>
    public static byte[] HkdfDerive(ReadOnlySpan<byte> masterKey, string info, int outLen)
    {
        var output = new byte[outLen];
        HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, output, ReadOnlySpan<byte>.Empty, System.Text.Encoding.UTF8.GetBytes(info));
        return output;
    }

    public void Dispose()
    {
        EmeCipher.Dispose();
        ContentCipher.Dispose();
    }
}
