namespace CryptFsNet.Crypto;

/// <summary>
/// Authenticated-encryption-with-associated-data primitive, modelled after Go's
/// <c>crypto/cipher.AEAD</c> so that the port stays close to the gocryptfs source.
/// </summary>
public interface IAeadCipher : IDisposable
{
    /// <summary>Required nonce length in bytes.</summary>
    int NonceSize { get; }

    /// <summary>Number of bytes the ciphertext is longer than the plaintext.</summary>
    int Overhead { get; }

    /// <summary>
    /// Encrypts <paramref name="plaintext"/> into <paramref name="ciphertext"/>, which must be
    /// exactly <c>plaintext.Length + Overhead</c> bytes long.
    /// </summary>
    void Seal(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData, Span<byte> ciphertext);

    /// <summary>
    /// Decrypts and verifies <paramref name="ciphertext"/> into <paramref name="plaintext"/>, which
    /// must be exactly <c>ciphertext.Length - Overhead</c> bytes long.
    /// Returns false if authentication failed; <paramref name="plaintext"/> is then undefined.
    /// </summary>
    bool Open(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> associatedData, Span<byte> plaintext);
}

/// <summary>Convenience helpers on top of <see cref="IAeadCipher"/>.</summary>
public static class AeadCipherExtensions
{
    public static byte[] Seal(this IAeadCipher aead, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData)
    {
        var outBuf = new byte[plaintext.Length + aead.Overhead];
        aead.Seal(nonce, plaintext, associatedData, outBuf);
        return outBuf;
    }

    public static byte[]? Open(this IAeadCipher aead, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> associatedData)
    {
        if (ciphertext.Length < aead.Overhead) return null;
        var outBuf = new byte[ciphertext.Length - aead.Overhead];
        return aead.Open(nonce, ciphertext, associatedData, outBuf) ? outBuf : null;
    }
}
