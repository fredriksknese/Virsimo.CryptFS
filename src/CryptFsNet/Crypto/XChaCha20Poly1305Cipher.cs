using System.Buffers.Binary;
using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>
/// XChaCha20-Poly1305, the AEAD gocryptfs uses when the <c>XChaCha20Poly1305</c> feature flag is set.
/// The 192-bit nonce is split: the first 16 bytes derive a subkey via HChaCha20, the remaining
/// 8 bytes become the low half of the ChaCha20 nonce.
/// </summary>
public sealed class XChaCha20Poly1305Cipher : IAeadCipher
{
    /// <summary>Required key length in bytes.</summary>
    public const int KeyLen = 32;
    /// <summary>Nonce length in bytes (192 bits).</summary>
    public const int NonceLen = 24;
    /// <summary>Poly1305 tag length in bytes.</summary>
    public const int TagLen = 16;

    private readonly byte[] _key;

    public XChaCha20Poly1305Cipher(ReadOnlySpan<byte> key)
    {
        if (key.Length != KeyLen) throw new ArgumentException($"key must be {KeyLen} bytes", nameof(key));
        _key = key.ToArray();
    }

    public int NonceSize => NonceLen;

    public int Overhead => TagLen;

    public void Seal(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData, Span<byte> ciphertext)
    {
        if (nonce.Length != NonceLen) throw new ArgumentException($"nonce must be {NonceLen} bytes", nameof(nonce));
        if (ciphertext.Length != plaintext.Length + TagLen) throw new ArgumentException("wrong ciphertext buffer size", nameof(ciphertext));

        Span<byte> subkey = stackalloc byte[32];
        Span<byte> chachaNonce = stackalloc byte[12];
        DeriveSubkey(nonce, subkey, chachaNonce);

        Span<byte> body = ciphertext[..plaintext.Length];
        ChaCha20.XorKeyStream(subkey, chachaNonce, 1, plaintext, body);
        ComputeTag(subkey, chachaNonce, associatedData, body, ciphertext[plaintext.Length..]);

        CryptographicOperations.ZeroMemory(subkey);
    }

    public bool Open(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> associatedData, Span<byte> plaintext)
    {
        if (nonce.Length != NonceLen) throw new ArgumentException($"nonce must be {NonceLen} bytes", nameof(nonce));
        if (ciphertext.Length < TagLen) return false;
        if (plaintext.Length != ciphertext.Length - TagLen) throw new ArgumentException("wrong plaintext buffer size", nameof(plaintext));

        Span<byte> subkey = stackalloc byte[32];
        Span<byte> chachaNonce = stackalloc byte[12];
        DeriveSubkey(nonce, subkey, chachaNonce);

        ReadOnlySpan<byte> body = ciphertext[..^TagLen];
        Span<byte> expected = stackalloc byte[TagLen];
        ComputeTag(subkey, chachaNonce, associatedData, body, expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, ciphertext[^TagLen..]))
        {
            CryptographicOperations.ZeroMemory(subkey);
            return false;
        }

        ChaCha20.XorKeyStream(subkey, chachaNonce, 1, body, plaintext);
        CryptographicOperations.ZeroMemory(subkey);
        return true;
    }

    private void DeriveSubkey(ReadOnlySpan<byte> nonce, Span<byte> subkey, Span<byte> chachaNonce)
    {
        ChaCha20.HChaCha20(_key, nonce[..16], subkey);
        chachaNonce[0] = 0; chachaNonce[1] = 0; chachaNonce[2] = 0; chachaNonce[3] = 0;
        nonce[16..24].CopyTo(chachaNonce[4..]);
    }

    private static void ComputeTag(ReadOnlySpan<byte> subkey, ReadOnlySpan<byte> chachaNonce, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> ciphertext, Span<byte> tag)
    {
        Span<byte> polyKey = stackalloc byte[32];
        ChaCha20.KeyStream(subkey, chachaNonce, 0, polyKey);

        var poly = new Poly1305(polyKey);
        poly.Update(aad);
        poly.PadToBlock();
        poly.Update(ciphertext);
        poly.PadToBlock();

        Span<byte> lengths = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64LittleEndian(lengths, (ulong)aad.Length);
        BinaryPrimitives.WriteUInt64LittleEndian(lengths[8..], (ulong)ciphertext.Length);
        poly.Update(lengths);

        poly.Finish(tag);
        CryptographicOperations.ZeroMemory(polyKey);
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(_key);
}
