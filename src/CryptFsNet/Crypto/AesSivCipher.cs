using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>
/// AES-SIV (RFC 5297), exposed as an AEAD in the same way gocryptfs's <c>siv_aead</c> package
/// does it: the nonce is passed to S2V as the *last* associated-data item, and the synthetic IV
/// is prepended to the ciphertext.
///
/// gocryptfs only ever uses 64-byte keys (AES-256) and 16-byte nonces.
/// </summary>
public sealed class AesSivCipher : IAeadCipher
{
    /// <summary>
    /// The key length gocryptfs uses (AES-256). SIV also allows 32 and 48 byte keys, which this
    /// class accepts so the RFC 5297 test vectors can be reproduced.
    /// </summary>
    public const int KeyLen = 64;
    /// <summary>Nonce length gocryptfs uses. SIV itself accepts any length.</summary>
    public const int NonceLen = 16;
    /// <summary>Length of the synthetic IV prepended to the ciphertext.</summary>
    public const int TagLen = 16;

    private readonly AesCmac _cmac;
    private readonly Aes _ctrAes;

    /// <summary>CMAC of the all-zero block. A per-key constant, so it is computed once.</summary>
    private readonly byte[] _zeroMac = new byte[16];

    public AesSivCipher(ReadOnlySpan<byte> key)
    {
        if (key.Length is not (32 or 48 or 64))
            throw new ArgumentException($"key must be 32, 48 or 64 bytes (you passed {key.Length})", nameof(key));

        // RFC 5297: leftmost half is the S2V key, rightmost half is the CTR key.
        int half = key.Length / 2;
        _cmac = new AesCmac(key[..half]);
        _ctrAes = Aes.Create();
        _ctrAes.Mode = CipherMode.ECB;
        _ctrAes.Padding = PaddingMode.None;
        _ctrAes.Key = key[half..].ToArray();

        Span<byte> zero = stackalloc byte[16];
        zero.Clear();
        _cmac.ComputeMac(zero, _zeroMac);
    }

    public int NonceSize => NonceLen;

    public int Overhead => TagLen;

    public void Seal(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData, Span<byte> ciphertext)
    {
        if (nonce.Length != NonceLen) throw new ArgumentException($"nonce must be {NonceLen} bytes", nameof(nonce));
        if (ciphertext.Length != plaintext.Length + TagLen) throw new ArgumentException("wrong ciphertext buffer size", nameof(ciphertext));

        Span<byte> v = ciphertext[..TagLen];
        S2V(associatedData, nonce, plaintext, v);

        Span<byte> q = stackalloc byte[16];
        MakeCounter(v, q);
        Ctr(q, plaintext, ciphertext[TagLen..]);
    }

    public bool Open(ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> associatedData, Span<byte> plaintext)
    {
        if (nonce.Length != NonceLen) throw new ArgumentException($"nonce must be {NonceLen} bytes", nameof(nonce));
        if (ciphertext.Length < TagLen) return false;
        if (plaintext.Length != ciphertext.Length - TagLen) throw new ArgumentException("wrong plaintext buffer size", nameof(plaintext));

        ReadOnlySpan<byte> v = ciphertext[..TagLen];
        Span<byte> q = stackalloc byte[16];
        MakeCounter(v, q);
        Ctr(q, ciphertext[TagLen..], plaintext);

        Span<byte> expected = stackalloc byte[TagLen];
        S2V(associatedData, nonce, plaintext, expected);
        if (CryptographicOperations.FixedTimeEquals(expected, v)) return true;

        CryptographicOperations.ZeroMemory(plaintext);
        return false;
    }

    /// <summary>
    /// The general RFC 5297 interface: SIV-encrypt with an arbitrary list of associated-data
    /// strings, returning the synthetic IV followed by the ciphertext.
    /// </summary>
    public byte[] EncryptRfc5297(IReadOnlyList<byte[]> associatedData, ReadOnlySpan<byte> plaintext)
    {
        var output = new byte[TagLen + plaintext.Length];
        Span<byte> v = output.AsSpan(0, TagLen);

        Span<byte> d = stackalloc byte[16];
        Span<byte> tmp = stackalloc byte[16];
        InitS2V(d);
        foreach (byte[] s in associatedData) AbsorbString(s, d, tmp);
        FinishS2V(d, plaintext, v);

        Span<byte> q = stackalloc byte[16];
        MakeCounter(v, q);
        Ctr(q, plaintext, output.AsSpan(TagLen));
        return output;
    }

    /// <summary>
    /// The general RFC 5297 interface: SIV-decrypt. Returns null if authentication fails.
    /// </summary>
    public byte[]? DecryptRfc5297(IReadOnlyList<byte[]> associatedData, ReadOnlySpan<byte> ciphertext)
    {
        if (ciphertext.Length < TagLen) return null;
        ReadOnlySpan<byte> v = ciphertext[..TagLen];
        var plaintext = new byte[ciphertext.Length - TagLen];

        Span<byte> q = stackalloc byte[16];
        MakeCounter(v, q);
        Ctr(q, ciphertext[TagLen..], plaintext);

        Span<byte> d = stackalloc byte[16];
        Span<byte> tmp = stackalloc byte[16];
        Span<byte> expected = stackalloc byte[TagLen];
        InitS2V(d);
        foreach (byte[] s in associatedData) AbsorbString(s, d, tmp);
        FinishS2V(d, plaintext, expected);

        if (CryptographicOperations.FixedTimeEquals(expected, v)) return plaintext;
        CryptographicOperations.ZeroMemory(plaintext);
        return null;
    }

    private void InitS2V(Span<byte> d) => _zeroMac.CopyTo(d);

    /// <summary>
    /// S2V over the fixed gocryptfs string vector: (associatedData, nonce, plaintext).
    /// The plaintext is always the final string, as required by RFC 5297 section 2.4.
    /// </summary>
    private void S2V(ReadOnlySpan<byte> associatedData, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> final, Span<byte> result)
    {
        Span<byte> d = stackalloc byte[16];
        Span<byte> tmp = stackalloc byte[16];
        InitS2V(d);

        // Every string except the last one: D = dbl(D) xor CMAC(Si)
        AbsorbString(associatedData, d, tmp);
        AbsorbString(nonce, d, tmp);

        FinishS2V(d, final, result);
    }

    private void FinishS2V(ReadOnlySpan<byte> d, ReadOnlySpan<byte> final, Span<byte> result)
    {
        if (final.Length >= 16)
        {
            // T = Sn xorend D
            byte[] t = final.ToArray();
            for (int i = 0; i < 16; i++) t[t.Length - 16 + i] ^= d[i];
            _cmac.ComputeMac(t, result);
            CryptographicOperations.ZeroMemory(t);
        }
        else
        {
            // T = dbl(D) xor pad(Sn)
            Span<byte> t = stackalloc byte[16];
            AesCmac.Dbl(d, t);
            for (int i = 0; i < final.Length; i++) t[i] ^= final[i];
            t[final.Length] ^= 0x80;
            _cmac.ComputeMac(t, result);
        }
    }

    private void AbsorbString(ReadOnlySpan<byte> s, Span<byte> d, Span<byte> scratch)
    {
        AesCmac.Dbl(d, d);
        _cmac.ComputeMac(s, scratch);
        for (int i = 0; i < 16; i++) d[i] ^= scratch[i];
    }

    /// <summary>
    /// RFC 5297 section 2.5: bits 31 and 63 (counting from the right) are cleared before the
    /// synthetic IV is used as the CTR counter.
    /// </summary>
    private static void MakeCounter(ReadOnlySpan<byte> v, Span<byte> q)
    {
        v.CopyTo(q);
        q[8] &= 0x7F;
        q[12] &= 0x7F;
    }

    private void Ctr(ReadOnlySpan<byte> initialCounter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.IsEmpty) return;

        int blocks = (input.Length + 15) / 16;
        byte[] counters = new byte[blocks * 16];
        Span<byte> counter = stackalloc byte[16];
        initialCounter.CopyTo(counter);
        for (int i = 0; i < blocks; i++)
        {
            counter.CopyTo(counters.AsSpan(i * 16, 16));
            Increment(counter);
        }

        byte[] keystream = new byte[blocks * 16];
        _ctrAes.EncryptEcb(counters, keystream, PaddingMode.None);
        for (int i = 0; i < input.Length; i++) output[i] = (byte)(input[i] ^ keystream[i]);
        CryptographicOperations.ZeroMemory(keystream);
    }

    /// <summary>Increments the whole 128-bit big-endian counter block.</summary>
    private static void Increment(Span<byte> counter)
    {
        for (int i = 15; i >= 0; i--)
        {
            if (++counter[i] != 0) break;
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_zeroMac);
        _cmac.Dispose();
        _ctrAes.Dispose();
    }
}
