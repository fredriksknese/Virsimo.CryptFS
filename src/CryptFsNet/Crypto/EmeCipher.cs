using System.Security.Cryptography;

namespace CryptFsNet.Crypto;

/// <summary>
/// EME (ECB-Mix-ECB), the wide-block tweakable encryption mode gocryptfs uses for file names.
/// This is a port of github.com/rfjakob/eme, which implements the mode described in
/// "A Parallelizable Enciphering Mode" by Halevi and Rogaway.
///
/// Operates on 1..128 AES blocks (16..2048 bytes) with a 16-byte tweak.
/// </summary>
public sealed class EmeCipher : IDisposable
{
    /// <summary>AES block size in bytes; also the tweak length.</summary>
    public const int BlockSize = 16;

    private readonly Aes _aes;

    public EmeCipher(ReadOnlySpan<byte> key)
    {
        _aes = Aes.Create();
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _aes.Key = key.ToArray();
    }

    public byte[] Encrypt(ReadOnlySpan<byte> tweak, ReadOnlySpan<byte> plaintext) => Transform(tweak, plaintext, encrypt: true);

    public byte[] Decrypt(ReadOnlySpan<byte> tweak, ReadOnlySpan<byte> ciphertext) => Transform(tweak, ciphertext, encrypt: false);

    /// <summary>
    /// Multiplication by two in GF(2^128) as specified in the EME-32 draft.
    /// Note this uses a different bit convention than <see cref="AesCmac.Dbl"/>.
    /// </summary>
    private static void MultByTwo(Span<byte> output, ReadOnlySpan<byte> input)
    {
        Span<byte> tmp = stackalloc byte[16];
        tmp[0] = (byte)(2 * input[0]);
        if (input[15] >= 128) tmp[0] ^= 135;
        for (int j = 1; j < 16; j++)
        {
            tmp[j] = (byte)(2 * input[j]);
            if (input[j - 1] >= 128) tmp[j] += 1;
        }
        tmp.CopyTo(output);
    }

    private static void XorBlocks(Span<byte> output, ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        for (int i = 0; i < a.Length; i++) output[i] = (byte)(a[i] ^ b[i]);
    }

    /// <summary>Precomputes L_i = 2^i * L for messages of "blocks" AES blocks.</summary>
    private byte[] TabulateL(int blocks)
    {
        Span<byte> zero = stackalloc byte[16];
        zero.Clear();
        Span<byte> li = stackalloc byte[16];
        _aes.EncryptEcb(zero, li, PaddingMode.None);

        byte[] table = new byte[blocks * 16];
        for (int i = 0; i < blocks; i++)
        {
            MultByTwo(li, li);
            li.CopyTo(table.AsSpan(i * 16, 16));
        }
        return table;
    }

    private void AesTransform(Span<byte> destination, ReadOnlySpan<byte> source, bool encrypt)
    {
        if (encrypt) _aes.EncryptEcb(source, destination, PaddingMode.None);
        else _aes.DecryptEcb(source, destination, PaddingMode.None);
    }

    private byte[] Transform(ReadOnlySpan<byte> tweak, ReadOnlySpan<byte> input, bool encrypt)
    {
        if (tweak.Length != BlockSize) throw new ArgumentException("tweak must be 16 bytes", nameof(tweak));
        if (input.Length % BlockSize != 0) throw new ArgumentException("data must be a multiple of 16 bytes", nameof(input));

        int m = input.Length / BlockSize;
        if (m == 0 || m > 16 * 8) throw new ArgumentException("EME operates on 1 to 128 block-cipher blocks", nameof(input));

        byte[] lTable = TabulateL(m);
        byte[] c = new byte[input.Length];
        Span<byte> ppj = stackalloc byte[16];

        for (int j = 0; j < m; j++)
        {
            // PPj = 2^(j-1)*L xor Pj ; PPPj = AES(PPj)
            XorBlocks(ppj, input.Slice(j * 16, 16), lTable.AsSpan(j * 16, 16));
            AesTransform(c.AsSpan(j * 16, 16), ppj, encrypt);
        }

        // MP = (xorSum PPPj) xor T
        Span<byte> mp = stackalloc byte[16];
        XorBlocks(mp, c.AsSpan(0, 16), tweak);
        for (int j = 1; j < m; j++) XorBlocks(mp, mp, c.AsSpan(j * 16, 16));

        // MC = AES(MP)
        Span<byte> mc = stackalloc byte[16];
        AesTransform(mc, mp, encrypt);

        // M = MP xor MC
        Span<byte> mBlock = stackalloc byte[16];
        XorBlocks(mBlock, mp, mc);
        for (int j = 1; j < m; j++)
        {
            MultByTwo(mBlock, mBlock);
            // CCCj = 2^(j-1)*M xor PPPj
            XorBlocks(c.AsSpan(j * 16, 16), c.AsSpan(j * 16, 16), mBlock);
        }

        // CCC1 = (xorSum CCCj) xor T xor MC
        Span<byte> ccc1 = stackalloc byte[16];
        XorBlocks(ccc1, mc, tweak);
        for (int j = 1; j < m; j++) XorBlocks(ccc1, ccc1, c.AsSpan(j * 16, 16));
        ccc1.CopyTo(c.AsSpan(0, 16));

        Span<byte> ccj = stackalloc byte[16];
        for (int j = 0; j < m; j++)
        {
            // CCj = AES(CCCj) ; Cj = 2^(j-1)*L xor CCj
            AesTransform(ccj, c.AsSpan(j * 16, 16), encrypt);
            XorBlocks(c.AsSpan(j * 16, 16), ccj, lTable.AsSpan(j * 16, 16));
        }

        CryptographicOperations.ZeroMemory(lTable);
        return c;
    }

    public void Dispose() => _aes.Dispose();
}
