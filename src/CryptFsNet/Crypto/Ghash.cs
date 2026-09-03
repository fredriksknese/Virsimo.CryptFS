using System.Buffers.Binary;

namespace CryptFsNet.Crypto;

/// <summary>
/// The GF(2^128) multiplier behind GHASH, the universal hash used by GCM (NIST SP 800-38D,
/// section 6.4).
///
/// Field elements use the GCM bit convention: bit 0 of byte 0 (the most significant bit) is the
/// coefficient of x^0, so multiplying by x is a *right* shift.
///
/// Multiplication uses a 64 KiB table (16 byte positions x 256 values) built once per key, which
/// turns a block multiplication into 16 lookups and XORs. The table is immutable, so one instance
/// can be shared by concurrent hashers.
///
/// A PCLMULQDQ path would be several times faster on x86; it is deliberately not implemented here
/// because the table version is portable and its correctness is pinned by the GCM test vectors.
/// </summary>
internal sealed class GhashTable
{
    private const ulong R = 0xE100000000000000UL; // x^128 + x^7 + x^2 + x + 1

    // _hi/_lo[pos * 256 + b] == (byte value b at byte position pos) * H
    private readonly ulong[] _hi = new ulong[16 * 256];
    private readonly ulong[] _lo = new ulong[16 * 256];

    /// <param name="h">The hash subkey, AES(0).</param>
    internal GhashTable(ReadOnlySpan<byte> h)
    {
        if (h.Length != 16) throw new ArgumentException("H must be 16 bytes", nameof(h));

        // hx[j] = H * x^j for j = 0..7
        Span<ulong> hxHi = stackalloc ulong[8];
        Span<ulong> hxLo = stackalloc ulong[8];
        hxHi[0] = BinaryPrimitives.ReadUInt64BigEndian(h);
        hxLo[0] = BinaryPrimitives.ReadUInt64BigEndian(h[8..]);
        for (int j = 1; j < 8; j++)
        {
            ulong hi = hxHi[j - 1], lo = hxLo[j - 1];
            MulX(ref hi, ref lo);
            hxHi[j] = hi; hxLo[j] = lo;
        }

        // Byte position 0 is the most significant byte; its bits are x^0..x^7.
        for (int b = 0; b < 256; b++)
        {
            ulong hi = 0, lo = 0;
            for (int j = 0; j < 8; j++)
            {
                if ((b & (0x80 >> j)) != 0) { hi ^= hxHi[j]; lo ^= hxLo[j]; }
            }
            _hi[b] = hi;
            _lo[b] = lo;
        }

        // Every following byte position is the previous one multiplied by x^8.
        for (int pos = 1; pos < 16; pos++)
        {
            int prev = (pos - 1) * 256, cur = pos * 256;
            for (int b = 0; b < 256; b++)
            {
                ulong hi = _hi[prev + b], lo = _lo[prev + b];
                for (int k = 0; k < 8; k++) MulX(ref hi, ref lo);
                _hi[cur + b] = hi;
                _lo[cur + b] = lo;
            }
        }
    }

    /// <summary>Multiplies a field element by x (a right shift with reduction).</summary>
    private static void MulX(ref ulong hi, ref ulong lo)
    {
        ulong carry = lo & 1;
        lo = (lo >> 1) | (hi << 63);
        hi >>= 1;
        if (carry != 0) hi ^= R;
    }

    /// <summary>Multiplies the field element (x0, x1) by H in place.</summary>
    internal void Multiply(ref ulong x0, ref ulong x1)
    {
        ulong hi = 0, lo = 0;
        ulong[] tHi = _hi;
        ulong[] tLo = _lo;
        for (int pos = 0; pos < 8; pos++)
        {
            int idx = (pos << 8) + (int)((x0 >> ((7 - pos) * 8)) & 0xFF);
            hi ^= tHi[idx];
            lo ^= tLo[idx];
        }
        for (int pos = 0; pos < 8; pos++)
        {
            int idx = ((pos + 8) << 8) + (int)((x1 >> ((7 - pos) * 8)) & 0xFF);
            hi ^= tHi[idx];
            lo ^= tLo[idx];
        }
        x0 = hi;
        x1 = lo;
    }
}

/// <summary>GHASH accumulator. A value type so that concurrent callers get independent state.</summary>
internal struct Ghash
{
    private readonly GhashTable _table;
    private ulong _hi;
    private ulong _lo;

    internal Ghash(GhashTable table)
    {
        _table = table;
        _hi = 0;
        _lo = 0;
    }

    /// <summary>Absorbs data, zero-padding a trailing partial block on the right.</summary>
    internal void Update(ReadOnlySpan<byte> data)
    {
        while (data.Length >= 16)
        {
            _hi ^= BinaryPrimitives.ReadUInt64BigEndian(data);
            _lo ^= BinaryPrimitives.ReadUInt64BigEndian(data[8..]);
            _table.Multiply(ref _hi, ref _lo);
            data = data[16..];
        }
        if (data.IsEmpty) return;

        Span<byte> block = stackalloc byte[16];
        block.Clear();
        data.CopyTo(block);
        _hi ^= BinaryPrimitives.ReadUInt64BigEndian(block);
        _lo ^= BinaryPrimitives.ReadUInt64BigEndian(block[8..]);
        _table.Multiply(ref _hi, ref _lo);
    }

    /// <summary>Absorbs the final block holding the bit lengths of the AAD and the ciphertext.</summary>
    internal void UpdateLengths(ulong aadBits, ulong dataBits)
    {
        _hi ^= aadBits;
        _lo ^= dataBits;
        _table.Multiply(ref _hi, ref _lo);
    }

    internal readonly void WriteTo(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt64BigEndian(destination, _hi);
        BinaryPrimitives.WriteUInt64BigEndian(destination[8..], _lo);
    }
}
