using System.Buffers.Binary;

namespace CryptFsNet.Crypto;

/// <summary>
/// Poly1305 one-time authenticator (RFC 8439), the classic 5 x 26-bit limb formulation.
/// Input is buffered so that zero padding between AEAD sections is absorbed as ordinary
/// message bytes and only the very last block gets the "10*" treatment.
/// </summary>
internal sealed class Poly1305
{
    private const uint HiBit = 1u << 24;

    private readonly uint _r0, _r1, _r2, _r3, _r4;
    private readonly uint _s1, _s2, _s3, _s4;
    private uint _h0, _h1, _h2, _h3, _h4;
    private readonly uint _pad0, _pad1, _pad2, _pad3;

    private readonly byte[] _buffer = new byte[16];
    private int _bufferLen;

    internal Poly1305(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32) throw new ArgumentException("key must be 32 bytes", nameof(key));

        // r &= 0x0ffffffc0ffffffc0ffffffc0fffffff, split into 26-bit limbs.
        uint t0 = BinaryPrimitives.ReadUInt32LittleEndian(key);
        uint t1 = BinaryPrimitives.ReadUInt32LittleEndian(key[4..]);
        uint t2 = BinaryPrimitives.ReadUInt32LittleEndian(key[8..]);
        uint t3 = BinaryPrimitives.ReadUInt32LittleEndian(key[12..]);

        _r0 = t0 & 0x3ffffff;
        _r1 = ((t0 >> 26) | (t1 << 6)) & 0x3ffff03;
        _r2 = ((t1 >> 20) | (t2 << 12)) & 0x3ffc0ff;
        _r3 = ((t2 >> 14) | (t3 << 18)) & 0x3f03fff;
        _r4 = (t3 >> 8) & 0x00fffff;

        _s1 = _r1 * 5;
        _s2 = _r2 * 5;
        _s3 = _r3 * 5;
        _s4 = _r4 * 5;

        _pad0 = BinaryPrimitives.ReadUInt32LittleEndian(key[16..]);
        _pad1 = BinaryPrimitives.ReadUInt32LittleEndian(key[20..]);
        _pad2 = BinaryPrimitives.ReadUInt32LittleEndian(key[24..]);
        _pad3 = BinaryPrimitives.ReadUInt32LittleEndian(key[28..]);
    }

    internal void Update(ReadOnlySpan<byte> data)
    {
        if (_bufferLen > 0)
        {
            int take = Math.Min(16 - _bufferLen, data.Length);
            data[..take].CopyTo(_buffer.AsSpan(_bufferLen));
            _bufferLen += take;
            data = data[take..];
            if (_bufferLen < 16) return;
            ProcessBlock(_buffer, HiBit);
            _bufferLen = 0;
        }

        while (data.Length >= 16)
        {
            ProcessBlock(data, HiBit);
            data = data[16..];
        }

        if (!data.IsEmpty)
        {
            data.CopyTo(_buffer);
            _bufferLen = data.Length;
        }
    }

    /// <summary>Absorbs zero bytes until the total absorbed length is a multiple of 16.</summary>
    internal void PadToBlock()
    {
        if (_bufferLen == 0) return;
        Span<byte> zeros = stackalloc byte[16];
        zeros.Clear();
        Update(zeros[..(16 - _bufferLen)]);
    }

    private void ProcessBlock(ReadOnlySpan<byte> block, uint hibit)
    {
        uint t0 = BinaryPrimitives.ReadUInt32LittleEndian(block);
        uint t1 = BinaryPrimitives.ReadUInt32LittleEndian(block[4..]);
        uint t2 = BinaryPrimitives.ReadUInt32LittleEndian(block[8..]);
        uint t3 = BinaryPrimitives.ReadUInt32LittleEndian(block[12..]);

        _h0 += t0 & 0x3ffffff;
        _h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;
        _h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;
        _h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;
        _h4 += (t3 >> 8) | hibit;

        ulong d0 = (ulong)_h0 * _r0 + (ulong)_h1 * _s4 + (ulong)_h2 * _s3 + (ulong)_h3 * _s2 + (ulong)_h4 * _s1;
        ulong d1 = (ulong)_h0 * _r1 + (ulong)_h1 * _r0 + (ulong)_h2 * _s4 + (ulong)_h3 * _s3 + (ulong)_h4 * _s2;
        ulong d2 = (ulong)_h0 * _r2 + (ulong)_h1 * _r1 + (ulong)_h2 * _r0 + (ulong)_h3 * _s4 + (ulong)_h4 * _s3;
        ulong d3 = (ulong)_h0 * _r3 + (ulong)_h1 * _r2 + (ulong)_h2 * _r1 + (ulong)_h3 * _r0 + (ulong)_h4 * _s4;
        ulong d4 = (ulong)_h0 * _r4 + (ulong)_h1 * _r3 + (ulong)_h2 * _r2 + (ulong)_h3 * _r1 + (ulong)_h4 * _r0;

        ulong c = d0 >> 26; _h0 = (uint)d0 & 0x3ffffff;
        d1 += c; c = d1 >> 26; _h1 = (uint)d1 & 0x3ffffff;
        d2 += c; c = d2 >> 26; _h2 = (uint)d2 & 0x3ffffff;
        d3 += c; c = d3 >> 26; _h3 = (uint)d3 & 0x3ffffff;
        d4 += c; c = d4 >> 26; _h4 = (uint)d4 & 0x3ffffff;
        _h0 += (uint)c * 5; c = _h0 >> 26; _h0 &= 0x3ffffff;
        _h1 += (uint)c;
    }

    internal void Finish(Span<byte> tag)
    {
        if (_bufferLen > 0)
        {
            _buffer.AsSpan(_bufferLen).Clear();
            _buffer[_bufferLen] = 1;
            ProcessBlock(_buffer, 0);
            _bufferLen = 0;
        }

        // Fully carry h
        uint c = _h1 >> 26; _h1 &= 0x3ffffff;
        _h2 += c; c = _h2 >> 26; _h2 &= 0x3ffffff;
        _h3 += c; c = _h3 >> 26; _h3 &= 0x3ffffff;
        _h4 += c; c = _h4 >> 26; _h4 &= 0x3ffffff;
        _h0 += c * 5; c = _h0 >> 26; _h0 &= 0x3ffffff;
        _h1 += c;

        // g = h + -p
        uint g0 = _h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
        uint g1 = _h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
        uint g2 = _h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
        uint g3 = _h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
        uint g4 = unchecked(_h4 + c - (1u << 26));

        // Select h if h < p, else g
        uint mask = (g4 >> 31) - 1;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        _h0 = (_h0 & mask) | g0;
        _h1 = (_h1 & mask) | g1;
        _h2 = (_h2 & mask) | g2;
        _h3 = (_h3 & mask) | g3;
        _h4 = (_h4 & mask) | g4;

        // Collapse the limbs back into four 32-bit words
        uint f0 = _h0 | (_h1 << 26);
        uint f1 = (_h1 >> 6) | (_h2 << 20);
        uint f2 = (_h2 >> 12) | (_h3 << 14);
        uint f3 = (_h3 >> 18) | (_h4 << 8);

        // h += pad
        ulong f = (ulong)f0 + _pad0; f0 = (uint)f;
        f = (ulong)f1 + _pad1 + (f >> 32); f1 = (uint)f;
        f = (ulong)f2 + _pad2 + (f >> 32); f2 = (uint)f;
        f = (ulong)f3 + _pad3 + (f >> 32); f3 = (uint)f;

        BinaryPrimitives.WriteUInt32LittleEndian(tag, f0);
        BinaryPrimitives.WriteUInt32LittleEndian(tag[4..], f1);
        BinaryPrimitives.WriteUInt32LittleEndian(tag[8..], f2);
        BinaryPrimitives.WriteUInt32LittleEndian(tag[12..], f3);
    }
}
