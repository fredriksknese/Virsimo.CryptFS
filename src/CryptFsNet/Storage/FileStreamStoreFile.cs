namespace CryptFsNet.Storage;

/// <summary>
/// Presents a <see cref="FileStream"/> the caller already owns as an <see cref="IStoreFile"/>,
/// so code holding one can still be handed to <see cref="Fs.CryptFileStream"/> directly.
/// </summary>
public sealed class FileStreamStoreFile(FileStream stream) : IStoreFile
{
    /// <summary>The wrapped stream.</summary>
    public FileStream Stream { get; } = stream;

    public long Length => Stream.Length;

    public void SetLength(long value) => Stream.SetLength(value);

    public int Read(long offset, Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = RandomAccess.Read(Stream.SafeFileHandle, buffer[total..], offset + total);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    public void Write(long offset, ReadOnlySpan<byte> data) =>
        RandomAccess.Write(Stream.SafeFileHandle, data, offset);

    public void Flush() => Stream.Flush();

    public void SetLastWriteTimeUtc(DateTime value) => File.SetLastWriteTimeUtc(Stream.SafeFileHandle, value);

    public void Dispose() => Stream.Dispose();
}
