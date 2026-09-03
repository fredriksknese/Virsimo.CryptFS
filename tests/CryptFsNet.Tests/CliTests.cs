using System.Text;
using CryptFsNet.Cli;
using Xunit;

namespace CryptFsNet.Tests;

/// <summary>
/// Drives the <c>cryptfs</c> command line tool in-process, checking exit codes and output.
/// </summary>
public class CliTests
{
    private const string Password = "cli-test-password";

    /// <summary>Runs a command with stdout and stderr captured.</summary>
    private static (int ExitCode, string Out, string Err) Run(params string[] args)
    {
        TextWriter previousOut = Console.Out;
        TextWriter previousError = Console.Error;
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        try
        {
            Console.SetOut(stdout);
            Console.SetError(stderr);
            int exitCode = CliMain.Run(args);
            return (exitCode, stdout.ToString(), stderr.ToString());
        }
        finally
        {
            Console.SetOut(previousOut);
            Console.SetError(previousError);
        }
    }

    /// <summary>Creates a filesystem with a cheap scrypt cost and a known password.</summary>
    private static void InitVault(string path)
    {
        (int exitCode, _, string err) = Run("init", "-p", Password, "--scryptn", "10", "-q", path);
        Assert.True(exitCode == ExitCodes.Success, err);
    }

    [Fact]
    public void HelpListsEveryCommand()
    {
        (int exitCode, string output, _) = Run("help");
        Assert.Equal(ExitCodes.Success, exitCode);
        foreach (Command command in CommandSet.All) Assert.Contains(command.Name, output);
    }

    [Fact]
    public void UnknownCommandIsAUsageError()
    {
        (int exitCode, _, string err) = Run("frobnicate");
        Assert.Equal(ExitCodes.Usage, exitCode);
        Assert.Contains("unknown command", err);
    }

    [Fact]
    public void UnknownOptionIsAUsageError()
    {
        using TempDir dir = TestPaths.NewTempDir();
        (int exitCode, _, string err) = Run("ls", "--wat", dir.Path);
        Assert.Equal(ExitCodes.Usage, exitCode);
        Assert.Contains("unknown option", err);
    }

    [Fact]
    public void InitLsPutCatRmRoundTrip()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);

        using TempDir scratch = TestPaths.NewTempDir("cli-scratch");
        string inFile = Path.Combine(scratch.Path, "input.txt");
        File.WriteAllText(inFile, "cli round trip\n");

        Assert.Equal(ExitCodes.Success, Run("mkdir", "-p", Password, dir.Path, "docs").ExitCode);
        Assert.Equal(ExitCodes.Success, Run("put", "-p", Password, "-q", dir.Path, inFile, "docs/input.txt").ExitCode);

        (int lsCode, string lsOut, _) = Run("ls", "-p", Password, dir.Path);
        Assert.Equal(ExitCodes.Success, lsCode);
        Assert.Contains("docs/", lsOut);

        string outFile = Path.Combine(scratch.Path, "output.txt");
        Assert.Equal(ExitCodes.Success, Run("get", "-p", Password, "-q", dir.Path, "docs/input.txt", outFile).ExitCode);
        Assert.Equal("cli round trip\n", File.ReadAllText(outFile));

        // cat writes to the raw stdout stream, so only its exit code is observable here.
        Assert.Equal(ExitCodes.Success, Run("cat", "-p", Password, dir.Path, "docs/input.txt").ExitCode);

        Assert.Equal(ExitCodes.Success, Run("rm", "-p", Password, dir.Path, "docs/input.txt").ExitCode);
        (_, string lsOut2, _) = Run("ls", "-p", Password, dir.Path, "docs");
        Assert.Equal(string.Empty, lsOut2.Trim());
    }

    [Fact]
    public void WrongPasswordReturnsTheGocryptfsExitCode()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);

        (int exitCode, _, string err) = Run("ls", "-p", "not the password", dir.Path);
        Assert.Equal(ExitCodes.PasswordIncorrect, exitCode);
        Assert.Contains("Password incorrect", err);
    }

    [Fact]
    public void InfoReportsTheFeatureFlags()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);

        (int exitCode, string output, _) = Run("info", dir.Path);
        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("FeatureFlags:", output);
        Assert.Contains("HKDF", output);
        Assert.Contains("contentEncryption: AES-GCM-256", output);
    }

    [Fact]
    public void DumpMasterKeyMatchesTheKeyTheFilesystemUses()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);

        (int exitCode, string output, _) = Run("dumpmasterkey", "-p", Password, dir.Path);
        Assert.Equal(ExitCodes.Success, exitCode);
        string hex = output.Trim();
        Assert.Equal(64, hex.Length);

        // The dumped key must actually open the filesystem.
        Assert.Equal(ExitCodes.Success, Run("ls", "--masterkey", hex, dir.Path).ExitCode);
    }

    [Fact]
    public void ImportExtractAndFsck()
    {
        using TempDir source = TestPaths.NewTempDir("cli-src");
        using TempDir dir = TestPaths.NewTempDir();
        using TempDir restored = TestPaths.NewTempDir("cli-out");

        Directory.CreateDirectory(Path.Combine(source.Path, "nested"));
        File.WriteAllText(Path.Combine(source.Path, "a.txt"), "alpha");
        File.WriteAllText(Path.Combine(source.Path, "nested", "b.txt"), "beta");

        InitVault(dir.Path);
        Assert.Equal(ExitCodes.Success, Run("import", "-p", Password, "-q", dir.Path, source.Path).ExitCode);

        (int fsckCode, string fsckOut, _) = Run("fsck", "-p", Password, dir.Path);
        Assert.Equal(ExitCodes.Success, fsckCode);
        Assert.Contains("No problems found", fsckOut);

        Assert.Equal(ExitCodes.Success, Run("extract", "-p", Password, "-q", dir.Path, restored.Path).ExitCode);
        Assert.Equal("alpha", File.ReadAllText(Path.Combine(restored.Path, "a.txt")));
        Assert.Equal("beta", File.ReadAllText(Path.Combine(restored.Path, "nested", "b.txt")));
    }

    [Fact]
    public void FsckReportsCorruption()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);

        using TempDir scratch = TestPaths.NewTempDir("cli-scratch");
        string inFile = Path.Combine(scratch.Path, "input.bin");
        File.WriteAllBytes(inFile, new byte[5000]);
        Assert.Equal(ExitCodes.Success, Run("put", "-p", Password, "-q", dir.Path, inFile, "data.bin").ExitCode);

        // Flip a bit in the ciphertext.
        string cipherFile = Directory.EnumerateFiles(dir.Path)
            .Single(f => !Path.GetFileName(f).StartsWith("gocryptfs.", StringComparison.Ordinal));
        byte[] raw = File.ReadAllBytes(cipherFile);
        raw[^1] ^= 0x01;
        File.WriteAllBytes(cipherFile, raw);

        (int exitCode, _, string err) = Run("fsck", "-p", Password, dir.Path);
        Assert.Equal(ExitCodes.FsckErrors, exitCode);
        Assert.Contains("authentication failed", err);
    }

    [Fact]
    public void EncPathAndDecPathAreInverses()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);
        Assert.Equal(ExitCodes.Success, Run("mkdir", "-p", Password, dir.Path, "some/where").ExitCode);

        (int encCode, string encOut, _) = Run("encpath", "-p", Password, dir.Path, "some/where");
        Assert.Equal(ExitCodes.Success, encCode);
        string cipherPath = encOut.Trim();
        Assert.NotEmpty(cipherPath);

        (int decCode, string decOut, _) = Run("decpath", "-p", Password, dir.Path, cipherPath);
        Assert.Equal(ExitCodes.Success, decCode);
        Assert.Equal("some/where", decOut.Trim());
    }

    [Fact]
    public void XrayDescribesACiphertextFileWithoutAKey()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);

        using TempDir scratch = TestPaths.NewTempDir("cli-scratch");
        string inFile = Path.Combine(scratch.Path, "input.bin");
        File.WriteAllBytes(inFile, new byte[5000]);
        Assert.Equal(ExitCodes.Success, Run("put", "-p", Password, "-q", dir.Path, inFile, "data.bin").ExitCode);

        string cipherFile = Directory.EnumerateFiles(dir.Path)
            .Single(f => !Path.GetFileName(f).StartsWith("gocryptfs.", StringComparison.Ordinal));

        (int exitCode, string output, _) = Run("xray", cipherFile);
        Assert.Equal(ExitCodes.Success, exitCode);
        Assert.Contains("Header: Version: 2, Id: ", output);
        Assert.Contains("assuming AES-GCM-256 mode", output);
        // 5000 plaintext bytes span two blocks.
        Assert.Contains("Block  0:", output);
        Assert.Contains("Block  1:", output);
    }

    [Fact]
    public void PasswordCanComeFromAFileOrTheEnvironment()
    {
        using TempDir dir = TestPaths.NewTempDir();
        InitVault(dir.Path);

        using TempDir scratch = TestPaths.NewTempDir("cli-scratch");
        string passFile = Path.Combine(scratch.Path, "pw.txt");
        File.WriteAllText(passFile, Password + "\n", new UTF8Encoding(false));
        Assert.Equal(ExitCodes.Success, Run("ls", "--passfile", passFile, dir.Path).ExitCode);

        try
        {
            Environment.SetEnvironmentVariable(PasswordSource.PasswordEnvVar, Password);
            Assert.Equal(ExitCodes.Success, Run("ls", dir.Path).ExitCode);
        }
        finally
        {
            Environment.SetEnvironmentVariable(PasswordSource.PasswordEnvVar, null);
        }
    }

    [Theory]
    [InlineData("--aessiv", "AES-SIV-512")]
    [InlineData("--xchacha", "XChaCha20-Poly1305")]
    [InlineData("--plaintextnames", "AES-GCM-256")]
    [InlineData("--deterministic-names", "AES-GCM-256")]
    public void InitFlagsSelectTheRightFormat(string flag, string expectedAlgorithm)
    {
        using TempDir dir = TestPaths.NewTempDir();
        (int initCode, _, string err) = Run("init", "-p", Password, "--scryptn", "10", "-q", flag, dir.Path);
        Assert.True(initCode == ExitCodes.Success, err);

        (_, string info, _) = Run("info", dir.Path);
        Assert.Contains($"contentEncryption: {expectedAlgorithm}", info);

        using TempDir scratch = TestPaths.NewTempDir("cli-scratch");
        string inFile = Path.Combine(scratch.Path, "input.txt");
        File.WriteAllText(inFile, "mode check");
        Assert.Equal(ExitCodes.Success, Run("put", "-p", Password, "-q", dir.Path, inFile, "f.txt").ExitCode);

        string outFile = Path.Combine(scratch.Path, "output.txt");
        Assert.Equal(ExitCodes.Success, Run("get", "-p", Password, "-q", dir.Path, "f.txt", outFile).ExitCode);
        Assert.Equal("mode check", File.ReadAllText(outFile));
    }
}
