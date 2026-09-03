namespace CryptFsNet.Cli;

/// <summary>Thrown for anything the user can fix by retyping the command.</summary>
public sealed class UsageException(string message) : Exception(message);

/// <summary>
/// A small option parser. Options may be written with one or two leading dashes, and a value may
/// follow either after "=" or as the next argument, so all of these work:
/// <c>-p secret</c>, <c>--password secret</c>, <c>--password=secret</c>.
/// A bare "--" stops option parsing.
/// </summary>
public sealed class ArgParser
{
    private readonly Dictionary<string, string?> _options = new(StringComparer.Ordinal);
    private readonly List<string> _positional = [];

    /// <summary>Positional (non-option) arguments, in order.</summary>
    public IReadOnlyList<string> Positional => _positional;

    /// <summary>
    /// Parses <paramref name="args"/>.
    /// </summary>
    /// <param name="args">The raw arguments, excluding the command name.</param>
    /// <param name="valueOptions">Names of options that take a value.</param>
    /// <param name="flagOptions">Names of options that are plain on/off switches.</param>
    public static ArgParser Parse(IEnumerable<string> args, IReadOnlySet<string> valueOptions, IReadOnlySet<string> flagOptions)
    {
        var parser = new ArgParser();
        bool noMoreOptions = false;
        using IEnumerator<string> it = args.GetEnumerator();

        while (it.MoveNext())
        {
            string arg = it.Current;

            if (noMoreOptions || arg.Length == 0 || arg[0] != '-' || arg == "-")
            {
                parser._positional.Add(arg);
                continue;
            }
            if (arg == "--")
            {
                noMoreOptions = true;
                continue;
            }

            string body = arg.TrimStart('-');
            string? inlineValue = null;
            int eq = body.IndexOf('=');
            if (eq >= 0)
            {
                inlineValue = body[(eq + 1)..];
                body = body[..eq];
            }

            if (flagOptions.Contains(body))
            {
                // "--flag=false" is accepted so callers can turn a default-on flag off.
                parser._options[body] = inlineValue ?? "true";
                continue;
            }
            if (!valueOptions.Contains(body)) throw new UsageException($"unknown option \"{arg}\"");

            if (inlineValue is not null)
            {
                parser._options[body] = inlineValue;
                continue;
            }
            if (!it.MoveNext()) throw new UsageException($"option \"{arg}\" needs a value");
            parser._options[body] = it.Current;
        }

        return parser;
    }

    /// <summary>True if the named switch was given and is not "false".</summary>
    public bool Flag(params string[] names)
    {
        foreach (string name in names)
        {
            if (_options.TryGetValue(name, out string? value))
            {
                return !string.Equals(value, "false", StringComparison.OrdinalIgnoreCase) && value != "0";
            }
        }
        return false;
    }

    /// <summary>The value of the named option, or null.</summary>
    public string? Value(params string[] names)
    {
        foreach (string name in names)
        {
            if (_options.TryGetValue(name, out string? value)) return value;
        }
        return null;
    }

    /// <summary>The value of the named option parsed as an integer, or <paramref name="fallback"/>.</summary>
    public int IntValue(int fallback, params string[] names)
    {
        string? raw = Value(names);
        if (raw is null) return fallback;
        if (!int.TryParse(raw, out int parsed)) throw new UsageException($"\"{raw}\" is not a number");
        return parsed;
    }

    /// <summary>The positional argument at <paramref name="index"/>, or an error if it is missing.</summary>
    public string Required(int index, string name)
    {
        if (index >= _positional.Count) throw new UsageException($"missing argument: {name}");
        return _positional[index];
    }

    /// <summary>The positional argument at <paramref name="index"/>, or <paramref name="fallback"/>.</summary>
    public string Optional(int index, string fallback = "") =>
        index < _positional.Count ? _positional[index] : fallback;

    /// <summary>Rejects surplus positional arguments.</summary>
    public void RejectExtra(int expected)
    {
        if (_positional.Count > expected) throw new UsageException($"unexpected argument \"{_positional[expected]}\"");
    }
}
