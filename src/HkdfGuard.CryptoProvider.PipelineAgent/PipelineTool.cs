using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace HkdfGuard.CryptoProvider.PipelineAgent;

/// <summary>Runs hkdfguard-pipeline.</summary>
internal static class PipelineTool
{
    /// <summary>More than the tool prints for any value: the longest it encrypts, in base64.</summary>
    internal const int MaxOutputLength = 2 * 1024 * 1024;

    /// <summary>The most of the tool's standard error kept.</summary>
    private const int MaxMessageLength = 8 * 1024;

    private const int FileNotFound = 2; // ENOENT

    /// <summary>All of this process's environment the tool is given: no credential is in it.</summary>
    private static readonly string[] Environment = ["PATH", "HOME", "LANG", "TZ"];

    /// <summary>
    /// Runs one of the tool's commands with input as its standard input, and returns its standard
    /// output. input is written from where it lies: pin it if it is secret. No exception quotes the
    /// arguments, which may name a secret.
    /// </summary>
    /// <exception cref="PipelineToolException">The tool failed</exception>
    /// <exception cref="PipelineAgentException">It took longer than timeout, and was killed, or printed too much</exception>
    /// <exception cref="FileNotFoundException">The tool isn't there</exception>
    /// <exception cref="OperationCanceledException">cancellationToken was cancelled, and the tool killed</exception>
    public static async Task<string> RunAsync(string tool, string command, IEnumerable<string> arguments, ReadOnlyMemory<byte> input,
        TimeSpan timeout, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var start = new ProcessStartInfo(tool, [command, .. arguments])
        {
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false,
        };
        var environment = Environment.Select(name => (name, value: System.Environment.GetEnvironmentVariable(name))).ToList();
        start.Environment.Clear();
        foreach (var (name, value) in environment.Where(variable => variable.value is not null))
            start.Environment[name] = value;

        using var process = new Process { StartInfo = start };
        try
        {
            process.Start();
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == FileNotFound)
        {
            throw new FileNotFoundException($"There is no hkdfguard-pipeline at '{tool}'.", tool, ex);
        }

        var stdout = ReadAsync(process.StandardOutput.BaseStream, MaxOutputLength);
        var stderr = ReadAsync(process.StandardError.BaseStream, MaxMessageLength);
        var finished = Task.WhenAll(WriteAsync(process.StandardInput.BaseStream, input), stdout, stderr, process.WaitForExitAsync(CancellationToken.None));
        using (var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            stop.CancelAfter(timeout);
            try
            {
                await finished.WaitAsync(stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                process.Kill();
                // Not waited for: a process the tool left behind may hold its pipes open.
                _ = finished.ContinueWith(static task => _ = task.Exception, CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                cancellationToken.ThrowIfCancellationRequested();
                throw new PipelineAgentException($"hkdfguard-pipeline {command} took over {timeout.TotalSeconds} seconds, and was killed.");
            }
        }

        if (process.ExitCode != 0)
            throw new PipelineToolException(command, process.ExitCode, Message((await stderr.ConfigureAwait(false)).Text));
        var (output, truncated) = await stdout.ConfigureAwait(false);
        return truncated ? throw new PipelineAgentException($"hkdfguard-pipeline {command} printed over {MaxOutputLength} bytes.") : output;
    }

    private static async Task WriteAsync(Stream stdin, ReadOnlyMemory<byte> input)
    {
        try
        {
            await using (stdin.ConfigureAwait(false))
                await stdin.WriteAsync(input).ConfigureAwait(false);
        }
        catch (IOException)
        {
            // The tool ended before it read it all: its exit code says why.
        }
    }

    // The first limit bytes stream gives. The rest is read and dropped, so the tool never blocks on a full pipe.
    private static async Task<(string Text, bool Truncated)> ReadAsync(Stream stream, int limit)
    {
        var kept = new MemoryStream();
        var buffer = new byte[8192];
        var truncated = false;
        int read;
        while ((read = await stream.ReadAsync(buffer).ConfigureAwait(false)) > 0)
        {
            var room = limit - (int)kept.Length;
            truncated |= read > room;
            kept.Write(buffer, 0, Math.Min(read, room));
        }

        return (Encoding.UTF8.GetString(kept.GetBuffer(), 0, (int)kept.Length), truncated);
    }

    private static string Message(string stderr)
    {
        const string prefix = "error: ";
        var message = stderr.StartsWith(prefix, StringComparison.Ordinal) ? stderr[prefix.Length..] : stderr;
        return Printable(string.Join(' ', message.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)));
    }

    /// <summary>text with every character a terminal or log wouldn't show as itself escaped.</summary>
    public static string Printable(string text)
    {
        var builder = new StringBuilder(text.Length);
        foreach (var rune in text.EnumerateRunes())
        {
            if (Rune.GetUnicodeCategory(rune) is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.OtherNotAssigned
                or UnicodeCategory.PrivateUse or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator)
                builder.Append(CultureInfo.InvariantCulture, $"\\u{{{rune.Value:x}}}");
            else
                builder.Append(rune);
        }

        return builder.ToString();
    }
}
