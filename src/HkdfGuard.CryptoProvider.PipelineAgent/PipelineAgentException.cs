namespace HkdfGuard.CryptoProvider.PipelineAgent;

/// <summary>hkdfguard-pipeline didn't answer, or what it answered can't be used.</summary>
public class PipelineAgentException : Exception
{
    internal PipelineAgentException(string message, Exception? innerException = null) : base(message, innerException)
    {
    }
}

/// <summary>hkdfguard-pipeline refused a call, or failed.</summary>
public sealed class PipelineToolException : PipelineAgentException
{
    internal PipelineToolException(string command, int exitCode, string toolMessage)
        : base($"hkdfguard-pipeline {command} failed (exit code {exitCode}): {toolMessage}")
    {
        Command = command;
        ExitCode = exitCode;
        ToolMessage = toolMessage;
    }

    /// <summary>The tool's command: start, encrypt, export or stop.</summary>
    public string Command { get; }

    /// <summary>
    /// The tool's exit code: 1 for a failure, 2 for arguments it doesn't take (another version of the
    /// tool, say), 128 plus the signal's number when a signal ended it.
    /// </summary>
    public int ExitCode { get; }

    /// <summary>
    /// What the tool wrote to standard error, made printable. It holds no secret value or key, but may
    /// name secrets, files, hosts and the agent's socket.
    /// </summary>
    public string ToolMessage { get; }
}
