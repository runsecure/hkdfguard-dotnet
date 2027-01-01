namespace HkdfGuard.Abstractions;

/// <summary>
/// The end of a provisioning pipeline that delivers secrets from a secret store as one encrypted file
/// per secret - the folder layout FilePerSecretCache reads at runtime - before a durable KEK exists.
/// An implementation is given the secrets to pull and an <see cref="IPipelineValueEncryptor"/> when
/// it is created; <see cref="PullSecretsAsync"/> reads each secret and encrypts it at once, bound to
/// its file name, keeping only the encrypted value; <see cref="WriteProtectedSecretFiles"/> then
/// writes one file per secret, or <see cref="WriteJsonSecrets"/> one JSON file of them all. No key ring is involved: the protector's key is the only one, and it
/// is handed to the native platform's wrap process once the files are written.
/// <para>
/// The protector belongs to the caller and is never disposed by the writer. Disposing the writer
/// releases its connection to the secret store.
/// </para>
/// </summary>
public interface ISecretPipelineWriter : IDisposable
{
    /// <summary>
    /// Every secret pulled, by file name: its value encrypted by the protector and formatted, as its
    /// file will hold it. Empty until <see cref="PullSecretsAsync"/> completes.
    /// </summary>
    public IReadOnlyDictionary<string, string> ProtectedSecrets { get; }

    /// <summary>
    /// Reads every secret the writer was created with and encrypts each value, keeping it in
    /// <see cref="ProtectedSecrets"/> - replacing whatever an earlier pull kept.
    /// </summary>
    /// <param name="cancellationToken">Cancels the reads</param>
    /// <exception cref="KeyNotFoundException">A secret has no value; every other secret is kept</exception>
    public Task PullSecretsAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Writes every secret in <see cref="ProtectedSecrets"/> as a file in
    /// <paramref name="folderPath"/>, creating the folder if it doesn't exist: the file named for it,
    /// holding its encrypted, formatted value as UTF-8. A file already there by that name is
    /// replaced, unless <paramref name="replaceExisting"/> is false: then nothing is written if any
    /// of them is there, so runs sharing a folder can't replace each other's values.
    /// </summary>
    /// <param name="folderPath">The folder to write to, absolute or relative to the working directory</param>
    /// <param name="replaceExisting">Whether a file already there by a secret's name is replaced
    /// (the default) or refused</param>
    /// <exception cref="ArgumentNullException">folderPath is null</exception>
    /// <exception cref="ArgumentException">folderPath is empty</exception>
    /// <exception cref="InvalidOperationException">No pull has completed</exception>
    /// <exception cref="IOException">replaceExisting is false and a file is already there</exception>
    public void WriteProtectedSecretFiles(string folderPath, bool replaceExisting = true);

    /// <summary>
    /// Writes every secret in <see cref="ProtectedSecrets"/> to one JSON file at
    /// <paramref name="filePath"/>, creating its folder if it doesn't exist: a single object with a
    /// member per secret, its file name mapped to its encrypted, formatted value. A file already
    /// there is replaced.
    /// </summary>
    /// <param name="filePath">The file to write, absolute or relative to the working directory</param>
    /// <exception cref="ArgumentNullException">filePath is null</exception>
    /// <exception cref="ArgumentException">filePath is empty</exception>
    /// <exception cref="InvalidOperationException">No pull has completed</exception>
    public void WriteJsonSecrets(string filePath);

    /// <summary>
    /// Writes every secret in <see cref="ProtectedSecrets"/> to <paramref name="destination"/> as a
    /// tar archive of the files <see cref="WriteProtectedSecretFiles"/> would write - for a remote
    /// tar to unpack, e.g. the stdin of <c>ssh -T host sudo -n tar -x --no-same-owner -f - -C folder</c>.
    /// destination is flushed and left open: close it afterwards, so tar sees the end of its input.
    /// </summary>
    /// <param name="destination">Where to write the archive: a process's standard input</param>
    /// <param name="cancellationToken">Cancels the write</param>
    /// <exception cref="ArgumentNullException">destination is null</exception>
    /// <exception cref="InvalidOperationException">No pull has completed</exception>
    public Task WriteProtectedSecretFilesAsync(Stream destination, CancellationToken cancellationToken = default);

    /// <summary>
    /// Writes every secret in <see cref="ProtectedSecrets"/> to <paramref name="destination"/> as
    /// the JSON object <see cref="WriteJsonSecrets"/> would write - for a remote command to store,
    /// e.g. the stdin of <c>ssh -T host sudo -n tee /etc/app/secrets.json</c>. destination is flushed
    /// and left open: close it afterwards, so the remote command sees the end of its input.
    /// </summary>
    /// <param name="destination">Where to write the JSON: a process's standard input</param>
    /// <param name="cancellationToken">Cancels the write</param>
    /// <exception cref="ArgumentNullException">destination is null</exception>
    /// <exception cref="InvalidOperationException">No pull has completed</exception>
    public Task WriteJsonSecretsAsync(Stream destination, CancellationToken cancellationToken = default);
}
