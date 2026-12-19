namespace HkdfGuard.DataEncryptionKey.Test;

/// <summary>
/// KeyRingBuilder's input limits: a service name must follow ServiceNames. The builder sets no
/// limit on key files: it never reads them (spec D13) - the native library does, and enforces its own.
/// </summary>
public class KeyRingBuilderInputLimitsTests
{
    [Theory]
    [InlineData(".service")]
    [InlineData("my..service")]
    [InlineData("my-service")]
    [InlineData("")]
    public void WithServiceName_RejectsAnInvalidName(string serviceName)
    {
        var builder = new KeyRingBuilder();

        Assert.Throws<ArgumentException>(() => builder.WithServiceName(serviceName));
        Assert.Null(builder.ServiceName);
    }

    [Fact]
    public void WithServiceName_RejectsNull()
    {
        Assert.Throws<ArgumentNullException>(() => new KeyRingBuilder().WithServiceName(null!));
    }
}
