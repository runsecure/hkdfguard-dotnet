using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Grpc.Core;
using Grpc.Core.Interceptors;
using Grpc.Net.Client;
using System.Runtime.CompilerServices;

namespace HkdfGuard.Pipeline.GoogleSecretManager;

/// <summary>
/// Zeroes the buffer gRPC received each response message into, once it has been deserialized.
/// Grpc.Net.Client reads every message into an array rented from the shared ArrayPool and returns it
/// uncleared, so a secret payload would otherwise stay in a pooled array that other code is handed
/// next. Deserialization copies the payload out first (into the ByteString the writer then zeroes),
/// so clearing the buffer afterwards loses nothing.
/// <para>
/// That covers a message sent as it is. A compressed one is read into the pooled array compressed and
/// decompressed into another buffer, which is the one handed to deserialization and zeroed here: the
/// compressed copy goes back to the pool uncleared, out of an interceptor's reach. So the channel the
/// writer makes for itself (<see cref="ChannelOptions"/>) accepts no compression at all; a caller
/// supplying its own CallInvoker should build its channel the same way.
/// </para>
/// </summary>
internal sealed class ReceiveBufferScrubber : Interceptor
{
    public override TResponse BlockingUnaryCall<TRequest, TResponse>(TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context, BlockingUnaryCallContinuation<TRequest, TResponse> continuation)
        => continuation(request, Scrubbing(context));

    public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(TRequest request,
        ClientInterceptorContext<TRequest, TResponse> context, AsyncUnaryCallContinuation<TRequest, TResponse> continuation)
        => continuation(request, Scrubbing(context));

    /// <summary>
    /// Options for a channel whose responses this can zero whole: no compression providers, so the
    /// channel asks for uncompressed responses, and one compressed regardless fails the call
    /// (Unimplemented) before it is read anywhere.
    /// </summary>
    public static GrpcChannelOptions ChannelOptions(ChannelCredentials credentials) => new()
    {
        Credentials = credentials,
        CompressionProviders = [],
    };

    // The same call, with a response marshaller that zeroes the received buffer after deserializing.
    private static ClientInterceptorContext<TRequest, TResponse> Scrubbing<TRequest, TResponse>(ClientInterceptorContext<TRequest, TResponse> context)
        where TRequest : class
        where TResponse : class
        => new(ScrubbingMethods<TRequest, TResponse>.For(context.Method), context.Host, context.Options);

    // One scrubbing method per method called, made once: Grpc.Net.Client keeps what it works out
    // about each Method instance for as long as the channel lives, so a new one per call would grow
    // that by an entry on every fetch. Held weakly, though a generated client's methods are statics.
    private static class ScrubbingMethods<TRequest, TResponse>
        where TRequest : class
        where TResponse : class
    {
        private static readonly ConditionalWeakTable<Method<TRequest, TResponse>, Method<TRequest, TResponse>> Methods = new();

        public static Method<TRequest, TResponse> For(Method<TRequest, TResponse> method) => Methods.GetValue(method, Create);

        private static Method<TRequest, TResponse> Create(Method<TRequest, TResponse> method)
        {
            var deserialize = method.ResponseMarshaller.ContextualDeserializer;
            var marshaller = new Marshaller<TResponse>(method.ResponseMarshaller.ContextualSerializer, received =>
            {
                try
                {
                    return deserialize(received);
                }
                finally
                {
                    foreach (var segment in received.PayloadAsReadOnlySequence())
                        CryptographicOperations.ZeroMemory(MemoryMarshal.AsMemory(segment).Span);
                }
            });

            return new Method<TRequest, TResponse>(method.Type, method.ServiceName, method.Name, method.RequestMarshaller, marshaller);
        }
    }
}
