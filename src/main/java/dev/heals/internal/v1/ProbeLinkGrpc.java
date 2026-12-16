package dev.heals.internal.v1;

import static io.grpc.MethodDescriptor.generateFullMethodName;

/**
 * <pre>
 * The probe dials out and opens one stream. Apps never open an inbound port.
 * </pre>
 */
@io.grpc.stub.annotations.GrpcGenerated
public final class ProbeLinkGrpc {

  private ProbeLinkGrpc() {}

  public static final java.lang.String SERVICE_NAME = "heals.v1.ProbeLink";

  // Static method descriptors that strictly reflect the proto.
  private static volatile io.grpc.MethodDescriptor<dev.heals.internal.v1.ProbeMessage,
      dev.heals.internal.v1.HealerMessage> getConnectMethod;

  @io.grpc.stub.annotations.RpcMethod(
      fullMethodName = SERVICE_NAME + '/' + "Connect",
      requestType = dev.heals.internal.v1.ProbeMessage.class,
      responseType = dev.heals.internal.v1.HealerMessage.class,
      methodType = io.grpc.MethodDescriptor.MethodType.BIDI_STREAMING)
  public static io.grpc.MethodDescriptor<dev.heals.internal.v1.ProbeMessage,
      dev.heals.internal.v1.HealerMessage> getConnectMethod() {
    io.grpc.MethodDescriptor<dev.heals.internal.v1.ProbeMessage, dev.heals.internal.v1.HealerMessage> getConnectMethod;
    if ((getConnectMethod = ProbeLinkGrpc.getConnectMethod) == null) {
      synchronized (ProbeLinkGrpc.class) {
        if ((getConnectMethod = ProbeLinkGrpc.getConnectMethod) == null) {
          ProbeLinkGrpc.getConnectMethod = getConnectMethod =
              io.grpc.MethodDescriptor.<dev.heals.internal.v1.ProbeMessage, dev.heals.internal.v1.HealerMessage>newBuilder()
              .setType(io.grpc.MethodDescriptor.MethodType.BIDI_STREAMING)
              .setFullMethodName(generateFullMethodName(SERVICE_NAME, "Connect"))
              .setSampledToLocalTracing(true)
              .setRequestMarshaller(io.grpc.protobuf.ProtoUtils.marshaller(
                  dev.heals.internal.v1.ProbeMessage.getDefaultInstance()))
              .setResponseMarshaller(io.grpc.protobuf.ProtoUtils.marshaller(
                  dev.heals.internal.v1.HealerMessage.getDefaultInstance()))
              .setSchemaDescriptor(new ProbeLinkMethodDescriptorSupplier("Connect"))
              .build();
        }
      }
    }
    return getConnectMethod;
  }

  /**
   * Creates a new async stub that supports all call types for the service
   */
  public static ProbeLinkStub newStub(io.grpc.Channel channel) {
    io.grpc.stub.AbstractStub.StubFactory<ProbeLinkStub> factory =
      new io.grpc.stub.AbstractStub.StubFactory<ProbeLinkStub>() {
        @java.lang.Override
        public ProbeLinkStub newStub(io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
          return new ProbeLinkStub(channel, callOptions);
        }
      };
    return ProbeLinkStub.newStub(factory, channel);
  }

  /**
   * Creates a new blocking-style stub that supports all types of calls on the service
   */
  public static ProbeLinkBlockingV2Stub newBlockingV2Stub(
      io.grpc.Channel channel) {
    io.grpc.stub.AbstractStub.StubFactory<ProbeLinkBlockingV2Stub> factory =
      new io.grpc.stub.AbstractStub.StubFactory<ProbeLinkBlockingV2Stub>() {
        @java.lang.Override
        public ProbeLinkBlockingV2Stub newStub(io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
          return new ProbeLinkBlockingV2Stub(channel, callOptions);
        }
      };
    return ProbeLinkBlockingV2Stub.newStub(factory, channel);
  }

  /**
   * Creates a new blocking-style stub that supports unary and streaming output calls on the service
   */
  public static ProbeLinkBlockingStub newBlockingStub(
      io.grpc.Channel channel) {
    io.grpc.stub.AbstractStub.StubFactory<ProbeLinkBlockingStub> factory =
      new io.grpc.stub.AbstractStub.StubFactory<ProbeLinkBlockingStub>() {
        @java.lang.Override
        public ProbeLinkBlockingStub newStub(io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
          return new ProbeLinkBlockingStub(channel, callOptions);
        }
      };
    return ProbeLinkBlockingStub.newStub(factory, channel);
  }

  /**
   * Creates a new ListenableFuture-style stub that supports unary calls on the service
   */
  public static ProbeLinkFutureStub newFutureStub(
      io.grpc.Channel channel) {
    io.grpc.stub.AbstractStub.StubFactory<ProbeLinkFutureStub> factory =
      new io.grpc.stub.AbstractStub.StubFactory<ProbeLinkFutureStub>() {
        @java.lang.Override
        public ProbeLinkFutureStub newStub(io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
          return new ProbeLinkFutureStub(channel, callOptions);
        }
      };
    return ProbeLinkFutureStub.newStub(factory, channel);
  }

  /**
   * <pre>
   * The probe dials out and opens one stream. Apps never open an inbound port.
   * </pre>
   */
  public interface AsyncService {

    /**
     */
    default io.grpc.stub.StreamObserver<dev.heals.internal.v1.ProbeMessage> connect(
        io.grpc.stub.StreamObserver<dev.heals.internal.v1.HealerMessage> responseObserver) {
      return io.grpc.stub.ServerCalls.asyncUnimplementedStreamingCall(getConnectMethod(), responseObserver);
    }
  }

  /**
   * Base class for the server implementation of the service ProbeLink.
   * <pre>
   * The probe dials out and opens one stream. Apps never open an inbound port.
   * </pre>
   */
  public static abstract class ProbeLinkImplBase
      implements io.grpc.BindableService, AsyncService {

    @java.lang.Override public final io.grpc.ServerServiceDefinition bindService() {
      return ProbeLinkGrpc.bindService(this);
    }
  }

  /**
   * A stub to allow clients to do asynchronous rpc calls to service ProbeLink.
   * <pre>
   * The probe dials out and opens one stream. Apps never open an inbound port.
   * </pre>
   */
  public static final class ProbeLinkStub
      extends io.grpc.stub.AbstractAsyncStub<ProbeLinkStub> {
    private ProbeLinkStub(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      super(channel, callOptions);
    }

    @java.lang.Override
    protected ProbeLinkStub build(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      return new ProbeLinkStub(channel, callOptions);
    }

    /**
     */
    public io.grpc.stub.StreamObserver<dev.heals.internal.v1.ProbeMessage> connect(
        io.grpc.stub.StreamObserver<dev.heals.internal.v1.HealerMessage> responseObserver) {
      return io.grpc.stub.ClientCalls.asyncBidiStreamingCall(
          getChannel().newCall(getConnectMethod(), getCallOptions()), responseObserver);
    }
  }

  /**
   * A stub to allow clients to do synchronous rpc calls to service ProbeLink.
   * <pre>
   * The probe dials out and opens one stream. Apps never open an inbound port.
   * </pre>
   */
  public static final class ProbeLinkBlockingV2Stub
      extends io.grpc.stub.AbstractBlockingStub<ProbeLinkBlockingV2Stub> {
    private ProbeLinkBlockingV2Stub(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      super(channel, callOptions);
    }

    @java.lang.Override
    protected ProbeLinkBlockingV2Stub build(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      return new ProbeLinkBlockingV2Stub(channel, callOptions);
    }

    /**
     */
    @io.grpc.ExperimentalApi("https://github.com/grpc/grpc-java/issues/10918")
    public io.grpc.stub.BlockingClientCall<dev.heals.internal.v1.ProbeMessage, dev.heals.internal.v1.HealerMessage>
        connect() {
      return io.grpc.stub.ClientCalls.blockingBidiStreamingCall(
          getChannel(), getConnectMethod(), getCallOptions());
    }
  }

  /**
   * A stub to allow clients to do limited synchronous rpc calls to service ProbeLink.
   * <pre>
   * The probe dials out and opens one stream. Apps never open an inbound port.
   * </pre>
   */
  public static final class ProbeLinkBlockingStub
      extends io.grpc.stub.AbstractBlockingStub<ProbeLinkBlockingStub> {
    private ProbeLinkBlockingStub(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      super(channel, callOptions);
    }

    @java.lang.Override
    protected ProbeLinkBlockingStub build(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      return new ProbeLinkBlockingStub(channel, callOptions);
    }
  }

  /**
   * A stub to allow clients to do ListenableFuture-style rpc calls to service ProbeLink.
   * <pre>
   * The probe dials out and opens one stream. Apps never open an inbound port.
   * </pre>
   */
  public static final class ProbeLinkFutureStub
      extends io.grpc.stub.AbstractFutureStub<ProbeLinkFutureStub> {
    private ProbeLinkFutureStub(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      super(channel, callOptions);
    }

    @java.lang.Override
    protected ProbeLinkFutureStub build(
        io.grpc.Channel channel, io.grpc.CallOptions callOptions) {
      return new ProbeLinkFutureStub(channel, callOptions);
    }
  }

  private static final int METHODID_CONNECT = 0;

  private static final class MethodHandlers<Req, Resp> implements
      io.grpc.stub.ServerCalls.UnaryMethod<Req, Resp>,
      io.grpc.stub.ServerCalls.ServerStreamingMethod<Req, Resp>,
      io.grpc.stub.ServerCalls.ClientStreamingMethod<Req, Resp>,
      io.grpc.stub.ServerCalls.BidiStreamingMethod<Req, Resp> {
    private final AsyncService serviceImpl;
    private final int methodId;

    MethodHandlers(AsyncService serviceImpl, int methodId) {
      this.serviceImpl = serviceImpl;
      this.methodId = methodId;
    }

    @java.lang.Override
    @java.lang.SuppressWarnings("unchecked")
    public void invoke(Req request, io.grpc.stub.StreamObserver<Resp> responseObserver) {
      switch (methodId) {
        default:
          throw new AssertionError();
      }
    }

    @java.lang.Override
    @java.lang.SuppressWarnings("unchecked")
    public io.grpc.stub.StreamObserver<Req> invoke(
        io.grpc.stub.StreamObserver<Resp> responseObserver) {
      switch (methodId) {
        case METHODID_CONNECT:
          return (io.grpc.stub.StreamObserver<Req>) serviceImpl.connect(
              (io.grpc.stub.StreamObserver<dev.heals.internal.v1.HealerMessage>) responseObserver);
        default:
          throw new AssertionError();
      }
    }
  }

  public static final io.grpc.ServerServiceDefinition bindService(AsyncService service) {
    return io.grpc.ServerServiceDefinition.builder(getServiceDescriptor())
        .addMethod(
          getConnectMethod(),
          io.grpc.stub.ServerCalls.asyncBidiStreamingCall(
            new MethodHandlers<
              dev.heals.internal.v1.ProbeMessage,
              dev.heals.internal.v1.HealerMessage>(
                service, METHODID_CONNECT)))
        .build();
  }

  private static abstract class ProbeLinkBaseDescriptorSupplier
      implements io.grpc.protobuf.ProtoFileDescriptorSupplier, io.grpc.protobuf.ProtoServiceDescriptorSupplier {
    ProbeLinkBaseDescriptorSupplier() {}

    @java.lang.Override
    public com.google.protobuf.Descriptors.FileDescriptor getFileDescriptor() {
      return dev.heals.internal.v1.ProbeProto.getDescriptor();
    }

    @java.lang.Override
    public com.google.protobuf.Descriptors.ServiceDescriptor getServiceDescriptor() {
      return getFileDescriptor().findServiceByName("ProbeLink");
    }
  }

  private static final class ProbeLinkFileDescriptorSupplier
      extends ProbeLinkBaseDescriptorSupplier {
    ProbeLinkFileDescriptorSupplier() {}
  }

  private static final class ProbeLinkMethodDescriptorSupplier
      extends ProbeLinkBaseDescriptorSupplier
      implements io.grpc.protobuf.ProtoMethodDescriptorSupplier {
    private final java.lang.String methodName;

    ProbeLinkMethodDescriptorSupplier(java.lang.String methodName) {
      this.methodName = methodName;
    }

    @java.lang.Override
    public com.google.protobuf.Descriptors.MethodDescriptor getMethodDescriptor() {
      return getServiceDescriptor().findMethodByName(methodName);
    }
  }

  private static volatile io.grpc.ServiceDescriptor serviceDescriptor;

  public static io.grpc.ServiceDescriptor getServiceDescriptor() {
    io.grpc.ServiceDescriptor result = serviceDescriptor;
    if (result == null) {
      synchronized (ProbeLinkGrpc.class) {
        result = serviceDescriptor;
        if (result == null) {
          serviceDescriptor = result = io.grpc.ServiceDescriptor.newBuilder(SERVICE_NAME)
              .setSchemaDescriptor(new ProbeLinkFileDescriptorSupplier())
              .addMethod(getConnectMethod())
              .build();
        }
      }
    }
    return result;
  }
}
