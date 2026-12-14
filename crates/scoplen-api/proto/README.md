# Gateway and agent gRPC

The [Gateway Control service](spl/gateway/v1/control.proto) and the
[Agent service](spl/agent/v1/agent.proto) define the messages exchanged over
internal mTLS connections. Authenticate the peer before accepting a request.
Enforce the byte and collection limits in the field comments before allocation.

The API crate uses Prost to generate Rust message bindings and a compiled
`FileDescriptorSet`. TypeScript consumers can import messages, enums, oneof
types, and service metadata from `@scoplen/api/proto`.

Check the TypeScript bindings against both definitions from the repository root.

```sh
node crates/scoplen-api/openapi/check-proto.mjs
```
