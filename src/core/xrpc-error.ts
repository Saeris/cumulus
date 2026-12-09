/**
 * An XRPC refusal, the part of `src/xrpc.ts` the host's decisions throw: an HTTP status and a name, as atproto's servers answer them and the reference group host names them, so a client tells one refusal from another by its name. Answering one over HTTP, and across a Durable Object's RPC, stays in `src/xrpc.ts`.
 */

/** XRPC's names for a status, where a refusal names none, with the words the reference host answers them in. */
const NAMED: Readonly<
  Record<number, readonly [error: string, message: string]>
> = {
  400: ["InvalidRequest", "Bad Request"],
  401: ["AuthenticationRequired", "Unauthorized"],
  403: ["Forbidden", "Forbidden"],
  404: ["XRPCNotSupported", "Not Found"],
  413: ["PayloadTooLarge", "Payload Too Large"],
  500: ["InternalServerError", "Internal Server Error"],
  501: ["MethodNotImplemented", "Method Not Implemented"],
  502: ["UpstreamFailure", "Bad Gateway"]
};

/** A refusal: its status, its name, and what it says. */
export class XrpcError extends Error {
  override readonly name = "XrpcError";
  readonly status: number;
  readonly error: string;

  constructor(status: number, error?: string, message?: string) {
    const [named, said] = NAMED[status] ?? [
      "InternalServerError",
      "Internal Server Error"
    ];

    super(message ?? said);
    this.status = status;
    this.error = error ?? named;
  }
}

export const invalid = (message: string): XrpcError =>
  new XrpcError(400, "InvalidRequest", message);
