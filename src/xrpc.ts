/**
 * XRPC's failures, as atproto's servers answer them: an HTTP status and `{error, message}`, named as the reference group host names them, so a client tells one refusal from another by its name.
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

/**
 * A token refused, as a resource server answers (RFC 9449, and the reference's `oauth_resource.rs`): 401, its OAuth error named in a `WWW-Authenticate: DPoP` challenge and in the body, with the nonce for the client's next proof.
 */
export class TokenRefusalError extends Error {
  override readonly name = "TokenRefusalError";
  readonly error: string;
  readonly nonce: string;

  constructor(error: string, message: string, nonce: string) {
    super(message);
    this.error = error;
    this.nonce = nonce;
  }
}

/** The OAuth errors a token or its proof is refused with. */
export const OAUTH_ERRORS: ReadonlySet<string> = new Set([
  "invalid_token",
  "invalid_dpop_proof",
  "use_dpop_nonce"
]);

export const invalid = (message: string): XrpcError =>
  new XrpcError(400, "InvalidRequest", message);

/** Refuses a procedure's input as atproto's `xrpc-server` refuses it, in its words: none sent (`empty`), no `Content-Type`, or one other than `encoding` (any at all, where the lexicon takes every encoding), read lower-cased and its parameters dropped. */
export const checkEncoding = (
  headers: Headers,
  encoding: string,
  empty: boolean
): void => {
  if (empty) {
    throw invalid("A request body is expected but none was provided");
  }

  const type = headers.get("content-type")?.split(";")[0]?.trim().toLowerCase();

  if (type === undefined || type === "") {
    throw invalid("Request encoding (Content-Type) required but not provided");
  }

  if (encoding !== "*/*" && type !== encoding) {
    throw invalid(`Wrong request encoding (Content-Type): ${type}`);
  }
};

export const unauthorized = (error: string, message: string): XrpcError =>
  new XrpcError(401, error, message);

export const repoNotFound = (repo: string): XrpcError =>
  new XrpcError(400, "RepoNotFound", `no repo ${repo} here`);

/** The refusal of `did`'s repo while it is not active, named for its `status` as atproto names it: `RepoTakendown` for an account taken down, `RepoDeactivated` for one switched off. */
export const inactive = (did: string, status: string): XrpcError =>
  status === "takendown"
    ? new XrpcError(400, "RepoTakendown", `${did} has been taken down`)
    : new XrpcError(400, "RepoDeactivated", `${did} is deactivated`);

/**
 * A failure as its caller is told it. A refusal says what it is; anything else went wrong inside the host, and the caller learns only that it did (`Internal Server Error`), while the log says what.
 */
export const failure = (cause: unknown): Response => {
  if (cause instanceof TokenRefusalError) {
    return Response.json(
      { error: cause.error, message: cause.message },
      {
        status: 401,
        headers: {
          "www-authenticate": `DPoP error="${cause.error}", error_description="${cause.message.replaceAll('"', "'")}"`,
          "dpop-nonce": cause.nonce,
          "access-control-expose-headers": "dpop-nonce, www-authenticate"
        }
      }
    );
  }

  if (cause instanceof XrpcError) {
    return Response.json(
      { error: cause.error, message: cause.message },
      { status: cause.status }
    );
  }

  // oxlint-disable-next-line no-console -- the log is where an internal failure is said
  console.error(cause);

  return Response.json(
    { error: "InternalServerError", message: "Internal Server Error" },
    { status: 500 }
  );
};

/** The parameter `name`, which the method needs. */
export const param = (params: URLSearchParams, name: string): string => {
  const value = params.get(name);

  if (value === null) {
    throw invalid(`${name} is required`);
  }

  return value;
};

/** The page size `limit` asks for: 1 to `max`, `fallback` unless it says. */
export const page = (
  params: URLSearchParams,
  fallback: number,
  max: number
): number => {
  const asked = params.get("limit");

  if (asked === null) {
    return fallback;
  }

  const limit = Number(asked);

  if (!/^\d+$/u.test(asked) || limit < 1 || limit > max) {
    throw invalid(`limit is 1 to ${String(max)}`);
  }

  return limit;
};

/**
 * What a Durable Object's method answers over RPC: its value, or the refusal it made, by name. A thrown error loses its name and status crossing RPC, so a refusal crosses as this and is thrown again on the Worker's side.
 */
export type Answer<T> =
  | { readonly value: T }
  | {
      readonly refused: {
        readonly status: number;
        readonly error: string;
        readonly message: string;
      };
    };

/** `run`'s value, or its refusal, as an answer. Anything else it throws is thrown. */
export const answer = async <T>(
  run: () => T | Promise<T>
): Promise<Answer<T>> => {
  try {
    return { value: await run() };
  } catch (cause) {
    if (cause instanceof XrpcError) {
      return {
        refused: {
          status: cause.status,
          error: cause.error,
          message: cause.message
        }
      };
    }

    throw cause;
  }
};

/** `run`'s value, or its refusal, as an answer, for a method that makes no change of its own across an await. */
export const answerNow = <T>(run: () => T): Answer<T> => {
  try {
    return { value: run() };
  } catch (cause) {
    if (cause instanceof XrpcError) {
      return {
        refused: {
          status: cause.status,
          error: cause.error,
          message: cause.message
        }
      };
    }

    throw cause;
  }
};

/** An answer's value, or its refusal thrown again. */
export const answered = async <T>(asked: Promise<Answer<T>>): Promise<T> => {
  const got = await asked;

  if ("refused" in got) {
    throw new XrpcError(
      got.refused.status,
      got.refused.error,
      got.refused.message
    );
  }

  return got.value;
};
