/**
 * The official examples' calls, in order, and what each expects back: the acceptance list for the slices that will run them. They are `examples/read-a-group/main.ts` and `examples/join-a-group/main.ts` in bluesky-social/group-host v0.9.0 (not vendored), on the spaces alpha's `@atproto/oauth-client-node`, `@atproto/lex` and `@atproto/lex-space` (`0.0.0-spaces-alpha-20261124235736`). The space calls are as `@atproto/lex-space`'s `SpaceReader` and `SpaceClient` make them at that version; the OAuth calls as atproto OAuth has a client make them.
 *
 * A step whose `needs` is `null` is one cumulus answers as the example expects today. `src/__tests__/spec/flows.spec.ts` checks that each such step's method is routed, and that each `org.atgrp.*` method a flow calls is the spec's, not a host's own.
 */

export interface Step {
  /** Who sends it. */
  readonly from: "app" | "browser" | "person's PDS";
  /** Who answers it. */
  readonly to: "group host" | "PLC directory" | "person's PDS" | "member's PDS";
  /** `GET` or `POST`, then an XRPC method's NSID or an HTTP path. */
  readonly call: string;
  readonly sends: string;
  readonly expects: string;
  /** What cumulus needs before it answers as the example expects, or `null` if it already does. */
  readonly needs: string | null;
}

export interface Flow {
  /** The example, as the reference host's repository names it. */
  readonly example: string;
  /** How it is run. */
  readonly run: string;
  readonly steps: readonly Step[];
}

const SPACES =
  "spaces: the meta and members spaces, and the com.atproto.space.* methods a space host answers";
const SETUP =
  "createGroup setting a group up: about, config, rules, roles and memberships in its spaces";
const OAUTH = "OAuth: the host as the group's authorization server";
const JOINING = "joining: org.atgrp.requestJoin and org.atgrp.listJoinRequests";
const INVITES =
  "invites: the group's repo in an invitee's inbox space, served at the host";

export const flows: readonly Flow[] = [
  {
    example: "read-a-group",
    run: "npm start <group handle or DID>: prints what anyone sees, then a link an admin of the group opens and approves at the host; then prints what the group's members see and its join requests",
    steps: [
      {
        from: "app",
        to: "group host",
        call: "GET com.atproto.identity.resolveHandle",
        sends:
          "handle: the group's handle (with HANDLE_RESOLVER set to the host; otherwise the group's address, GET /.well-known/atproto-did)",
        expects: "{ did }: the group's DID",
        needs: null
      },
      {
        from: "app",
        to: "PLC directory",
        call: "GET /<did>",
        sends: "the group's DID",
        expects:
          "its document: the handle in alsoKnownAs, the host as #atproto_pds, its #atproto and #atproto_kem keys",
        needs: null
      },
      {
        from: "app",
        to: "group host",
        call: "POST com.atproto.space.authorizeSpaceSync",
        sends:
          "space: at:space/<group>/org.atgrp.meta/self, credentialKey: a new P-256 did:key, no delegationToken",
        expects:
          "{ credential, spaceRev } while meta is publicRead; SpaceNotFound (an XRPC error) while it isn't",
        needs: SPACES
      },
      {
        from: "app",
        to: "group host",
        call: "GET com.atproto.space.listWriters",
        sends: "space, with the credential",
        expects:
          "the writer set: a com.atproto.space.defs#repoWrite for the group's DID",
        needs: SPACES
      },
      {
        from: "app",
        to: "group host",
        call: "GET com.atproto.space.getRepo",
        sends:
          "space, repo: the group's DID, with the credential and Accept-Signature",
        expects:
          "a STAR archive and a MAC agreed against the group's #atproto_kem key, holding org.atgrp.about/self and org.atgrp.config/self valid under the spec's lexicons",
        needs: `${SPACES}; ${SETUP}`
      },
      {
        from: "app",
        to: "group host",
        call: "GET /.well-known/oauth-protected-resource",
        sends: "nothing",
        expects: "authorization_servers: [the host]",
        needs: OAUTH
      },
      {
        from: "app",
        to: "group host",
        call: "GET /.well-known/oauth-authorization-server",
        sends: "nothing",
        expects:
          "atproto OAuth metadata: issuer the host, pushed authorization requests required, DPoP (ES256), client_id_metadata_document_supported, the atproto scope, token_endpoint_auth_method none among those supported",
        needs: OAUTH
      },
      {
        from: "app",
        to: "group host",
        call: "POST /oauth/par",
        sends:
          "client_id http://localhost?redirect_uri=http://127.0.0.1:<port>/callback&scope=…, PKCE (S256), state, login_hint: the group's DID, scope: atproto space:org.atgrp.meta?action=read space:org.atgrp.members?action=read rpc:org.atgrp.listJoinRequests?aud=*, a DPoP proof (again with the host's nonce after use_dpop_nonce)",
        expects: "{ request_uri, expires_in }",
        needs: OAUTH
      },
      {
        from: "browser",
        to: "group host",
        call: "GET /oauth/authorize",
        sends: "client_id, request_uri: the link the app prints",
        expects:
          "a page where a member signs in at their own PDS (the host as an OAuth client asking `atproto` alone) and approves with what their roles allow; then a redirect to the app's callback with code, state and iss",
        needs: OAUTH
      },
      {
        from: "app",
        to: "group host",
        call: "POST /oauth/token",
        sends:
          "grant_type authorization_code, code, code_verifier, redirect_uri, client_id, a DPoP proof",
        expects:
          "{ access_token, token_type: DPoP, refresh_token, scope narrowed to the approver's roles, sub: the group's DID, expires_in, member: the approver's DID }; sub's document names the same host as its authorization server. The app keeps the session only if the approver's roles hold include:org.atgrp.authManageAdmin",
        needs: OAUTH
      },
      {
        from: "app",
        to: "group host",
        call: "GET com.atproto.space.getDelegationToken",
        sends:
          "space: at:space/<group>/org.atgrp.members/self, with the DPoP session",
        expects: "{ token }",
        needs: `${SPACES}; ${OAUTH}`
      },
      {
        from: "app",
        to: "group host",
        call: "POST com.atproto.space.authorizeSpaceSync",
        sends: "space: the members space, credentialKey, delegationToken",
        expects:
          "{ credential, spaceRev }; then listWriters as above, now the group and each member who wrote there",
        needs: `${SPACES}; ${OAUTH}`
      },
      {
        from: "app",
        to: "group host",
        call: "GET com.atproto.space.getRepo",
        sends:
          "space: the members space, repo: the group's DID, with the credential and Accept-Signature",
        expects:
          "a STAR archive with its MAC: the group's org.atgrp.role, org.atgrp.membership, org.atgrp.rule and com.atproto.label.record records, valid under the spec's lexicons",
        needs: `${SPACES}; ${SETUP}`
      },
      {
        from: "app",
        to: "member's PDS",
        call: "GET com.atproto.space.getRepo",
        sends:
          "space: the members space, repo: a member's DID, with the group's credential and Accept-Signature",
        expects:
          "the member's org.atgrp.confirmation/self, verified against their PDS's MAC: a credential the group host issued, which the member's PDS accepts",
        needs: SPACES
      },
      {
        from: "app",
        to: "group host",
        call: "GET org.atgrp.listJoinRequests",
        sends:
          "no parameters (the session names the group), with the DPoP session",
        expects:
          "{ requests: [{ member, createdAt, message? }] } valid under the spec's lexicon; an XRPC error when the approver may not admit anyone",
        needs: `${JOINING}; ${OAUTH}`
      },
      {
        from: "app",
        to: "group host",
        call: "POST /oauth/revoke",
        sends: "the token, a DPoP proof",
        expects: "200, the grant ended",
        needs: OAUTH
      }
    ]
  },
  {
    example: "join-a-group",
    run: "npm start <your handle> <group handle or DID> [message]: prints a link the person opens to sign in at their own PDS; then makes their inbox, reads the group's invite, asks to join, and confirms if let in",
    steps: [
      {
        from: "app",
        to: "person's PDS",
        call: "POST /oauth/par",
        sends:
          "the person's own sign-in, scope: atproto space:org.atgrp.inbox?action=read&manage=create space:org.atgrp.members?authority=*&collection=org.atgrp.confirmation&action=create rpc:org.atgrp.requestJoin?aud=*; then /oauth/authorize in the browser and /oauth/token, all at their PDS",
        expects:
          "a session for the person: their PDS finds the org.atgrp.inbox and org.atgrp.members lexicons where atgrp.org publishes them. Nothing here is the host's",
        needs: null
      },
      {
        from: "app",
        to: "PLC directory",
        call: "GET /<did>",
        sends:
          "the group's DID (after resolving its handle as read-a-group does)",
        expects: "its document, the host as #atproto_pds",
        needs: null
      },
      {
        from: "app",
        to: "group host",
        call: "GET com.atproto.server.describeServer",
        sends: "nothing",
        expects:
          "{ did: the host's own DID }, which the app names as <did>#atgrp",
        needs: null
      },
      {
        from: "app",
        to: "person's PDS",
        call: "POST com.atproto.space.createSpace",
        sends:
          "the person's inbox, org.atgrp.inbox/self, under com.atproto.memberspace.policy { publicWrite: true }",
        expects: "the space, or SpaceAlreadyExists. Nothing here is the host's",
        needs: null
      },
      {
        from: "app",
        to: "group host",
        call: "GET com.atproto.space.getRepo",
        sends:
          "space: at:space/<person>/org.atgrp.inbox/self, repo: the group's DID, with a credential the person's PDS issued for their delegation token",
        expects:
          "the group's repo in the person's inbox: its org.atgrp.invite, valid under the spec's lexicon, if it invited them",
        needs: INVITES
      },
      {
        from: "person's PDS",
        to: "group host",
        call: "GET /.well-known/did.json",
        sends:
          "nothing: the person's PDS resolving did:web:<host> to send the app's call on",
        expects: "the host's document, naming its #atgrp service at its URL",
        needs: null
      },
      {
        from: "person's PDS",
        to: "group host",
        call: "POST org.atgrp.requestJoin",
        sends:
          "{ group, message? }, sent on by the person's PDS for atproto-proxy: <host did>#atgrp, with service auth for aud <host did>#atgrp and lxm org.atgrp.requestJoin",
        expects:
          "{ status: admitted, membership } (an open group, or a waiting invite) or { status: pending, request } (approval), valid under the spec's lexicon; JoinClosed for an invite-only group without an invite",
        needs: `${JOINING}; ${INVITES}`
      },
      {
        from: "app",
        to: "person's PDS",
        call: "POST com.atproto.space.putRecord",
        sends:
          "space: at:space/<group>/org.atgrp.members/self, org.atgrp.confirmation at self, in the person's own repo",
        expects: "the record written. Then their PDS tells the host",
        needs: null
      },
      {
        from: "person's PDS",
        to: "group host",
        call: "POST com.atproto.space.notifyRepoUpdate",
        sends:
          "the person's repo in the members space, its rev and digest, by service auth from the person",
        expects:
          "accepted: the person is a member whose roles write in members, so the host adds them to its writer set",
        needs: SPACES
      }
    ]
  }
];
