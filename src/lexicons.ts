/**
 * The lexicons the host answers its own methods by, from the reference host's copies under `lexicons/` (bluesky-social/group-host, MIT OR Apache-2.0). As there, a method's parameters and JSON input are checked against its lexicon once it is known who calls, before anything else, and refused as `InvalidRequest`, saying where and what is wrong; and a record of one of the group's own collections (`org.atgrp.*`) is checked against its lexicon before it is kept.
 */
import type { XrpcDefinition } from "@saeris/valicon";
import { compileLexicons } from "@saeris/valicon";
import * as v from "valibot";
import changeGroupKeys from "../lexicons/test/cumulus/changeGroupKeys.json";
import forgetMember from "../lexicons/test/cumulus/forgetMember.json";
import changeRotationKey from "../lexicons/test/cumulus/changeRotationKey.json";
import resealGroupKeys from "../lexicons/test/cumulus/resealGroupKeys.json";
import about from "../lexicons/org/atgrp/about.json";
import cancelJoinRequest from "../lexicons/org/atgrp/cancelJoinRequest.json";
import config from "../lexicons/org/atgrp/config.json";
import confirmation from "../lexicons/org/atgrp/confirmation.json";
import declaration from "../lexicons/org/atgrp/declaration.json";
import defs from "../lexicons/org/atgrp/defs.json";
import denyJoinRequest from "../lexicons/org/atgrp/denyJoinRequest.json";
import createGroup from "../lexicons/org/atgrp/internal/createGroup.json";
import internalDefs from "../lexicons/org/atgrp/internal/defs.json";
import redeemInviteCode from "../lexicons/org/atgrp/internal/redeemInviteCode.json";
import createInviteCode from "../lexicons/org/atgrp/internal/createInviteCode.json";
import disableInviteCode from "../lexicons/org/atgrp/internal/disableInviteCode.json";
import listInviteCodes from "../lexicons/org/atgrp/internal/listInviteCodes.json";
import addFounder from "../lexicons/org/atgrp/internal/addFounder.json";
import removeFounder from "../lexicons/org/atgrp/internal/removeFounder.json";
import listFounders from "../lexicons/org/atgrp/internal/listFounders.json";
import redeemAdmission from "../lexicons/org/atgrp/internal/redeemAdmission.json";
import declineInvite from "../lexicons/org/atgrp/internal/declineInvite.json";
import getActorGroups from "../lexicons/org/atgrp/internal/getActorGroups.json";
import getActorInvites from "../lexicons/org/atgrp/internal/getActorInvites.json";
import getGroup from "../lexicons/org/atgrp/internal/getGroup.json";
import getJoinRequest from "../lexicons/org/atgrp/internal/getJoinRequest.json";
import listInvites from "../lexicons/org/atgrp/internal/listInvites.json";
import listMembers from "../lexicons/org/atgrp/internal/listMembers.json";
import inbox from "../lexicons/org/atgrp/inbox.json";
import invite from "../lexicons/org/atgrp/invite.json";
import labeler from "../lexicons/org/atgrp/labeler.json";
import leaveGroup from "../lexicons/org/atgrp/leaveGroup.json";
import listJoinRequests from "../lexicons/org/atgrp/listJoinRequests.json";
import members from "../lexicons/org/atgrp/members.json";
import membership from "../lexicons/org/atgrp/membership.json";
import meta from "../lexicons/org/atgrp/meta.json";
import modDefs from "../lexicons/org/atgrp/mod/defs.json";
import querySelfHistory from "../lexicons/org/atgrp/mod/querySelfHistory.json";
import querySubjectHistory from "../lexicons/org/atgrp/mod/querySubjectHistory.json";
import querySubjects from "../lexicons/org/atgrp/mod/querySubjects.json";
import submitAppeal from "../lexicons/org/atgrp/mod/submitAppeal.json";
import submitReport from "../lexicons/org/atgrp/mod/submitReport.json";
import updateSubject from "../lexicons/org/atgrp/mod/updateSubject.json";
import policy from "../lexicons/org/atgrp/policy.json";
import requestJoin from "../lexicons/org/atgrp/requestJoin.json";
import role from "../lexicons/org/atgrp/role.json";
import rule from "../lexicons/org/atgrp/rule.json";
import space from "../lexicons/org/atgrp/space.json";
import getGroupAuth from "../lexicons/org/atgrp/internal/getGroupAuth.json";
import approveAuthorization from "../lexicons/org/atgrp/internal/approveAuthorization.json";
import declineAuthorization from "../lexicons/org/atgrp/internal/declineAuthorization.json";
import getAuthorization from "../lexicons/org/atgrp/internal/getAuthorization.json";
import getBrand from "../lexicons/org/atgrp/internal/getBrand.json";
import getViewer from "../lexicons/org/atgrp/internal/getViewer.json";
import cancelAccountMove from "../lexicons/org/atgrp/internal/cancelAccountMove.json";
import checkAddress from "../lexicons/org/atgrp/internal/checkAddress.json";
import createAppPassword from "../lexicons/org/atgrp/internal/createAppPassword.json";
import finishAccountMove from "../lexicons/org/atgrp/internal/finishAccountMove.json";
import getAccountMove from "../lexicons/org/atgrp/internal/getAccountMove.json";
import getActor from "../lexicons/org/atgrp/internal/getActor.json";
import listAppPasswords from "../lexicons/org/atgrp/internal/listAppPasswords.json";
import listConnectedApps from "../lexicons/org/atgrp/internal/listConnectedApps.json";
import listGroupTokens from "../lexicons/org/atgrp/internal/listGroupTokens.json";
import addRecoveryKey from "../lexicons/org/atgrp/internal/addRecoveryKey.json";
import listRecoveryKeys from "../lexicons/org/atgrp/internal/listRecoveryKeys.json";
import removeRecoveryKey from "../lexicons/org/atgrp/internal/removeRecoveryKey.json";
import listSpaceRecords from "../lexicons/org/atgrp/internal/listSpaceRecords.json";
import restoreGroup from "../lexicons/org/atgrp/internal/restoreGroup.json";
import revokeAppPassword from "../lexicons/org/atgrp/internal/revokeAppPassword.json";
import revokeConnectedApp from "../lexicons/org/atgrp/internal/revokeConnectedApp.json";
import revokeGroupToken from "../lexicons/org/atgrp/internal/revokeGroupToken.json";
import searchActors from "../lexicons/org/atgrp/internal/searchActors.json";
import startAccountMove from "../lexicons/org/atgrp/internal/startAccountMove.json";
import takeDownGroup from "../lexicons/org/atgrp/internal/takeDownGroup.json";
import adminDefs from "../lexicons/upstream/com/atproto/admin/defs.json";
import adminGetSubjectStatus from "../lexicons/upstream/com/atproto/admin/getSubjectStatus.json";
import adminUpdateSubjectStatus from "../lexicons/upstream/com/atproto/admin/updateSubjectStatus.json";
import identityGetRecommendedDidCredentials from "../lexicons/upstream/com/atproto/identity/getRecommendedDidCredentials.json";
import identityRequestPlcOperationSignature from "../lexicons/upstream/com/atproto/identity/requestPlcOperationSignature.json";
import identitySignPlcOperation from "../lexicons/upstream/com/atproto/identity/signPlcOperation.json";
import identitySubmitPlcOperation from "../lexicons/upstream/com/atproto/identity/submitPlcOperation.json";
import labelRecord from "../lexicons/upstream/com/atproto/label/record.json";
import managedspacePolicy from "../lexicons/upstream/com/atproto/managedspace/policy.json";
import memberspaceDefs from "../lexicons/upstream/com/atproto/memberspace/defs.json";
import memberspaceListMembers from "../lexicons/upstream/com/atproto/memberspace/listMembers.json";
import memberspaceMember from "../lexicons/upstream/com/atproto/memberspace/member.json";
import memberspacePolicy from "../lexicons/upstream/com/atproto/memberspace/policy.json";
import memberspacePutMembers from "../lexicons/upstream/com/atproto/memberspace/putMembers.json";
import memberspaceRemoveMembers from "../lexicons/upstream/com/atproto/memberspace/removeMembers.json";
import personalspacePolicy from "../lexicons/upstream/com/atproto/personalspace/policy.json";
import repoApplyWrites from "../lexicons/upstream/com/atproto/repo/applyWrites.json";
import repoCreateRecord from "../lexicons/upstream/com/atproto/repo/createRecord.json";
import repoDefs from "../lexicons/upstream/com/atproto/repo/defs.json";
import repoDeleteRecord from "../lexicons/upstream/com/atproto/repo/deleteRecord.json";
import repoImportRepo from "../lexicons/upstream/com/atproto/repo/importRepo.json";
import repoListMissingBlobs from "../lexicons/upstream/com/atproto/repo/listMissingBlobs.json";
import repoPutRecord from "../lexicons/upstream/com/atproto/repo/putRecord.json";
import repoUploadBlob from "../lexicons/upstream/com/atproto/repo/uploadBlob.json";
import serverActivateAccount from "../lexicons/upstream/com/atproto/server/activateAccount.json";
import serverCheckAccountStatus from "../lexicons/upstream/com/atproto/server/checkAccountStatus.json";
import serverCreateAccount from "../lexicons/upstream/com/atproto/server/createAccount.json";
import serverDeactivateAccount from "../lexicons/upstream/com/atproto/server/deactivateAccount.json";
import serverDefs from "../lexicons/upstream/com/atproto/server/defs.json";
import serverGetServiceAuth from "../lexicons/upstream/com/atproto/server/getServiceAuth.json";
import serverGetSession from "../lexicons/upstream/com/atproto/server/getSession.json";
import spaceApplyWrites from "../lexicons/upstream/com/atproto/space/applyWrites.json";
import spaceAuthorizeSpaceSync from "../lexicons/upstream/com/atproto/space/authorizeSpaceSync.json";
import spaceCreateRecord from "../lexicons/upstream/com/atproto/space/createRecord.json";
import spaceCreateSpace from "../lexicons/upstream/com/atproto/space/createSpace.json";
import spaceDefs from "../lexicons/upstream/com/atproto/space/defs.json";
import spaceClearRecords from "../lexicons/upstream/com/atproto/space/clearRecords.json";
import spaceDeleteRecord from "../lexicons/upstream/com/atproto/space/deleteRecord.json";
import spaceDeleteSpace from "../lexicons/upstream/com/atproto/space/deleteSpace.json";
import spaceExportSpaceMeta from "../lexicons/upstream/com/atproto/space/exportSpaceMeta.json";
import spaceGetBlob from "../lexicons/upstream/com/atproto/space/getBlob.json";
import spaceGetDelegationToken from "../lexicons/upstream/com/atproto/space/getDelegationToken.json";
import spaceGetLatestCommit from "../lexicons/upstream/com/atproto/space/getLatestCommit.json";
import spaceGetRecord from "../lexicons/upstream/com/atproto/space/getRecord.json";
import spaceGetRepo from "../lexicons/upstream/com/atproto/space/getRepo.json";
import spaceGetSpace from "../lexicons/upstream/com/atproto/space/getSpace.json";
import spaceImportRepo from "../lexicons/upstream/com/atproto/space/importRepo.json";
import spaceImportSpaceMeta from "../lexicons/upstream/com/atproto/space/importSpaceMeta.json";
import spaceListBlobs from "../lexicons/upstream/com/atproto/space/listBlobs.json";
import spaceListRecords from "../lexicons/upstream/com/atproto/space/listRecords.json";
import spaceListRepoOps from "../lexicons/upstream/com/atproto/space/listRepoOps.json";
import spaceListSpaces from "../lexicons/upstream/com/atproto/space/listSpaces.json";
import spaceListWriters from "../lexicons/upstream/com/atproto/space/listWriters.json";
import spaceNotifyCredentialsRevoked from "../lexicons/upstream/com/atproto/space/notifyCredentialsRevoked.json";
import spaceNotifyRepoUpdate from "../lexicons/upstream/com/atproto/space/notifyRepoUpdate.json";
import spaceNotifySpaceUpdate from "../lexicons/upstream/com/atproto/space/notifySpaceUpdate.json";
import spacePolicy from "../lexicons/upstream/com/atproto/space/policy.json";
import spacePutRecord from "../lexicons/upstream/com/atproto/space/putRecord.json";
import spaceRemoveWriter from "../lexicons/upstream/com/atproto/space/removeWriter.json";
import spaceUpdateSpace from "../lexicons/upstream/com/atproto/space/updateSpace.json";
import syncGetBlob from "../lexicons/upstream/com/atproto/sync/getBlob.json";
import identityResolveHandle from "../lexicons/upstream/com/atproto/identity/resolveHandle.json";
import repoDescribeRepo from "../lexicons/upstream/com/atproto/repo/describeRepo.json";
import repoGetRecord from "../lexicons/upstream/com/atproto/repo/getRecord.json";
import repoListRecords from "../lexicons/upstream/com/atproto/repo/listRecords.json";
import syncGetLatestCommit from "../lexicons/upstream/com/atproto/sync/getLatestCommit.json";
import syncGetRecord from "../lexicons/upstream/com/atproto/sync/getRecord.json";
import syncGetRepo from "../lexicons/upstream/com/atproto/sync/getRepo.json";
import syncGetRepoStatus from "../lexicons/upstream/com/atproto/sync/getRepoStatus.json";
import syncListRepos from "../lexicons/upstream/com/atproto/sync/listRepos.json";
import syncSubscribeRepos from "../lexicons/upstream/com/atproto/sync/subscribeRepos.json";
import syncListBlobs from "../lexicons/upstream/com/atproto/sync/listBlobs.json";
import labelDefs from "../lexicons/upstream/com/atproto/label/defs.json";
import strongRef from "../lexicons/upstream/com/atproto/repo/strongRef.json";
import { invalid, type XrpcError } from "./core/xrpc-error";

/** The most JSON input a method reads, as the reference host reads it. */
export const INPUT_AT_MOST = 2 * 1024 * 1024;

const DOCS = [
  changeGroupKeys,
  forgetMember,
  changeRotationKey,
  resealGroupKeys,
  redeemInviteCode,
  createInviteCode,
  disableInviteCode,
  listInviteCodes,
  addFounder,
  removeFounder,
  listFounders,
  redeemAdmission,
  getGroupAuth,
  approveAuthorization,
  declineAuthorization,
  getAuthorization,
  getBrand,
  getViewer,
  cancelAccountMove,
  checkAddress,
  createAppPassword,
  finishAccountMove,
  getAccountMove,
  getActor,
  listAppPasswords,
  listConnectedApps,
  listGroupTokens,
  addRecoveryKey,
  listRecoveryKeys,
  removeRecoveryKey,
  listSpaceRecords,
  restoreGroup,
  revokeAppPassword,
  revokeConnectedApp,
  revokeGroupToken,
  searchActors,
  startAccountMove,
  takeDownGroup,
  adminDefs,
  adminGetSubjectStatus,
  adminUpdateSubjectStatus,
  identityGetRecommendedDidCredentials,
  identityRequestPlcOperationSignature,
  identitySignPlcOperation,
  identitySubmitPlcOperation,
  labelRecord,
  managedspacePolicy,
  memberspaceDefs,
  memberspaceListMembers,
  memberspaceMember,
  memberspacePolicy,
  memberspacePutMembers,
  memberspaceRemoveMembers,
  personalspacePolicy,
  repoApplyWrites,
  repoCreateRecord,
  repoDefs,
  repoDeleteRecord,
  repoImportRepo,
  repoListMissingBlobs,
  repoPutRecord,
  repoUploadBlob,
  serverActivateAccount,
  serverCheckAccountStatus,
  serverCreateAccount,
  serverDeactivateAccount,
  serverDefs,
  serverGetServiceAuth,
  serverGetSession,
  spaceApplyWrites,
  spaceAuthorizeSpaceSync,
  spaceCreateRecord,
  spaceCreateSpace,
  spaceDefs,
  spaceClearRecords,
  spaceDeleteRecord,
  spaceDeleteSpace,
  spaceExportSpaceMeta,
  spaceGetBlob,
  spaceGetDelegationToken,
  spaceGetLatestCommit,
  spaceGetRecord,
  spaceGetRepo,
  spaceGetSpace,
  spaceImportRepo,
  spaceImportSpaceMeta,
  spaceListBlobs,
  spaceListRecords,
  spaceListRepoOps,
  spaceListSpaces,
  spaceListWriters,
  spaceNotifyCredentialsRevoked,
  spaceNotifyRepoUpdate,
  spaceNotifySpaceUpdate,
  spacePolicy,
  spacePutRecord,
  spaceRemoveWriter,
  spaceUpdateSpace,
  syncGetBlob,
  identityResolveHandle,
  repoDescribeRepo,
  repoGetRecord,
  repoListRecords,
  syncGetLatestCommit,
  syncGetRecord,
  syncGetRepo,
  syncGetRepoStatus,
  syncListRepos,
  syncSubscribeRepos,
  syncListBlobs,
  about,
  cancelJoinRequest,
  config,
  confirmation,
  createGroup,
  declaration,
  declineInvite,
  defs,
  denyJoinRequest,
  getActorGroups,
  getActorInvites,
  getGroup,
  getJoinRequest,
  inbox,
  internalDefs,
  invite,
  labelDefs,
  labeler,
  leaveGroup,
  listInvites,
  listJoinRequests,
  listMembers,
  members,
  membership,
  meta,
  modDefs,
  policy,
  querySelfHistory,
  querySubjectHistory,
  querySubjects,
  requestJoin,
  role,
  rule,
  space,
  strongRef,
  submitAppeal,
  submitReport,
  updateSubject
];

export const lexicons = compileLexicons(DOCS);

/** The main def of `nsid`'s lexicon, if it is one of this host's. */
export const mainOf = (nsid: string): unknown => {
  const doc = DOCS.find((one) => one.id === nsid);

  return doc === undefined ? undefined : Reflect.get(doc.defs, "main");
};

/** A parameter as a query's lexicon declares it. */
interface Param {
  readonly type?: string;
}

/** Each query's parameters, by name, as its document declares them: their types, to read a query string's text as. */
const PARAMS: ReadonlyMap<string, Readonly<Record<string, Param>>> = new Map(
  DOCS.flatMap((doc) => {
    const main: unknown = Reflect.get(doc.defs, "main");
    const parameters: unknown =
      typeof main === "object" && main !== null
        ? Reflect.get(main, "parameters")
        : undefined;
    const properties: unknown =
      typeof parameters === "object" && parameters !== null
        ? Reflect.get(parameters, "properties")
        : undefined;

    return typeof properties === "object" && properties !== null
      ? // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- a lexicon's parameters, each an object with its type
        [[doc.id, properties as Record<string, Param>] as const]
      : [];
  })
);

/** Where an issue is, as the reference names it: `Input/stewards/0/did`. */
const where = (issue: v.BaseIssue<unknown>, root: string): string => {
  const path = v.getDotPath(issue);

  return path === null ? root : `${root}/${path.replaceAll(".", "/")}`;
};

/** The first of `issues` as a refusal: a parameter missing as the reference says it, anything else where it is and what is wrong. */
const refusal = (
  issues: ReadonlyArray<v.BaseIssue<unknown>>,
  root: string
): XrpcError => {
  const [first] = issues;

  if (first === undefined) {
    return invalid(`${root} is not as its lexicon describes`);
  }

  // A required parameter missing, as the reference words it (its lexicons.rs test).
  if (
    root === "Params" &&
    first.input === undefined &&
    first.path?.length === 1
  ) {
    return invalid(
      `Error: Params must have the property "${String(first.path[0].key)}"`
    );
  }

  return invalid(`${where(first, root)} ${first.message}`);
};

/** The method `nsid`'s lexicon, compiled. */
const method = (nsid: string): XrpcDefinition => {
  const def = lexicons[nsid]?.["main"];

  if (
    def?.kind !== "definition" ||
    (def.type !== "query" &&
      def.type !== "procedure" &&
      def.type !== "subscription")
  ) {
    throw new Error(`no method lexicon for ${nsid}`);
  }

  return def;
};

/** Whether `nsid` is a procedure whose lexicon declares no output, so that a success answers nothing. */
export const answersNothing = (nsid: string): boolean => {
  const def = lexicons[nsid]?.["main"];

  return (
    def?.kind === "definition" &&
    def.type === "procedure" &&
    def.output === undefined
  );
};

/**
 * `input` as the procedure `nsid`'s lexicon describes it, or refused as `InvalidRequest`.
 */
export const checkInput = (nsid: string, input: unknown): void => {
  const def = method(nsid);

  if (def.type !== "procedure") {
    throw new Error(`no procedure lexicon for ${nsid}`);
  }

  const schema = def.input?.schema;

  if (schema === undefined) {
    return;
  }

  const result = v.safeParse(schema, input);

  if (!result.success) {
    throw refusal(result.issues, "Input");
  }
};

/** What a request sent a method, read only when the method asks for it: once it knows who calls, so a call of no one's is refused for that whatever it sent, as atproto's PDS refuses one. */
export type Sent<T = unknown> = () => T;

/** The input `sent` the procedure `nsid`, as its lexicon describes it, or refused as `InvalidRequest`. */
export const checked = (nsid: string, sent: Sent): unknown => {
  const body = sent();

  checkInput(nsid, body);

  return body;
};

/** A query string's value as its parameter's declared type reads it: an integer or a boolean from its text, which the lexicon then checks. */
const typed = (type: string | undefined, value: string): unknown => {
  if (type === "integer" && /^-?\d+$/u.test(value)) {
    return Number(value);
  }

  if (type === "boolean" && (value === "true" || value === "false")) {
    return value === "true";
  }

  return value;
};

/**
 * The query `nsid`'s parameters, read from `params` as its lexicon declares them, or refused as `InvalidRequest`: each it declares, if given; an array, each time it is given.
 */
export const checkParams = (
  nsid: string,
  params: URLSearchParams
): Record<string, unknown> => {
  const def = method(nsid);
  const read: Record<string, unknown> = {};

  for (const [name, { type }] of Object.entries(PARAMS.get(nsid) ?? {})) {
    const given = params.getAll(name);

    if (given.length > 0) {
      read[name] = type === "array" ? given : typed(type, given[0] ?? "");
    }
  }

  if (def.parameters !== undefined) {
    const result = v.safeParse(def.parameters, read);

    if (!result.success) {
      throw refusal(result.issues, "Params");
    }
  }

  return read;
};

/** Whether `value` is what the lexicon `nsid`'s `main`, an object or a record, describes: for one of atproto's own policies, or a memberspace's member, read from an archive that no method's input has checked. */
export const describes = (nsid: string, value: unknown): boolean => {
  const schema = lexicons[nsid]?.["main"];

  return schema?.kind === "schema" && v.is(schema, value);
};

/**
 * Refuses a record of one of the group's own collections (`org.atgrp.*`), or a label the group writes (`com.atproto.label.record`), that is not what its lexicon describes; a record of any other collection, or of one of ours with no lexicon here, passes unread, as the reference has it.
 */
export const checkRecord = (collection: string, record: unknown): void => {
  if (
    !collection.startsWith("org.atgrp.") &&
    collection !== "com.atproto.label.record"
  ) {
    return;
  }

  const schema = lexicons[collection]?.["main"];

  if (schema?.kind !== "schema") {
    return;
  }

  const result = v.safeParse(schema, record);

  if (!result.success) {
    throw refusal(result.issues, "Record");
  }
};
