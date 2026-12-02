/**
 * The title of a conformance test: the claim it verifies (`spec/claims.ts`), by its id, then its words. It refuses a claim that isn't the host's or isn't marked verified, failing the file as it is collected, so a pending claim can't be tested; `claims.spec.ts` checks the other way, that each verified claim's test is in the file the register names.
 */
import { claims } from "../../../spec/claims";

export const claim = (id: string): string => {
  const found = claims.find((each) => each.id === id);

  if (found?.binds !== "host" || found.status.state !== "verified") {
    throw new Error(`${id} is no host claim spec/claims.ts marks verified`);
  }

  return `${id}: ${found.clause ?? found.quote}`;
};
