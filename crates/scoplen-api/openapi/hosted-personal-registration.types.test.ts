// SPDX-License-Identifier: Apache-2.0
import { controlPlanePaths } from "./generated-paths";
import type {
  HostedPersonalGrant,
  HostedPersonalGrantNotFoundProblem,
  HostedPersonalGrantStart,
  HostedPersonalReceipt,
  HostedRegistrationChallengeRequest,
  components,
} from "./index";

declare const start: HostedPersonalGrantStart;
declare const pending: HostedPersonalGrant;
declare const receipt: HostedPersonalReceipt;
declare const problem: HostedPersonalGrantNotFoundProblem;

const issued: components["schemas"]["HostedPersonalGrantStart"] = start;
const commit: components["schemas"]["HostedPersonalReceipt"] = receipt;
const challenge: components["schemas"]["HostedRegistrationChallengeRequest"] = {
  grant_id: pending.id,
  grant_secret: "fixture",
  operation_id: "fixture",
  device_id: "fixture",
};
const code: "hosting.grant_not_found" = problem.code;
const servicePath: typeof controlPlanePaths[number] = "/hosting/personal-registration-grants/{grant}";
const challengePath: typeof controlPlanePaths[number] = "/auth/accounts/hosted-registration-challenges";

// @ts-expect-error A pending grant cannot stand in for a committed receipt.
const noAccount: HostedPersonalReceipt = pending;
// @ts-expect-error The service issue schema carries the digest only.
const rawSecret: HostedPersonalGrantStart = { ...start, grant_secret: "fixture" };
// @ts-expect-error Secret data is excluded from committed receipts.
const invalidReceipt: string = receipt.grant_secret;
// @ts-expect-error The native binding endpoint fixes the D-128 intent.
const confirmation: HostedRegistrationChallengeRequest = { ...challenge, intent: "confirm" };
// @ts-expect-error An unavailable grant records an unchanged outcome.
const mutation: HostedPersonalGrantNotFoundProblem = { ...problem, changed: true };

void [issued, commit, challenge, code, servicePath, challengePath, noAccount, rawSecret,
  invalidReceipt, confirmation, mutation];
