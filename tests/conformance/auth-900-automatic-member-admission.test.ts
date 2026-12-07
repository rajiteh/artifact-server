import path from "node:path";
import {DatabaseSync} from "node:sqlite";

import {afterEach, beforeEach, describe, expect, test} from "vitest";
import {Redacted} from "effect";
import {z} from "zod";

import {loadAutomaticMemberAdmission} from
  "../../src/cli/admission-configuration.js";
import {
  browserLoginKinds,
  privateTeamBrowserAccess,
} from "../../src/core/browser-access.js";
import {createOidcIdentityProvider} from
  "../../src/identity/oidc-identity-provider.js";
import {
  createTestInstallation,
  removeTestInstallation,
  reserveLoopbackPort,
  startTestServer,
  type RunningTestServer,
  type TestInstallation,
} from "../support/runtime-harness.js";
import {
  startStubOidcLogin,
  startStubOidcProvider,
  type RunningStubOidcProvider,
} from "../support/stub-oidc-provider.js";

const administratorEmail = "administrator@example.test";
const teammateEmail = "teammate@example.test";
const clientSecret = "stub-oidc-client-secret-with-entropy";
const sessionResponseSchema = z.object({
  principal: z.object({id: z.string(), membershipRole: z.string()}),
});
const memberListSchema = z.object({
  members: z.array(z.object({
    email: z.string(),
    id: z.string(),
    role: z.string(),
    status: z.string(),
  })),
});
const failureSchema = z.object({
  error: z.object({code: z.string(), message: z.string()}),
});
const countRowSchema = z.object({total: z.number().int().nonnegative()});

interface ApplicationCookies {
  readonly csrf: string;
  readonly header: string;
}

describe("automatic member admission", () => {
  let installation: TestInstallation;
  let provider: RunningStubOidcProvider;
  let server: RunningTestServer | null = null;

  beforeEach(async () => {
    installation = await createTestInstallation();
    provider = await startStubOidcProvider({
      clientId: "artifact-server-oidc-test",
      clientSecret,
    });
  });

  afterEach(async () => {
    if (server !== null) await server.stop();
    server = null;
    await provider.stop();
    await removeTestInstallation(installation);
  });

  test("AUTH-900-B: a verified identity becomes a member on first login and reuses its binding", async () => {
    server = await startOidcServer(installation, provider);
    const administrator = await signIn(server, provider, {
      email: administratorEmail,
      subject: "stub-oidc-subject-administrator",
    });
    expect(administrator.status).toBe(303);

    const teammate = await signIn(server, provider, {
      email: teammateEmail,
      subject: "stub-oidc-subject-teammate",
    });
    expect(teammate.status).toBe(303);
    const teammateCookies = applicationCookies(teammate);
    const session = sessionResponseSchema.parse(await (await fetch(
      `${server.baseUrl}/api/v1/session`,
      {headers: {Cookie: teammateCookies.header}},
    )).json());
    expect(session.principal.membershipRole).toBe("member");

    const secondLogin = await signIn(server, provider, {
      email: teammateEmail,
      subject: "stub-oidc-subject-teammate",
    });
    expect(secondLogin.status).toBe(303);
    const secondSession = sessionResponseSchema.parse(await (await fetch(
      `${server.baseUrl}/api/v1/session`,
      {headers: {Cookie: applicationCookies(secondLogin).header}},
    )).json());
    expect(secondSession.principal.id).toBe(session.principal.id);

    const members = await listMembers(server, applicationCookies(administrator));
    expect(members.map(({email, role, status}) => ({email, role, status})))
      .toEqual(expect.arrayContaining([
        {email: administratorEmail, role: "administrator", status: "active"},
        {email: teammateEmail, role: "member", status: "active"},
      ]));
    expect(members).toHaveLength(2);
    expect(rowCount(installation, "external_identities")).toBe(2);
  });

  test("AUTH-900-F: automatic admission waits for the bootstrap administrator, refuses unverified email, and keeps deactivation", async () => {
    expect(loadAutomaticMemberAdmission({})).toBe(false);
    expect(loadAutomaticMemberAdmission({
      ARTIFACT_SERVER_AUTO_ADMIT_MEMBERS: "true",
    })).toBe(true);
    expect(() => loadAutomaticMemberAdmission({
      ARTIFACT_SERVER_AUTO_ADMIT_MEMBERS: "yes",
    })).toThrow("ARTIFACT_SERVER_AUTO_ADMIT_MEMBERS must be true or false.");

    server = await startOidcServer(installation, provider);
    const beforeBootstrap = await signIn(server, provider, {
      email: teammateEmail,
      subject: "stub-oidc-subject-teammate",
    });
    await expectDenied(beforeBootstrap, "IDENTITY_ADMISSION_DENIED");
    expect(rowCount(installation, "installation_members")).toBe(0);

    const administrator = await signIn(server, provider, {
      email: administratorEmail,
      subject: "stub-oidc-subject-administrator",
    });
    expect(administrator.status).toBe(303);
    const administratorCookies = applicationCookies(administrator);

    const unverified = await signIn(server, provider, {
      email: "unverified@example.test",
      emailVerified: false,
      subject: "stub-oidc-subject-unverified",
    });
    await expectDenied(unverified, "IDENTITY_ADMISSION_DENIED");
    expect(rowCount(installation, "installation_members")).toBe(1);

    const teammate = await signIn(server, provider, {
      email: teammateEmail,
      subject: "stub-oidc-subject-teammate",
    });
    expect(teammate.status).toBe(303);
    const teammateMember = (await listMembers(server, administratorCookies))
      .find((member) => member.email === teammateEmail);
    expect(teammateMember?.role).toBe("member");
    const deactivated = await fetch(
      `${server.baseUrl}/api/v1/members/${teammateMember?.id ?? ""}/deactivate`,
      {
        headers: browserMutationHeaders(server.baseUrl, administratorCookies),
        method: "POST",
      },
    );
    expect(deactivated.status).toBe(200);

    const afterDeactivation = await signIn(server, provider, {
      email: teammateEmail,
      subject: "stub-oidc-subject-teammate",
    });
    await expectDenied(afterDeactivation, "IDENTITY_ADMISSION_DENIED");
    const newSubject = await signIn(server, provider, {
      email: teammateEmail,
      subject: "stub-oidc-subject-teammate-new",
    });
    await expectDenied(newSubject, "IDENTITY_ADMISSION_DENIED");
    expect(rowCount(installation, "installation_members")).toBe(2);
    expect((await listMembers(server, administratorCookies))
      .find((member) => member.email === teammateEmail)?.status)
      .toBe("inactive");
  });
});

async function startOidcServer(
  installation: TestInstallation,
  provider: RunningStubOidcProvider,
): Promise<RunningTestServer> {
  const port = await reserveLoopbackPort();
  const applicationOrigin = `http://127.0.0.1:${port}`;
  return startTestServer(installation, {
    applicationOrigin,
    automaticMemberAdmission: true,
    bootstrapAdministratorEmail: administratorEmail,
    browserAccess: privateTeamBrowserAccess(browserLoginKinds.oidc),
    interactiveIdentityProvider: createOidcIdentityProvider({
      applicationOrigin,
      clientId: provider.clientId,
      clientSecret: Redacted.make(clientSecret, {label: "oidc-client-secret"}),
      issuer: provider.issuer,
      scopes: "openid email profile",
    }),
    port,
  });
}

async function signIn(
  server: RunningTestServer,
  provider: RunningStubOidcProvider,
  claims: {
    readonly email: string;
    readonly emailVerified?: boolean;
    readonly subject: string;
  },
): Promise<Response> {
  provider.claims.email = claims.email;
  provider.claims.emailVerified = claims.emailVerified ?? null;
  provider.claims.subject = claims.subject;
  const authorization = await startStubOidcLogin(server.baseUrl);
  return fetch(authorization.callbackUrl, {
    headers: {Cookie: authorization.handshakeCookie},
    redirect: "manual",
  });
}

async function expectDenied(response: Response, code: string): Promise<void> {
  expect(response.status).toBe(403);
  expect(response.headers.getSetCookie()).toEqual([]);
  expect(failureSchema.parse(await response.json()).error.code).toBe(code);
}

async function listMembers(
  server: RunningTestServer,
  cookies: ApplicationCookies,
): Promise<z.infer<typeof memberListSchema>["members"]> {
  const response = await fetch(`${server.baseUrl}/api/v1/members`, {
    headers: {Cookie: cookies.header},
  });
  expect(response.status).toBe(200);
  return memberListSchema.parse(await response.json()).members;
}

function applicationCookies(response: Response): ApplicationCookies {
  const pairs = response.headers.getSetCookie()
    .filter((value) =>
      value.startsWith("artifact_session=") || value.startsWith("artifact_csrf=")
    )
    .map((value) => value.split(";", 1)[0] ?? "");
  const csrf = pairs.find((pair) => pair.startsWith("artifact_csrf="));
  if (pairs.length !== 2 || csrf === undefined) {
    throw new Error("The login response did not issue both application cookies.");
  }
  return {csrf: csrf.slice("artifact_csrf=".length), header: pairs.join("; ")};
}

function browserMutationHeaders(
  origin: string,
  cookies: ApplicationCookies,
): Headers {
  return new Headers({
    "Content-Type": "application/json",
    Cookie: cookies.header,
    Origin: origin,
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Site": "same-origin",
    "X-CSRF-Token": cookies.csrf,
  });
}

function rowCount(installation: TestInstallation, table: string): number {
  const database = new DatabaseSync(
    path.join(installation.dataDirectory, "artifact-server.db"),
    {readOnly: true},
  );
  try {
    return countRowSchema.parse(
      database.prepare(`SELECT COUNT(*) AS total FROM ${table}`).get(),
    ).total;
  } finally {
    database.close();
  }
}
