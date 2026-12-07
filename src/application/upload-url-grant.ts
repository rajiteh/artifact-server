import { createHmac, hkdfSync, timingSafeEqual } from "node:crypto";

import { Redacted } from "effect";

const signatureVersion = "v1";
const keyDerivationInfo = "artifact-server/upload-url-signature/v1";

/** Exact staged-file write that a signed upload URL authorizes. */
export interface UploadUrlGrant {
  readonly expiresAt: string;
  readonly principalId: string;
  readonly projectId: string;
  readonly storageToken: string;
  readonly uploadId: string;
}

/** Query parameter names carried by a signed upload URL. */
export const uploadUrlGrantParameters = {
  expiresAt: "expiresAt",
  principalId: "principalId",
  projectId: "projectId",
  signature: "signature",
} as const;

/**
 * Derive the upload URL signing key from an installation secret, so every
 * process that shares the secret accepts the same signed URLs.
 */
export function deriveUploadUrlSigningKey(
  installationSecret: Redacted.Redacted,
): Redacted.Redacted<Uint8Array> {
  const derived = hkdfSync(
    "sha256",
    Redacted.value(installationSecret),
    new Uint8Array(0),
    keyDerivationInfo,
    32,
  );
  return Redacted.make(new Uint8Array(derived), {
    label: "upload-url-signing-key",
  });
}

/** Sign one staged-file write grant. */
export function signUploadUrlGrant(
  key: Redacted.Redacted<Uint8Array>,
  grant: UploadUrlGrant,
): string {
  return `${signatureVersion}.${grantDigest(key, grant).toString("base64url")}`;
}

/** Verify a signature in constant time against the exact grant. */
export function verifyUploadUrlGrant(
  key: Redacted.Redacted<Uint8Array>,
  grant: UploadUrlGrant,
  signature: string,
): boolean {
  const prefix = `${signatureVersion}.`;
  if (!signature.startsWith(prefix)) return false;
  const actual = Buffer.from(signature.slice(prefix.length), "base64url");
  const expected = grantDigest(key, grant);
  return actual.byteLength === expected.byteLength
    && timingSafeEqual(actual, expected);
}

/** Add the grant and its signature to an upload URL. */
export function signedUploadUrl(
  url: URL,
  key: Redacted.Redacted<Uint8Array>,
  grant: UploadUrlGrant,
): URL {
  const signed = new URL(url);
  signed.searchParams.set(uploadUrlGrantParameters.projectId, grant.projectId);
  signed.searchParams.set(
    uploadUrlGrantParameters.principalId,
    grant.principalId,
  );
  signed.searchParams.set(uploadUrlGrantParameters.expiresAt, grant.expiresAt);
  signed.searchParams.set(
    uploadUrlGrantParameters.signature,
    signUploadUrlGrant(key, grant),
  );
  return signed;
}

function grantDigest(
  key: Redacted.Redacted<Uint8Array>,
  grant: UploadUrlGrant,
): Buffer {
  const canonical = JSON.stringify([
    signatureVersion,
    grant.uploadId,
    grant.storageToken,
    grant.projectId,
    grant.principalId,
    grant.expiresAt,
  ]);
  return createHmac("sha256", Redacted.value(key)).update(canonical).digest();
}
