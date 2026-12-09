# 0900: Automatic member admission

**Status:** Accepted (fork-only)
**Date:** December 7, 2026

Amends "explicit admission of teammates" in
[0025: Local owner and private team access](0025-local-owner-and-private-team-access.md).

## Decision

`ARTIFACT_SERVER_AUTO_ADMIT_MEMBERS=true` admits a verified provider identity
as a `member` on its first login. The default `false` keeps explicit admission.

- The bootstrap administrator must sign in first. Until a member exists, only
  the bootstrap administrator email is admitted.
- The bootstrap administrator email is never admitted as a `member`.
- The email must be verified, as for every external login.
- Member emails are unique in every status, so a deactivated member stays
  refused, also under a new subject.
- The setting applies to OIDC and WorkOS browser login and to MCP access
  tokens that carry a verified email.

## Why

An organization that already limits sign-in through its identity provider,
for example by app assignment, would otherwise admit each person by hand.

## Consequences

The identity provider assignment becomes the admission boundary. Removing a
person there stops new logins, but it does not deactivate the member or revoke
existing sessions and API keys. Deactivate the member in Artifact Server too.
