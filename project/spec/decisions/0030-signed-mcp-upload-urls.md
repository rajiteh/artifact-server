# 0030: Signed upload URLs in the MCP upload plan

**Status:** Accepted
**Date:** December 3, 2026

## Decision

`artifact_create_upload` returns a signed URL for each file. The client sends
the file bytes with a plain `PUT` to that URL and sends no credential. Commit
stays an authenticated MCP call.

## Why

The previous plan told the client to reuse the MCP bearer credential for each
`PUT`. MCP hosts such as Claude Code, Cursor, and VS Code hold that credential
and do not give it to the agent or to the shell. An agent that can read the
file and run `curl` could create and commit an upload but could not send the
bytes, so publication over MCP alone failed with `401`.

## What it does

- The signing key is derived with HKDF-SHA256 from the installation API token.
  Every process that shares the token accepts the same URLs, and no new
  setting is needed. Rotating the token invalidates outstanding URLs.
- The HMAC-SHA256 signature covers the upload ID, the file's storage token, the
  project ID, the creating principal ID, and the upload expiry. The URL carries
  these values as query parameters.
- `PUT /api/v1/uploads/:uploadId/files/:storageToken` with a `signature`
  parameter is handled before credential middleware. A valid signature writes
  into that principal's own upload only. An invalid or mismatched signature
  returns `401`. A request without `signature` keeps the bearer and session
  path, so the CLI and HTTP API do not change.
- The upload plan reports `{"scheme": "None", "credential": "none_signed_url"}`
  for each file.

## Limits of a leaked URL

A leaked URL lets its holder write one declared file before the upload
expires. The server still checks the declared size and SHA-256, so the holder
can only send the exact bytes the uploader declared. Nothing is published
until an authenticated commit.
