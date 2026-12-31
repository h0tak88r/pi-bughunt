---
name: hunt-saml
description: Short built-in playbook for SAML single sign-on. A skill of the same name in your own skill folder replaces it.
---

# SAML single sign-on

## Where to look
- Assertion consumer service, metadata, tenant selection.

## What to try
- Signature removed; signed part moved and an unsigned copy added; a comment inside NameID.
- Response replayed; wrong audience; response of one tenant used at another.
- External entities in the XML with a harmless local entity first.

## Proof
A session for a user other than the one the identity provider confirmed (both ours).

## Not a bug
An error message, a decoded assertion.
