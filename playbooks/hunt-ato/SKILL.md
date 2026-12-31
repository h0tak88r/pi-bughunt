---
name: hunt-ato
description: Short built-in playbook for Account takeover. A skill of the same name in your own skill folder replaces it.
---

# Account takeover

## Where to look
- Password reset, email and phone change, magic links, invitations, account linking, session handling after a password change.

## What to try
- Reset for our own account A: does the token appear in an answer, depend on time, live on after use, or work for B?
- Host, X-Forwarded-Host and similar headers in the reset request for our own account; read the link in our mailbox.
- Email change without the password or without confirmation; change of the address in a different letter case or with added characters.
- Linking: finish a flow started by A in the session of B (missing state).

## Proof
Signed in as account B of ours with only what A knows.

## Not a bug
Takeover that needs the victim's password, mailbox or device; enumeration of users.
