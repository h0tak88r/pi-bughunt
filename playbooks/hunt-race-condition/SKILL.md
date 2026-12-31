---
name: hunt-race-condition
description: Short built-in playbook for Race conditions. A skill of the same name in your own skill folder replaces it.
---

# Race conditions

## Where to look
- One-time codes, coupons, invites, votes, withdrawals, limits checked before a write.

## What to try
- Workers here send one request at a time, so prove the gap, not the race: is there a unique key, an idempotency key, a version field? Do two different routes change the same value?
- If a real race is needed, say so in NEED.

## Proof
The one-time action done twice on our own objects.

## Not a bug
Two answers with 200 while the stored result is right.
