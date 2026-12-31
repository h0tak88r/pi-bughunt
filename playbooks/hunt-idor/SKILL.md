---
name: hunt-idor
description: Short built-in playbook for Object and function access (IDOR, BOLA, BFLA). A skill of the same name in your own skill folder replaces it.
---

# Object and function access (IDOR, BOLA, BFLA)

## Where to look
- Ids in paths, query, JSON bodies, headers, file names and GraphQL variables; list, export, download, print, share and history routes next to the main one.
- Role checks that exist only in the menu: administrator routes named in scripts or the API description.

## What to try
- With account A create an object and note its id. Ask for the same id as B: read, then export and download.
- If refused: another method, the older API version, the id inside the body instead of the path, the id twice (own, then other), an array, a parent id of B with a child id of A.
- Ids that cannot be guessed: find where they leak (lists, invites, mail links, public pages).
- For functions: call a read-only administrator route as a normal user and without a session.

## Proof
A value that belongs to A in an answer to B, or a change of A's object made by B and seen by A.

## Not a bug
Status 200 with an empty or own object, public data, ids of your own objects.
