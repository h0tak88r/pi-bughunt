---
name: hunt-sqli
description: Short built-in playbook for SQL and NoSQL injection. A skill of the same name in your own skill folder replaces it.
---

# SQL and NoSQL injection

## Where to look
- Search, filter, sort and paging parameters, ids, JSON values and keys, headers and cookies that are stored.

## What to try
- Quote and doubled quote; true and false pair; arithmetic (7-1 for 6); sorting by an expression.
- NoSQL: an object with $ne or $regex instead of text.
- A short time delay only when nothing else shows a difference; repeat it three times with a control.
- With a script: extract one short harmless value (database version or name) by binary search.

## Proof
A repeatable difference explained only by the injected syntax, and one harmless value from the database.

## Not a bug
A 500 answer or a filter page alone.
