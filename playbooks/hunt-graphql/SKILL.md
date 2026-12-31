---
name: hunt-graphql
description: Short built-in playbook for GraphQL. A skill of the same name in your own skill folder replaces it.
---

# GraphQL

## Where to look
- /graphql and similar paths, operations inside scripts, persisted queries.

## What to try
- Introspection; when it is off, take operations from the scripts and from error suggestions.
- node(id) and nested fields: reach another account's object through a relation.
- Mutations as a lower role; aliases to call one operation twice.

## Proof
Another account's value, or a mutation the role must not have.

## Not a bug
Introspection alone, slow queries.
