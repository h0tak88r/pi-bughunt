---
name: hunt-cloud-misconfig
description: Short built-in playbook for Cloud and infrastructure. A skill of the same name in your own skill folder replaces it.
---

# Cloud and infrastructure

## Where to look
- Storage buckets, dashboards, health and metrics routes, container and cluster APIs, configuration and backup files named in scripts.

## What to try
- Storage: is listing open, is a private object readable? Look at one harmless object.
- Health and configuration routes: do they show secrets or internal addresses that work?
- A key found in a script: what may it read? One harmless call.

## Proof
Private content or a working secret, one record at most.

## Not a bug
A public asset bucket, a version page, a key meant to be public.
