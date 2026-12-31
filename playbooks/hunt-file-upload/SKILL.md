---
name: hunt-file-upload
description: Short built-in playbook for File upload. A skill of the same name in your own skill folder replaces it.
---

# File upload

## Where to look
- Pictures, attachments, imports, avatars, document conversion.

## What to try
- HTML and SVG with a harmless script: from which origin and with which type is it served?
- Type and ending do not match; double ending; upper case; name with path parts; a name that is shown as HTML.
- Archives and office files that are unpacked on the server: a harmless entry outside the folder only on our own objects.

## Proof
Script that runs on the application's origin, or a file outside its folder.

## Not a bug
Files served from a separate storage domain or as a download.
