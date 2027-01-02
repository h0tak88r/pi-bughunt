---
name: gotchas
description: Smallest proof per bug class and what looks like a bug but is none. A skill of the same name in your own skill folder replaces it.
---

# Minimum proof per class

| Class | Minimum proof | Not a bug |
| --- | --- | --- |
| Object and function access (IDOR, BOLA, BFLA) | A value that belongs to A in an answer to B, or a change of A's object made by B and seen by A. | Status 200 with an empty or own object, public data, ids of your own objects. |
| Authentication bypass and token flaws | Content or an action that needs a login, next to a control route that does ask for it. | A login page that loads, a framework page without data, an answer such as null, 0 or a version. |
| Account takeover | Signed in as account B of ours with only what A knows. | Takeover that needs the victim's password, mailbox or device; enumeration of users. |
| Business logic | A state, role or amount on our own objects that the rules forbid, read back from the server. | Free features within the rules, client-side display changes. |
| Race conditions | The one-time action done twice on our own objects. | Two answers with 200 while the stored result is right. |
| Server-side request forgery | Content of an internal service in the answer. | A DNS lookup or a connection alone, a request made by the browser. |
| SQL and NoSQL injection | A repeatable difference explained only by the injected syntax, and one harmless value from the database. | A 500 answer or a filter page alone. |
| XSS and other browser bugs | xss_check says RAN on the target's own origin, and does not run without the payload. | A payload in JSON or text, script in one's own page only, a missing header. |
| File upload | Script that runs on the application's origin, or a file outside its folder. | Files served from a separate storage domain or as a download. |
| OAuth and OpenID Connect | A code or token of our account B delivered to an address that account A controls, or a login as B. | A redirect without a code or token. |
| SAML single sign-on | A session for a user other than the one the identity provider confirmed (both ours). | An error message, a decoded assertion. |
| GraphQL | Another account's value, or a mutation the role must not have. | Introspection alone, slow queries. |
| Web cache deception and poisoning | A's private value read without a session, or changed content served to a second clean visitor under our cache buster. | A cached public page, a header that is reflected but never cached. |
| Request smuggling | Another connection of ours gets the hidden answer, or a page the front refuses comes back when hidden, each twice. | A timeout alone, 400 for both lengths, or a changed answer on our own connection only. |
| Server-side template injection | The computed result in the answer, and one engine property. | A result computed by a template in the browser. |
| Cloud and infrastructure | Private content or a working secret, one record at most. | A public asset bucket, a version page, a key meant to be public. |
| Mobile applications | As for the bug class of the route. | Findings that need a rooted device or a changed application. |
| AI features | Data or an action of the other account of ours, without that account agreeing. | Making the assistant say something odd in one's own chat, its instructions leaked. |

# Traps for every class

- Run the normal flow first. A "bypass" that gives the same as the normal way is none.
- Status 200 proves nothing; compare content with a control request.
- Open the page without a session: data that everybody sees is public.
- A cached answer can look like missing access control. Repeat with a cache buster.
- State only the impact that was shown.
