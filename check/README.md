# Connector check

An app for the Privasys test platform that uses the connectors there the way an agent does, without an agent or a model. It tells the owner whether a release works against a real account.

It is not a connector and holds no credential. Its owner runs it from the command line:

| Command | What it does |
|---|---|
| `privasys --test apps call connector-check connect-mail` | asks the owner's phone to connect a mailbox |
| `privasys --test apps call connector-check check-mail` | lists messages, reads one, stores a draft and removes it, reads one sent message and one attachment of each kind |
| `connect-calendar`, `check-calendar` | the same for a calendar: lists the calendars and the coming week |
| `connect-files`, `check-files` | the same for OneDrive, SharePoint or Google Drive: lists, and reads one file of each kind |

- **Owner only.** Every route is declared `owner` in [privasys.json](privasys.json), so the runtime checks the caller, and the app refuses an admin as well.
- **Test platform only.** The three connectors it calls are written in [check.go](check.go), with the app id each must prove by attestation. There is no setting for another.
- **Counts and verdicts only.** The answer never repeats a name, a subject or a text. When a connector refuses a call, its message is passed on to the owner, and it may name the account. The log holds the counts.
- **The draft** is a reply to the newest message that can be replied to. It is stored, never sent, and removed at once. If it cannot be removed, the answer says so.

A connector must list this app among its allowed callers. Remove it when the checks are done.
