# Privasys Connectors

Connectors let an agent in the [Privasys Harness](https://github.com/Privasys/harness) work with the accounts you already have, such as mail, calendars, files and meetings, without keeping your credential.

They are one part of the [Privasys platform](https://docs.privasys.org). Each connector is a separate confidential app for one kind of account. You approve each account on your phone, and the agent uses the connector as a set of MCP tools.

[Documentation](https://docs.privasys.org/solutions/ai/connectors/) · [Try Privasys AI](https://ai.privasys.org) · [Write a connector](#write-a-connector) · [Security](#security)

## Connectors

| Connector | Accounts it reaches | What an agent can do | What it cannot do |
|---|---|---|---|
| [Mail](mail/README.md) | Google, Microsoft, Exchange Server, any IMAP mailbox | Read, search, label, draft replies | Send or move mail, or delete anything other than a draft |
| [Calendar](calendar/README.md) | Google, Microsoft 365, Exchange Server, any CalDAV calendar | Read events, find free time, propose events | Invite people, change events it did not create |
| [Files](files/README.md) | Google Drive, OneDrive, SharePoint | Find and read documents, save notes in one folder | Delete, move, rename or share files |
| [Meetings](meetings/README.md) | Zoom, Microsoft Teams | Read transcripts, keep them in your Privasys Drive | Join or record a meeting |

Exchange Server accounts are read-only.

More connectors will follow, on the same SDK.

## How it works

```mermaid
flowchart LR
    W[Privasys Wallet<br/>your approval] --> C
    H[Privasys Harness<br/>the agent] <-->|mutual attestation| C[Connector]
    C --> P[Your provider]
```

1. An agent asks for access to a kind of account, and your phone receives the request.
2. Your wallet verifies the connector and the app that is asking, and shows what is being asked.
3. You sign in with your provider, or enter an app password where there is no sign-in.
4. The connector opens the account once to check it, then records the approval.
5. The agent calls the connector's tools. Each call is checked against your approval.

## What every connector guarantees

- **No credential at rest on a server.** It is kept on your phone and used in the connector's memory. A restart forgets it, and your phone reconnects the account when you approve.
- **No copy of your content.** Mail, events and files stay with the provider. Transcripts you keep go to your own Drive.
- **Separate permissions** for reading and for making changes, in an approval that has an end date.
- **Limits in the code.** An action a connector must not take is not in its driver, so no tool can reach it.
- **Login codes are filtered.** One-time codes, password-reset links and sign-in links are looked for in the text of a message or document, and removed when recognised.

The reasons behind these are in [docs/design.md](docs/design.md).

## Write a connector

You write four things: a driver, a setup form, a test that opens the account, and a tool list. The SDK in `sdk/` does the rest, including approvals, sign-in, the credential in memory and access checks.

Start with [the guide](https://docs.privasys.org/solutions/ai/connectors/writing-a-connector/), then read `files/`, which has the fewest provider types.

## Build and test

You need Go 1.26 or later. The build scripts also need Docker.

```sh
git clone https://github.com/Privasys/connectors
cd connectors/mail
go test ./...        # needs no account and no network
./build.sh           # builds the image
```

Use `build.sh` rather than `docker build`: it adds the tool list to the image as a label. Each connector's README explains how to deploy it and set up its sign-in clients.

## Layout

| Path | What it is |
|---|---|
| `sdk/` | The shared SDK. The [guide](https://docs.privasys.org/solutions/ai/connectors/writing-a-connector/) lists its packages. |
| `mail/`, `calendar/`, `files/`, `meetings/` | The connectors |
| `check/` | A test app that uses the connectors as an agent does |
| `docs/` | Design notes |

## What has been tested

- **Microsoft 365** has been tested with a real account: mail, reading calendars, and reading files.
- **IMAP** has been tested on a real mailbox of 42,000 messages, with an app password.
- **Exchange Server** has been tested only against the fake server in this repository.
- **Zoom, Teams and Google sign-in** are tested against fakes of each provider.

## Security

[docs.privasys.org](https://docs.privasys.org/solutions/ai/connectors/security/) describes what connectors protect against, and what they do not. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

| Path | Licence | Why |
|---|---|---|
| `sdk/` | [Apache-2.0](sdk/LICENSE) | The SDK holds what is dangerous to get wrong. We want it reused, including in proprietary connectors. |
| Everything else | [AGPL-3.0](LICENSE) | If you offer a modified version as a service, you share your changes. |

Each directory carries its own licence file.
