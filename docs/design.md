# Design rules

The rules every connector in this repository follows, and why.

1. **The connector holds no durable user state.** Literally. The credential
   is at rest only on the **user's own device**, where their wallet keeps the
   answers it gave on the approval screen, and in use only in the memory of
   the connector's attested process. Nothing is sealed to a key, written to
   a volume or sent to a storage service. A restart forgets everything, and
   the user is asked once more on their phone at the next use; their wallet
   answers with what it kept. The one thing a connector may ask the wallet
   to keep for it is what the user never typed: an OAuth refresh token,
   handed back with the mint as `keep` and sent again as `setup.kept`.
2. **Whether anything else is stored is decided per connector, by one
   question: is the upstream provider a durable system of record for this
   content?** Mail and calendar: yes, so nothing is stored and the provider is
   queried on demand. Meeting transcripts: no, retention ages them out, so they
   are written to the user's Drive where they become searchable knowledge.
   Wherever a byte does rest, it rests in the user's Drive under the user's
   keys, never on the connector's disk.
3. **The user consents on their own device, to a named identity.** A connector
   is reached through the platform's capability protocol: the wallet verifies
   the connector's attestation and the requesting app's, renders a sentence
   from a closed vocabulary, and mints a holder-of-key grant. The user's
   credentials are typed on that same screen and make one attested hop, phone
   to connector; no agent, harness or page ever holds them. Where a provider
   wants a sign-in instead of a password, the wallet holds the browser and
   the connector runs the OAuth exchange; only a one-time code passes between
   them.
4. **Every call is attributed.** Requests arrive over mutual RA-TLS from an
   attested peer. The app names the capability it was given in
   `X-Privasys-Grant`, and the connector takes the user from that capability.
   Older callers name the user in `X-Privasys-On-Behalf-Of` instead. Either
   way, nothing is fetched without a live capability from that user for that
   app. The user pays for their own calls.
5. **Secrets are kept from the agent.** One-time codes, password-reset links
   and login magic links are stripped from the text of a message or document
   before it leaves the connector. The filter is a fixed set of patterns: it
   holds even when the model does not, and it can miss what it does not
   recognise.
6. **Acting is something the user grants.** Connectors read what a provider
   already produced for a user who was there, and what they may do beyond
   reading is exactly what the user approved on their device, as a
   permission of its own, never implied by the permission to read. Today that
   is a draft: a reply in the Drafts folder, a tentative event on the user's
   own calendar, for the user to send or confirm themselves. Sending mail and
   sending invitations are on the way, on the same terms. Connectors never
   join a meeting and never record one on their own initiative.
7. **The shell is shared, and only the shell.** Everything above is enforced
   by code in `sdk/` that every connector uses as it is: who the holder is,
   who a call acts for, the capability, the credential in memory, the
   refusals, the routes, the catalogue, the configure gate, the OAuth
   exchange, the redaction. A connector is **a driver, a schema, a probe and
   a tool list**, and nothing else. A rule that lived in one connector's code
   would be a rule the next connector could forget.
