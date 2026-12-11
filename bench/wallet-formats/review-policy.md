# Policy wallet math review

An independent Math Reviewer reviewed the Blake2s policy wallet reference. The review returned
GO with two conditions. The owner must accept the conservative outcome scan starts. A full viewing
key must report an incomplete sync when it encounters a policy backup it cannot verify.

Both conditions are met. The owner accepted the conservative scan starts on 2026-12-11. The full
viewing key's incomplete-sync rule is implemented and tested.

The reviewer compared 20 high-entropy policy constructions with `bench/b2s/reference.py`. The
refund outcome, policy hash, policy nullifier key, policy ID and leaf matched.

The review found that incomplete live snapshots could poison the event cache. The live scanner now
scans incomplete snapshots without caching them. Tests cover missing and altered leaves and missing
contacts before a later complete snapshot.

The review found that a provider-supplied checkpoint interval could change the scan start. The
scanner now uses the protocol interval from its own configuration. The shorter interval used by
checkpoint tests is injected explicitly.

The review found that an outcome or refund tag could collide with an ordinary counter tag. The
scanner now credits each leaf once and gives the ambiguous ordinary note outcome semantics. It
still validates creation backups and funded open destinations on their own paths. Tests force each
collision.

The review also found that an FVK could not reconstruct the policy leaf and would miss refunds. It
now uses a decrypted backup to find candidate refund tags and verifies each resulting ordinary
commitment. It flags the sync as incomplete because it cannot validate the backup or its counter.
The nonce creation helper reserves each policy nonce through a caller-provided durable atomic
store. The tests exercise a repeated nonce and a later successful reservation.
