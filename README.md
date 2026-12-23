# RedPill feed

A signed list of the RedPill gateway and model releases that TaverNG and Sanctum
may use. The apps refuse every release that is not on it.

| File | Signed with | Says | Lasts |
|---|---|---|---|
| `signed/root.json` | Root key, kept offline | Which keys count, and which system and key service are allowed | 1 year |
| `signed/approval.json` | Root key, kept offline | Which exact releases were reviewed | 30 days, at most 90 |
| `v2/feed.json`, made by the job | Feed key, a secret of this repository | That the approved releases are still current | 7 days |

The job runs every six hours. It checks RedPill's published proofs again and renews
the feed. It publishes only what was approved, and names in its report what it left
out. A newer version of a model or gateway is not usable until a new approval is
signed. Everything else goes on. An approved release whose files or proofs no longer
fit stops the job. If it stops, the apps refuse RedPill once the feed runs out.

GitHub turns off scheduled jobs in a public repository after 60 days without a
commit. Committing a new approval each month avoids that.

## Approve new releases

1. Collect and check them. `gh` has to be signed in.

   ```bash
   dart run bin/redpill_release_feed.dart ingest --candidate-only --bootstrap-initial --root signed/root.json --recent-per-workload 2 --compose-out-dir build/composes --out-payload build/feed-payload.json --out-report build/report.md
   ```

2. Read `build/report.md` and the changed files in `build/composes`.
3. Write the approval, with the next number.

   ```bash
   dart run bin/redpill_release_feed.dart init-approval --root signed/root.json --candidate-payload build/feed-payload.json --compose-dir build/composes --sequence 2 --validity-days 30 --out build/approval-payload.json
   ```

4. Sign it with the root key, which never enters this folder, and commit
   `signed/approval.json`.

   ```bash
   dart run bin/redpill_release_feed.dart sign-envelope --payload build/approval-payload.json --key-id root-2026 --priv-key /path/outside/root-2026.pem --out signed/approval.json
   ```

The names that begin with `sanctum.` are part of the signed format and stay.
