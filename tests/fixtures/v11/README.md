# v1.1.0 upgrade snapshot

The CLI at `a6c363ab8baf3b3571ac4a34b9a97b0f9477cdea` generated and verified the lock, then opened the historical v1.0.0 fixture via `state list --unknown-only`, creating its v1.1.0 `emergency_control` record. The SQL dump preserves that record, the completed call, approval lease and replay events. GT-112 refreshes the expiration timestamps before comparing the restored rows and replay response. The executable pin is regenerated for the test host.
