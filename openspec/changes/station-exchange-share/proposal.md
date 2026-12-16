## Why

The retro machines and the AI coding station exchange files through one dataset next to the EtherDFS share:
`storage/retro/Exchange`, which the EtherDFS server shows to DOS as `F:\EXCHANGE`. Its tasks were written as Track 1C
of the station's change `station-capabilities-next` (tasks 5.1 to 5.3) in the shed-opencode repository. On 2026-12-16
the owner moved them here: the share is served by this project, and the station is only one of its users
(`shed-opencode/docs/handoff-scope-split-2026-12-16.md`, decision 4).

## What Changes

- Tasks 5.1 to 5.3 of `station-capabilities-next` are tracked here as 1.1 to 1.3, with their recorded status and
  their acceptance ids (A-1C-NEED, A-1C-SHARE, A-1C-NONFS, A-1C-MOUNT, A-1C-RB, A-1-ETHERDFS). Their substance is
  unchanged; in shed-opencode each is now a line naming this change.
- The design did not move: `shed-opencode/openspec/changes/station-capabilities-next/design.md`, Track 1C ("The
  necessity case", "Development Mode and the hardening phase", "STATUS and the SMB guest", "The rollback test,
  redesigned"), and the acceptance record `shed-opencode/deploy/station-capabilities-next.json`.
- No server code changes and no spec-level behaviour changes (`skip_specs`). Nothing was executed by the move.

## Impact

- The dataset, its NFS export and ACL on the storage host, the EtherDFS server's view of it, the retro PC's mounts.
- What is still open is on the station's side: its bind of the exchange dataset and that bind's rollback. They are
  done with shed-opencode's mount tool in the station's hardening window and need the owner's go.
