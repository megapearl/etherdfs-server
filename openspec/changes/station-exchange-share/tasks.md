# Tasks

Moved on 2026-12-16 from shed-opencode's change `station-capabilities-next`, section 5 "Track 1C: the station's
exchange share" (the owner's decision). The texts are as recorded at the move and the original ids are quoted. A
path without a repository prefix (`deploy/`, `docs/`, `tests/`, `tools/`, `design.md`) is relative to
`shed-opencode/`, `design.md` being that change's design; `knowledge/` and `shed-opencode-release-evidence/` are
siblings of this repository in the workspace. Since 2026-12-17 the retro PC's dispatcher is in `retro-p3-multiboot`:
read `retro/p3/`, `tests/retro-*-policy.py` (but `retro-identify` and `retro-integration`), `tools/retro/etherdfs_check.py`
and `deploy/retro-*.block.sh` there. This list authorizes nothing: every live step needs the owner's go.

## 1. The exchange share (Track 1C)

- [ ] 1.1 (was `station-capabilities-next` 5.1) The necessity case approved (A-1C-NEED); read-only preflight of the EtherDFS container's view of child
      datasets and of the retro export's handling of them
      Status 2026-11-23: the owner started the track ("Beslissing B start spoor 1C"), which the knowledge note
      reads as A-1C-NEED approved. What the preflight was to find is known, but from the work itself and not from a
      read-only run before it: the EtherDFS container saw an empty directory until its redeploy, and the parent
      export of storage/retro covers the child path. Not ticked: no necessity case is recorded as its own change
      (D5), and the preflight did not run as one.
      Status 2026-11-27: the necessity case is recorded as its own change in design.md 1C ("The necessity case",
      the owner's "Beslissing B start spoor 1C" of 2026-11-23 as the approval, A-1C-NEED); the read-only preflight is
      recorded as overtaken by the findings of 2026-11-23 (the container's empty view until the redeploy; the parent
      export covering the child path). Not ticked here: the owner confirms the record.
- [ ] 1.2 (was `station-capabilities-next` 5.2) Dataset `storage/retro/Exchange`, its ACL and quota, its own NFS export to the P3 only with root mapped to
      donald, the EtherDFS container's view refreshed, the station bind by `station_mount_update.py` (A-1C-SHARE,
      A-1C-NONFS, A-1C-MOUNT, A-1-ETHERDFS)
      Status 2026-11-23: dataset `storage/retro/Exchange` (refquota 20 GiB, owner donald, uid 3023 rwx) with
      INBOX and STATUS, NFS export 21 to 172.20.0.9 with root mapped to donald, etherdfs-server redeployed; the
      views from shed-storage, the station and antiX shown (`knowledge/project_retro_broker_write_class_2026-11-21.md`).
      Open: the station bind and its mount contract (under Development Mode the pool mount shows the path already;
      the `/work/retro-exchange` bind belongs to the hardening phase), the antiX fstab entry, the DOS view
      `F:\EXCHANGE` (A-1-ETHERDFS), A-1C-NONFS and A-1C-MOUNT.
      Status 2026-11-24: antiX mounts the exchange at /mnt/retro-exchange (fstab line added, backup
      /root/.aiagent-retro/backup-20261122/fstab.pre-20261124; the NFS mounts arrive about 90 s after power-on), and
      the DOS view `F:\EXCHANGE` works: the test boot of 2026-11-24 wrote STATUS\BOOT.DOS through EtherDFS
      (shed-opencode-release-evidence/2026-11-24-retro-markers/status-after-test-boot.txt; `knowledge/project_retro_broker_write_class_2026-11-21.md`). Open, so
      not ticked: the station bind and its mount contract (the hardening phase), A-1C-NONFS and A-1C-MOUNT.
      Status 2026-11-27: A-1C-NONFS and A-1C-MOUNT rewritten for Development Mode (design 1C, "Development Mode and the
      hardening phase"; the record): under Development Mode the pool mount shows the path (`N/A_DEVMODE`), and the bind
      `/mnt/storage/retro/Exchange -> /work/retro-exchange` is step 8 of the hardening plan in
      `docs/development-mode-2026-10-14.md` section 6, in the same window as step 7. The antiX fstab entry exists since
      2026-11-24 (`/mnt/retro-exchange`), and the DOS view `F:\EXCHANGE` was shown by BOOT.DOS on 2026-11-24.
      Status 2026-11-27 evening (A-1C-SHARE): the SMB guest writes as `nobody`, which the STATUS ACL lacked; on
      shed-storage at 17:43Z `setfacl -m u:nobody:rwx,d:u:nobody:rwx /mnt/storage/retro/Exchange/STATUS` (previous ACL
      `/root/.aiagent-retro-acl/STATUS.acl.20261127T174319Z`; design 1C, "STATUS and the SMB guest"); Win98 wrote its
      marker through it. Still open: the station bind (step 8), A-1C-NONFS on the narrow layout.
- [ ] 1.3 (was `station-capabilities-next` 5.3) The rollback path of each part tested (A-1C-RB)
      Status 2026-11-23: not tested. Finding for the design: disabling export 21 does not stop the P3 from
      mounting the path, because the parent export covers it, so the export's rollback proves nothing as designed.
      Status 2026-11-27: the test redesigned (design 1C, "The rollback test, redesigned"): four parts, each proven
      for what it does; export 21 is expected to show that it is no boundary. Prepared, linted, not run:
      `deploy/retro-5.3-rollback-1-shed.block.sh`, `-2-p3.block.sh`, `-3-shed.block.sh`.
      Status 2026-11-27 evening (runner r53-1 and r53-3, part 2 on the P3; `shed-opencode-release-evidence/2026-11-27-retro-identify/`): with export 21 disabled a fresh
      mount of the path succeeds through 17 but shows no content, and the P3's existing mount went stale (ESTALE): 21
      IS the content's boundary, the prediction of the morning was wrong. After 21 was enabled again (17 and 21 equal to
      the capture) the P3 needed `umount /mnt/retro-exchange && mount /mnt/retro-exchange` (read and write OK). Design
      1C corrected (the owner's decision 10a, modified, `docs/owner-decisions-2026-11-27.md`): the rollback is "disable
      export 21, then remount on the P3", the restore likewise; A-1C-RB rewritten and met for the export and antiX's
      mount. The runner read r53-1 and r53-3 as rc=3 (their last line was not `BLOCK rc=N`); the three blocks are fixed
      (`tests/retro-blocks-policy.py`). Not ticked: the station bind's rollback (step 8 of the hardening).

## 2. Close

- [ ] 2.1 A-1-ETHERDFS once more after the station bind (the existing EtherDFS workflow end to end); record the result in
      `shed-opencode/deploy/station-capabilities-next.json`, then archive this change
      Status 2026-12-31: the workflow passed again after dispatcher-v5 and broker m6 (all checks PASS). What is left waits
      for the end of Development Mode: the narrow bind (1.2), its rollback (1.3) and one more run after it.
