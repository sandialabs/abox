# Flush a just-grown XFS root to disk. On first boot cloud-init grows the root
# filesystem; until XFS writes the grown superblock back, a hard power-off
# leaves a journal that older kernels (RHEL 8/9) cannot replay ("xfs_buf_find:
# daddr ... out of range" -> log recovery -117 -> emergency shell). Freezing
# writes all metadata back; freeze and thaw run in ONE xfs_io process, because
# exec'ing a second binary on a frozen root can block and never thaw it.
if [ "$(findmnt -no FSTYPE / 2>/dev/null)" = xfs ] && command -v xfs_io >/dev/null 2>&1; then
  # Backup thaw, forked (and its sleep started) BEFORE the freeze, in case
  # xfs_io dies between freeze and thaw; root would otherwise stay frozen.
  # On the normal path it thaws an already-thawed fs and fails harmlessly.
  ( sleep 10; xfs_io -x -c thaw / ) >/dev/null 2>&1 &
  xfs_io -x -c freeze -c thaw / || true
fi
