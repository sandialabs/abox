# Repair SSH host keys left empty by a hard power-off: cloud-init writes them on
# first boot, and a force-stop before writeback leaves the files present but
# empty. cloud-init never regenerates a key file that exists (abox sets
# ssh_deletekeys: false so keys stay stable across starts), so without this
# sshd exits with "no hostkeys available" on every later boot.
ssh_dir=/etc/ssh
repaired=
for key in "$ssh_dir"/ssh_host_*_key; do
  [ -e "$key" ] || continue
  if [ ! -s "$key" ] || [ ! -s "$key.pub" ]; then
    rm -f "$key" "$key.pub"
    repaired=1
  fi
done
if [ -n "$repaired" ]; then
  ssh-keygen -A
  # RHEL-family sshd needs the SELinux label sshd-keygen would apply.
  if command -v restorecon >/dev/null 2>&1; then
    restorecon "$ssh_dir"/ssh_host_* || true
  fi
  sync
  # sshd may already have failed on the empty keys. --no-block is required:
  # bootcmd runs inside cloud-init.service, which sshd is ordered after, so a
  # blocking restart would wait on cloud-init itself and hang the boot.
  for unit in ssh.socket ssh.service sshd.socket sshd.service; do
    if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
      systemctl reset-failed "$unit" 2>/dev/null || true
      systemctl --no-block restart "$unit" || true
    fi
  done
fi
