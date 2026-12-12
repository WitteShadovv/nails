# The jobs that would run on their own in the session, turned off: every
# timer of the operator's configuration, the system's and the users', and
# cron, fcron and at. Inherited backup and sync jobs would copy hidden files
# to other machines. `nails-kexec init` lists the configuration's own jobs,
# names each with its reason, and adds this module with the timers' names.
# The allowlist of timers kept is empty. nails-init also masks timers.target
# and the cron daemons at every entry; this keeps the jobs out of the system
# itself.
jobs:
{ lib, ... }:
let
  off =
    names:
    lib.genAttrs names (_: {
      enable = lib.mkForce false;
    });
in
{
  systemd.timers = off jobs.timers;
  systemd.user.timers = off jobs.userTimers;
  services = {
    cron.enable = lib.mkForce false;
    fcron.enable = lib.mkForce false;
    atd.enable = lib.mkForce false;
  };
}
