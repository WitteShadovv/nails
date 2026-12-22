# The hidden accounts' passwords: `nails-kexec init` asks for each account's
# own password, writes only its hash to /etc/nails/passwords/<name> on the
# volume, and adds this module with the accounts' names. Every other way the
# configuration may set a password is forced off, so none of the decoy's
# carries over, whether users.mutableUsers is on or off. The hash stays out
# of the store, so the system is the same for any password.
accounts:
{ lib, ... }:
{
  users.users = lib.genAttrs accounts (name: {
    hashedPasswordFile = lib.mkForce "/etc/nails/passwords/${name}";
    hashedPassword = lib.mkForce null;
    password = lib.mkForce null;
    initialPassword = lib.mkForce null;
    initialHashedPassword = lib.mkForce null;
  });
}
