# What KeePassYB changes in KeePassXC

KeePassYB is KeePassXC 2.8.0-beta1 (branch `keepassyb`) with one addition:
password databases ("vaults") kept on a security key (a YubiKey or a
Thales eToken Fusion), through [yb](https://github.com/douzebis/yb)'s
libyubiblob, instead of in a file.  Everything else is KeePassXC.  The
design of each change is in yb's specs (`docs/specs/` in the yb
repository), cited below.

## Vaults on a security key

- **One entry point:** `DeviceStorage` (`src/core/DeviceStorage.*`).  A
  vault is named by a location, `yb:<family>/<serial>/<vault>.kdbx`, e.g.
  `yb:yubikey/32283437/Passwords.kdbx` or
  `yb:etoken/433RFL61/Passwords.kdbx`, used wherever KeePassXC uses a file
  path.  The family (`yubikey` or `etoken`, from libyubiblob's
  `Device.family`) is part of the identity: a YubiKey and an eToken may
  show the same serial.  Its bytes go between the device and memory: no
  copy on disk.  (Spec 0056 S1.)
- **The old `yubikey:` locations** are refused, not migrated: "This
  location uses the old "yubikey:" form; open the vault again from the
  security key"; it is removed from the recent files.  (Spec 0056 S1.)
- **The GUI:** Open and Save As offer each connected security key's vaults
  next to a file ("A file…" first), each device named by its family and
  serial, and its label (`YubiKey 32283437`, `eToken Fusion 433RFL61`);
  generic texts say "security key"; the touch prompt names the device
  ("Touch your YubiKey…", "Touch the tip of the eToken…"), and so do a
  vault's tab tooltip, window title and unlock dialog.  `keepassyb-cli`
  opens `yb:` locations too.  (Spec 0056 S2.)
- **No legacy stores:** the stores of older versions of yb, protected by
  the PIV PIN, are refused, with what to do: get the vaults out with
  `yb fetch`, then make a new store with `yb format` (see "Moving from a
  legacy store" below).  One kind of store means one PIN, the FIDO2 PIN.
  (Spec 0066.)
- **The build:** `KPXC_FEATURE_YUBIBLOB` (on), libyubiblob 0.8 or later
  (its C ABI 4) through pkg-config.  Sessions open by `<family>/<serial>`
  (`yubiblob_session_open`).
- *Why:* yb keeps blobs in the device's PIV objects, and replaces them
  safely: an interrupted save keeps the previous version (yb invariant
  0001).  (Specs 0030, 0046, 0054.)

## A vault unlocked by the security key

A vault may be unlocked by the security key alone instead of a master password.  (Spec 0056 S3-S6.)

- **What is stored:** its KeePass key is a standard KeePassXC key file
  (`.keyx`, format 2.0, made by KeePassXC's own FileKey code), its only
  key; the key file is the blob `<vault>.keyx`, stored *encrypted* (the
  FIDO2 PIN and a touch read it); the vault `<vault>.kdbx` is stored
  *unencrypted* for yb, as KeePass encrypts it with the key file.  A copy
  of the vault opens in any KeePass client with a copy of its key file.
- **At creation:** with a security key set up for yb connected, the new database wizard's credentials page first asks "How
  will this vault be unlocked?": "With eToken Fusion 433RFL61" (one
  choice per such key, the first preselected) or "With a master password"
  (the usual password fields, greyed out until chosen).  With the security
  key, Done generates the key file (KeePassXC's `.keyx`), which becomes
  the vault's only key, and asks for a **recovery copy** (a file, or the
  key shown as 64 hexadecimal digits to write down; going on without one
  needs "I understand the vault is lost without the security key");
  without one, the wizard stays open.  The first save then goes straight
  to that key, with no location question (the vault's name is asked only
  if taken): `<vault>.keyx` first, encrypted, then the vault, so that a
  vault never exists on the device without its key.  A key changed in
  Database settings before that save drops this plan; the security key
  unplugged makes the save fail, and the vault is not saved to a file
  instead.
- **Saving an existing vault to a security key:** Save As asks how it
  will be unlocked ("With this security key (FIDO2 PIN and a touch)" or
  "With a master password"); the first replaces the master password with
  a key file (the user told), with the same recovery copy and write
  order.
- **Opening:** the unlock dialog sees `<vault>.keyx` and asks for the
  FIDO2 PIN ("FIDO2 PIN of eToken Fusion 433RFL61") in the password
  field; one touch reads the key file, the vault is read without FIDO2,
  and opens with the key file.  KeePassXC's key file field still takes a
  recovery copy.  No Quick Unlock for such a vault: unlocking again takes
  the PIN and a touch.
- **Saves take no touch** while the vault is unlocked: sessions are
  opened with `YUBIBLOB_OPEN_CACHE_MANAGEMENT_KEY`, so the store's
  management key, unwrapped by the first assertion (opening, or the first
  write of a master-password vault), is kept by libyubiblob (never by
  KeePassYB) and still checked against the card before each write.
  Locking the vault (manually, idle lock, screen lock) or closing it calls
  `yubiblob_session_forget_management_key`; quitting closes the sessions.
- **Database settings, Security:** for a vault unlocked by the security
  key, "Save a recovery copy of the key file…", "New key file" (the new
  key file is written as `<vault>.keyx.new`, then the vault re-encrypted
  with it, then it replaces `<vault>.keyx`: the vault opens at every
  step, with the pending key file if need be) and "Unlock with a master
  password instead" (the vault is saved with the password, then
  `<vault>.keyx` deleted; a vault the key file no longer opens is unlocked
  with its master password).  For a master-password vault: "Unlock with this security key instead".  Each
  action saves the vault at once.
- **Vault lists** show `*.kdbx` blobs only; `DeviceStorage::removeVault`
  removes a vault, then its key file.
- **`<vault>.passwd`** (the stored master password of earlier KeePassYB
  versions, spec 0046 S3) is no longer read or written; the unlock dialog
  says once per session that it is no longer used, and offers to delete
  it.

## What protects a vault

- **Stored unencrypted by yb:** a vault is already encrypted by its
  KeePass key; encrypting it again with the security key would let a
  locked device (blocked PIN, FIDO2 reset) lock the user out of it.  A
  vault an older version stored encrypted is rewritten unencrypted, and
  the user told.
- **The PIN only to write:** a KDBX 4 vault with a master password opens
  without the PIN or a touch, as KDBX 4 checks its own integrity
  (an HMAC per block, keyed by the master key).  A KDBX 3.1 vault, whose
  own check is weaker, gets the device's full check.
- **A locked security key:** an unencrypted vault can still be read with
  its checksum only, after the user agrees; saving then needs a file.
- **The PIN** is asked at the first operation that needs it, kept until
  the vault is locked.  Whether one is needed, libyubiblob says before it
  sends anything to the key.
- (Specs 0044, 0046, 0047 S4, 0056, 0066.)

## Moving from a legacy store

Until January 2027, KeePassYB also used yb's legacy stores.  To keep
using a vault that is in one:

1. Get every blob you need out of it, to files: `yb ls` lists them,
   `yb fetch Passwords.kdbx` writes one.  Open the copy with KeePassYB and
   check it before going on.
2. Make a new store with `yb format`, which erases the old one.
3. Open the file in KeePassYB, and save it to the security key (Save As).
4. Keep the file as a backup, or delete it.

## A slow device

- **One read to open:** a libyubiblob session per device answers the
  listing and reads without the PIN from its copy of the store.  It is
  read again when the "Open" dialog, the unlock dialog and Save As open.
  Unlocking reads nothing more.  *Why:* each read of the store costs time
  on the device.  (Spec 0050 S1.)
- **Off the GUI thread:** device operations run on a worker thread, one
  at a time; the window keeps responding.  (Spec 0047 S2.)
- **A progress dialog** for slow operations ("Saving … to the security
  key…"), hidden while a prompt is shown.  When the device waits for a
  touch, it says what for, naming the device ("Touch your YubiKey to save
  Passwords.kdbx.", "Touch the tip of the eToken to unlock
  Passwords.kdbx."), at once; once the touch is over, it says again what
  the operation does.  With several security keys connected, a first touch
  may tell this one from the others; the dialog says so.  (Specs 0047 S4,
  0051 S5, 0056 S2.)
- **Cancel:** the dialog's button ends the operation while it waits for
  its turn or for a touch, writing nothing; past the touch, the operation
  completes.  Quitting does the same to the operation that runs, and then
  saves as usual.  (Spec 0066.)
- **Other programs:** yb, a `yb mount`, RustPass and KeePassYB take turns
  on a security key.  KeePassYB waits at most 90 s, then says that another
  program is using it.  While KeePassYB has read a key, `yb format` and
  yb's key commands refuse to run on it: quit KeePassYB first.
  (Spec 0066.)
- **No automatic challenge-response scan** in a vault's unlock dialog:
  it would reach the same device; the refresh button still scans.
  (Spec 0047 S5.)
- **A log:** `QT_LOGGING_RULES="keepassyb.yubikey=true"` shows each
  device operation, its duration, its PIN and touch waits, and why a
  vault was marked modified.  No PIN, password, key or content is logged.
  (Spec 0047 S1.)

## Saving

- **Automatically, about 0.25 s after the last request:** a change, the
  end of a device operation, or Save; a burst makes one write.  Lock,
  close and exit save at once.  KeePassXC's two auto-save settings apply.
  *Why:* the PIN prompt and the touch then follow the edit that needs
  them.  (Specs 0050 S2, 0051 S1.)
- **Only real changes:** before an automatic write, the vault's data is
  compared with what was read or saved, leaving out KeePassXC's random
  padding, access times and counts, modification times, and the
  presentation (expanded groups, the order of entries).  Unchanged:
  nothing is written.  *Why:* a change of view (an expanded group) marks
  a database modified.  (Spec 0047 S2.)
- **The presentation waits,** as KeePassXC does for a file: it goes along
  with the next save, and is saved at lock, close and exit ("Automatically
  save non-data changes when locking"); a failure then asks nothing.
  (Spec 0052.)
- **A failed save:** an automatic one shows the reason with Retry, and is
  not tried again until the content changes (no loop of prompts); at
  lock or exit: Retry, Save as a file, Discard (confirmed), Cancel.
  (Specs 0047 S3, 0050 S3.)
- **Never overwrite another program's change:** the vault on the device
  must still be the version the open vault is based on, and must not
  have changed since the snapshot (libyubiblob's `IF_UNCHANGED`, under
  yb's card lock).  Otherwise nothing is written, and KeePassXC's own
  question for a file changed on disk follows: merge then save,
  overwrite, discard, cancel.  (Specs 0048, 0049, 0050 S3.)

## Room on the security key

- **No random padding without KeeShare:** KeePassXC adds 64 to 512 random
  bytes to every save, against a size side channel through KeeShare
  (KeePassXC commit `72fc0069`).  It is kept for a vault with a KeeShare
  group, and left out otherwise: about 10% of a small vault.
- **No history by default:** a vault first saved to a security key keeps
  no old versions of its entries; the user is told, and may raise the
  setting (Database settings, History).
- (Spec 0051.)

## Its own identity

- **Next to KeePassXC, not in its place** (etiquette towards the
  KeePassXC Team): application ID `io.github.douzebis.KeePassYB`,
  program `keepassyb` and `keepassyb-cli`, its own configuration, data
  and lock files, icons, desktop entry (with the program's full path),
  AppStream file, polkit action and macOS bundle.  "KeePassYB is not
  affiliated with or endorsed by the KeePassXC Team."  KeePassXC's
  donation links are hidden.
- **Features off by default:** browser integration, the Secret Service,
  update checks (they would contact or impersonate KeePassXC's
  services).
- **Versions:** from tags `v<KeePassXC version>-yb.<n>`.
- (Spec 0046.)

## Build, CI, tests

- **Nix:** `nix-build` builds the package (its tests included) from this
  tree, with the nixpkgs-ready recipe in `nix/package.nix` (modeled on
  nixpkgs' `keepassxc`; the browser integration and the Secret Service
  are off, as their names are KeePassXC's).  `nix-shell` gives the
  development shell (CMake, Qt 6, libyubiblob, ninja, clang-format, gdb,
  xvfb-run; `NIXSHELL_REPO` set).  libyubiblob isn't in nixpkgs yet: both
  take it from the yb checkout next to this repository (`../yb`, or
  `--arg yb /path/to/yb`), with the nixpkgs yb pins.  Once libyubiblob is
  in nixpkgs, `nix/package.nix` can go to `pkgs/by-name/ke/keepassyb/`
  as it is.
- **CI** (`.github/workflows/keepassyb.yaml`): Linux (yb's Nix build
  shell, tests under a virtual X server) and macOS (Homebrew), with
  libyubiblob built from yb at `YB_REV`.  Not Windows, where yb has no
  FIDO2.  KeePassXC's own workflows run only upstream.
- **CMake** looks for libyubiblob again at each configure, so a build
  directory follows a new libyubiblob.
- **Tests:** `TestDeviceStorage` and `TestDeviceAutoSave`, on in-memory
  security keys that follow libyubiblob's contract
  (`tests/mock/FakeDeviceBackend.h`: devices by family and serial, a
  snapshot session, FIDO2 assertions counted, the cached management key);
  `TestKeePassYB` for the identity.
