# KeePassYB, built from this tree with the nixpkgs-ready recipe
# (nix/package.nix).
#
#   nix-build                      # the package (tests included)
#   nix-build -A keepassyb         # the same
#   nix-shell                      # a development shell (shell.nix)
#
# libyubiblob isn't in nixpkgs yet: until it is, it comes from a yb
# checkout ("the ambient yb"), by default the one next to this repository
# (../yb); another one with `--arg yb /path/to/yb`.  The nixpkgs is the one
# yb pins, so that both are built with the same toolchain.
{
  yb ? ../yb,
  ybPackages ? import (yb + "/default.nix") { },
  pkgs ? ybPackages.nixpkgs,
  libyubiblob ? ybPackages.libyubiblob,
}:
let
  # The source nixpkgs would fetch, from this tree: no build directories.
  src = pkgs.lib.cleanSourceWith {
    src = pkgs.lib.cleanSource ./.;
    filter =
      path: type:
      let
        name = baseNameOf (toString path);
      in
      !(type == "directory" && (pkgs.lib.hasPrefix "build" name || name == "result"))
      && !(pkgs.lib.hasPrefix "result" name);
  };

  keepassyb = (pkgs.callPackage ./nix/package.nix { inherit libyubiblob; }).overrideAttrs (old: {
    inherit src;
    # A build from a working tree: a snapshot, not a release.
    version = "2.8.0-beta1-yb.1-unstable";
  });
in
{
  inherit keepassyb libyubiblob;
  default = keepassyb;
}
