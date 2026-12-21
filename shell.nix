# A development shell for KeePassYB: everything the package builds with
# (CMake, Qt 6, libyubiblob from the ambient yb, see default.nix), plus a
# few tools.  Configure and build as usual, e.g.
#
#   cmake -S . -B build -G Ninja -DWITH_TESTS=ON
#   ninja -C build keepassyb keepassyb-cli
{
  yb ? ../yb,
  ybPackages ? import (yb + "/default.nix") { },
  pkgs ? ybPackages.nixpkgs,
}:
let
  packages = import ./default.nix { inherit yb ybPackages pkgs; };
in
pkgs.mkShell {
  inputsFrom = [ packages.keepassyb ];
  packages = with pkgs; [
    ninja
    clang-tools # clang-format
    gdb
    xvfb-run # GUI tests without a display
  ];

  # Lets hooks tell whether the active nix-shell is this repository's.
  NIXSHELL_REPO = toString ./.;

  shellHook = ''
    echo "KeePassYB shell: libyubiblob ${packages.libyubiblob.version} (from ${toString yb})"
  '';
}
