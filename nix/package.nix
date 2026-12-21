{
  lib,
  stdenv,
  fetchFromGitHub,
  cmake,
  qt6,

  asciidoctor,
  botan3,
  keyutils,
  libxi,
  libxtst,
  libusb1,
  libyubiblob,
  minizip,
  nix-update-script,
  pcsclite,
  pkg-config,
  qrencode,
  readline,
  wrapGAppsHook3,
  zlib,

  withKeePassDocs ? true,
  withKeePassNetworking ? true,
  withKeePassSSHAgent ? true,
  withKeePassX11 ? true,
}:

# KeePassYB: KeePassXC with its vaults on a security key (YubiKey 5 or
# Thales eToken Fusion), through libyubiblob (from yb).  Modeled on
# nixpkgs' keepassxc recipe.  The browser integration and the Secret
# Service are left off: their names (native messaging host, D-Bus
# service) are KeePassXC's, which may be installed next to it.

stdenv.mkDerivation (finalAttrs: {
  pname = "keepassyb";
  version = "2.8.0-beta1-yb.1";

  src = fetchFromGitHub {
    owner = "douzebis";
    repo = "keepassyb";
    tag = "v${finalAttrs.version}";
    hash = lib.fakeHash;
  };

  __structuredAttrs = true;

  outputs = [
    "out"
  ]
  ++ lib.optionals withKeePassDocs [
    "man"
    "doc"
  ];

  # Upstream develops against a build of PCSC from Xcode.
  # The types are incompatible with nixpkgs pcsclite.
  # https://github.com/NixOS/nixpkgs/issues/520227
  postPatch = ''
    substituteInPlace src/keys/drivers/YubiKeyInterfacePCSC.cpp \
      --replace-fail "typedef uint32_t RETVAL;" "typedef int32_t RETVAL;"
  '';

  cmakeFlags = [
    (lib.cmakeFeature "OVERRIDE_VERSION" finalAttrs.version)
    (lib.cmakeBool "WITH_GUI_TESTS" true)
    (lib.cmakeBool "KPXC_FEATURE_UPDATES" false)
    (lib.cmakeBool "WITH_X11" withKeePassX11)
    (lib.cmakeBool "KPXC_FEATURE_DOCS" withKeePassDocs)
    (lib.cmakeBool "KPXC_FEATURE_BROWSER" false)
    (lib.cmakeBool "KPXC_FEATURE_NETWORK" withKeePassNetworking)
    (lib.cmakeBool "KPXC_FEATURE_SSHAGENT" withKeePassSSHAgent)
    (lib.cmakeBool "KPXC_FEATURE_FDOSECRETS" false)
    (lib.cmakeBool "KPXC_FEATURE_YUBIBLOB" true)
  ];

  doCheck = true;
  checkPhase =
    let
      disabledTests = lib.concatStringsSep "|" [
        # flaky (as in nixpkgs' keepassxc)
        "testcli"
        "testgui"
      ];
    in
    ''
      runHook preCheck

      export LC_ALL="en_US.UTF-8"
      export QT_QPA_PLATFORM=offscreen

      make test ARGS+="-E '${disabledTests}' --output-on-failure"

      runHook postCheck
    '';

  nativeBuildInputs = [
    cmake
    qt6.wrapQtAppsHook
    qt6.qttools
    pkg-config
    wrapGAppsHook3
  ]
  ++ lib.optional withKeePassDocs asciidoctor;

  dontWrapGApps = true;
  preFixup = ''
    qtWrapperArgs+=("''${gappsWrapperArgs[@]}")
  '';

  postInstall = lib.optionalString withKeePassDocs ''
    mkdir -p $doc/share/doc
    mv $out/share/keepassyb/docs/ $doc/share/doc/keepassyb
  '';

  buildInputs = [
    botan3
    keyutils
    libusb1
    libxi
    libxtst
    libyubiblob
    minizip
    pcsclite
    qrencode
    qt6.qtbase
    qt6.qtsvg
    readline
    zlib
  ];

  passthru.updateScript = nix-update-script { };

  meta = {
    description = "KeePassXC with its vaults on a security key (YubiKey or Thales eToken)";
    longDescription = ''
      An unofficial fork of KeePassXC that keeps databases on a security key
      (YubiKey 5 or Thales eToken Fusion) through libyubiblob, from yb.  A
      vault can be unlocked by a key file kept on the security key: the PIN
      and one touch open it, and saves need no touch while it is unlocked.
    '';
    homepage = "https://github.com/douzebis/keepassyb";
    changelog = "https://github.com/douzebis/keepassyb/blob/v${finalAttrs.version}/KEEPASSYB.md";
    license = lib.licenses.gpl2Plus;
    mainProgram = "keepassyb";
    maintainers = with lib.maintainers; [ douzebis ];
    platforms = lib.platforms.linux;
  };
})
