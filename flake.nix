{
  description = "cmlk: The mail keys and certificates family: the certificate objects of the mail server. Deployed through nixmail.";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = f: lib.genAttrs systems (s: f s nixpkgs.legacyPackages.${s});

      # stdlib-only Python: each package program is a script with its interpreter in the shebang.
      package =
        pkgs:
        pkgs.runCommand "cmlk"
          {
            nativeBuildInputs = [ pkgs.python3 ];
            meta = {
              description = "The mail keys and certificates family: the certificate objects of the mail server.";
              license = lib.licenses.lgpl3Plus;
              mainProgram = "cmlk-certs-apply";
            };
          }
          ''
            install -Dm755 ${./tools}/cmlk-certs-apply $out/bin/cmlk-certs-apply
            patchShebangs $out/bin
            install -Dm644 ${./COPYING} $out/share/licenses/cmlk/COPYING
            install -Dm644 ${./COPYING.LESSER} $out/share/licenses/cmlk/COPYING.LESSER
          '';
    in
    {
      packages = forAll (
        _: pkgs: {
          default = package pkgs;
          cmlk = package pkgs;
        }
      );

      checks = forAll (
        _: pkgs: {
          tool-tests =
            pkgs.runCommand "cmlk-test-tools" { nativeBuildInputs = [ pkgs.python3 ]; }
              ''
                cp -r ${./tools} ./tools
                cp -r ${./tests} ./tests
                chmod -R u+w .
                export HOME=$PWD
                set -o pipefail
                for t in tests/certs-apply.test.py; do
                  python3 -I "$t"
                done 2>&1 | tee ./log
                cp ./log $out
              '';
        }
      );

      formatter = forAll (_: pkgs: pkgs.nixfmt-rfc-style);
    };
}
