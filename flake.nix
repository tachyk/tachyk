{
  description = "RAM-first, Kubernetes-compatible container orchestrator";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "tachyk";
            version = "0.5.1"; # tachyk-package-version
            src = self;
            cargoLock.lockFile = ./Cargo.lock;
            cargoBuildFlags = [
              "-p"
              "tachyk-cli"
              "--bin"
              "tachyk"
            ];
            nativeBuildInputs = [
              pkgs.cmake
              pkgs.clang
            ];
            env.LIBCLANG_PATH = "${pkgs.libclang.lib}/lib";
            doCheck = false;
          };
        }
      );

      apps = forAllSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.default}/bin/tachyk";
        };
      });
    };
}
