{
  description = "webauthn-client — a software WebAuthn authenticator for Haskell";

  # cache.iog.io serves prebuilt GHCs and the Hackage dependency closure for
  # haskell.nix. Without it, Nix compiles GHC from source (multi-hour). It is
  # what makes the first `nix develop` a download rather than a build.
  #
  # nixConfig is only honored for users who trust this flake. For a guaranteed
  # pull, either pass `--accept-flake-config` the first time or add these two
  # settings to ~/.config/nix/nix.conf (which requires being a trusted-user).
  #
  # The haskellNix rev is pinned exactly (below) because ghc9124 is cached
  # only for certain haskell.nix pins. Following the branch can move onto a
  # pin whose GHC 9.12.4 build is absent from the cache, and every command
  # then silently becomes a GHC source build. When bumping it, check first:
  #
  #   nix path-info --store https://cache.iog.io \
  #     $(nix eval --raw .#devShells.aarch64-darwin.default.ghc.outPath)
  #
  # Caveat: at this rev the cache carries GHC 9.12.4 for aarch64-darwin but
  # not for x86_64-linux, so a Linux developer's first `nix develop` compiles
  # GHC. macOS was the only system this flake has been exercised on, and there
  # is no CI that builds it elsewhere; if that changes, pin a rev that serves
  # both, or give Linux its own compiler-nix-name.
  nixConfig = {
    extra-substituters = [ "https://cache.iog.io" ];
    extra-trusted-public-keys = [
      "hydra.iohk.io:f/Ea+s+dFdN+3Y/G+FDgSq+a5NEWhJGzdjvKNGv0/EQ="
    ];
  };

  inputs = {
    nixpkgs.follows = "haskellNix/nixpkgs-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    # haskell.nix moved from input-output-hk to ican-group; the old org name
    # only still works because GitHub redirects it.
    # Pinned rather than follows-branch: this rev is the one whose ghc9124
    # build is present in cache.iog.io for aarch64-darwin.
    haskellNix.url = "github:ican-group/haskell.nix/db8a8c8d003f98adcbfe77b26f1a2565064be1f2";
  };

  outputs = { self, nixpkgs, flake-utils, haskellNix }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        overlays = [
          haskellNix.overlay
          (final: _prev: {
            webauthnClientProject =
              final.haskell-nix.cabalProject' {
                src = ./.;
                # Matches `tested-with` in webauthn-client.cabal, and must stay
                # a *concrete* version — a bare "ghc912" alias can resolve to a
                # different 9.12.x whose build is not in the cache.
                compiler-nix-name = "ghc9124";
                # Register exactly this project's dependencies in the shell's
                # package database, so `cabal build` uses the Nix-provided
                # packages instead of re-resolving and fetching from Hackage.
                shell.exactDeps = true;
                # Off by default: a Hoogle index over the closure is a sizeable
                # first-build cost for a library this small. Flip to true for
                # `:doc` lookups in GHCi.
                shell.withHoogle = false;
                # Tools available inside `nix develop`.
                shell.tools = {
                  cabal = { };
                  ghcid = { };
                  hlint = { };
                };
              };
          })
        ];

        pkgs = import nixpkgs {
          inherit system overlays;
          inherit (haskellNix) config;
        };

        flake = pkgs.webauthnClientProject.flake { };

        # The hspec suite as a *check* — building it runs the tests, whereas
        # the package of the same component only compiles the executable.
        # flake.checks keys it by component name, which is awkward to type.
        runTests = flake.checks."webauthn-client:test:webauthn-client-test";

      in {
        # Deliberately not `flake // { ... }`. haskell.nix's `flake {}` also
        # emits `hydraJobs` and `ciJobs` covering *every* system, and those
        # leak through a wholesale `//` merge. `nix flake check` then tries to
        # realise the aarch64-linux and x86_64-linux jobs too and fails with
        # "required system or feature not available" on a darwin host. Listing
        # the outputs by hand keeps `nix flake check` local to one system.
        packages = flake.packages // {
          # `nix build` produces the library.
          default = flake.packages."webauthn-client:lib:webauthn-client";

          # `nix build .#test` runs the hspec suite as a build step, so a
          # failing test fails the build. (The test *package* only compiles.)
          test = runTests;
        };

        # `nix flake check` builds the library and runs the hspec suite.
        checks = flake.checks;

        devShells.default = flake.devShells.default;
      });
}
