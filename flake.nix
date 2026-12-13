{
  description = "zudp development shell: Rust toolchain, tunnel benchmark tools and profilers";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { nixpkgs, ... }:
    let
      # The tunnel benchmark and the profilers are Linux only.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            # Rust: the repository pins no toolchain, so nixpkgs' current stable.
            rustc
            cargo
            clippy
            rustfmt
            rust-analyzer

            # bench/tunnel: run.sh, bench.sh and summarize.py.
            iperf3
            iproute2
            iputils
            util-linux
            procps
            coreutils
            boringtun
            wireguard-tools
            wireguard-go
            python3

            # Profiling: user-space sampling, flamegraphs, per-thread CPU and syscalls.
            perf
            samply
            cargo-flamegraph
            inferno
            sysstat
            strace
          ];
          # Where rust-analyzer finds the standard library sources.
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };
      });
    };
}
