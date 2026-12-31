{
  description = "Unix Access course environment: RE / CTF pwn on x86_64 Linux";

  inputs = {
    # Pin a channel, not a moving target. After first `nix flake lock`,
    # commit flake.lock so every student evaluates the same package set.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    pwndbg.url = "github:pwndbg/pwndbg";
  };

  outputs =
    {
      self,
      nixpkgs,
      pwndbg,
    }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = false; # Ghidra/Cutter/pwntools are free
      };

      armSoftCross = import nixpkgs {
        inherit system;
        crossSystem = {
          config = "armv5tel-unknown-linux-gnueabi";
        };
      };

      # One Python so pwntools, capstone, unicorn, keystone, z3 share a site-packages.
      # Do NOT `pip install` into the Nix store. If you must pip, use a venv in $PWD.
      pythonEnv = pkgs.python3.withPackages (
        ps: with ps; [
          mypy
          pylint
          pwntools
          ropper
          ropgadget
          capstone
          unicorn
          keystone-engine
          z3-solver
          archinfo  # Needed for ropper semantic search
          pyvex     # Needed for ropper semantic search
          ipython
          pip
          setuptools
          requests
          pycryptodome # small; crypto CTF tasks show up next to pwn
        ]
      );

      # Daily-driver tool list. Shared by the FHS shell (default) and the
      # optional non-FHS shell. Native libs for the Python bindings live here
      # too so `import capstone` / keystone / unicorn can find them.
      pwnPkgs = with pkgs; [
        pythonEnv

        # --- toolchain / 32-bit compile ---
        gcc_multi # gcc -m32
        binutils
        armSoftCross.buildPackages.binutils
        patchelf
        gnumake
        cmake
        pkg-config
        nasm
        yasm

        # --- debug / inspect ---
        gdb # vanilla; also used as the qemu-user remote client
        pwndbg.packages.${system}.default # command: pwndbg
        gef # command: gef
        strace
        ltrace
        file
        unixtools.xxd # xxd; hexdump comes from util-linux
        elfutils
        checksec
        pwninit
        one_gadget
        man
        man-pages
        man-pages-posix
        groff
        less

        terminator

        # --- reverse engineering ---
        radare2 # r2, ragg2, rasm2, rax2, rabin2
        rizin
        cutter
        ghidra
        jdk21 # Ghidra's wrapper usually pins a JDK; this covers `java` in PATH
        # ROPgadget is on PATH via pythonEnv

        # --- pwn workflow ---
        socat
        nmap # provides ncat
        netcat-openbsd
        qemu # provides qemu-x86_64, qemu-arm, qemu-aarch64, qemu-mipsel, etc.
        capstone
        unicorn
        keystone

        # --- unix literacy ---
        bashInteractive
        coreutils
        util-linux
        procps
        psmisc
        which
        findutils
        lsof
        git
        curl
        wget
        cacert
        openssl
        unzip
        p7zip
        gnused
        gawk
        gnugrep
        tmux
        vim # It's annoying to not have this available
        ncurses
        tzdata
        diffutils
        patch
        gnutar
        gzip
        bzip2
        xz
      ];

      # Why FHS: CTF binaries are built on Ubuntu/Debian. They hardcode
      #   /lib64/ld-linux-x86-64.so.2
      #   /lib/ld-linux.so.2
      # A vanilla Nix `mkShell` does not provide those paths, so `./vuln`
      # dies with "No such file or directory" even though the file exists.
      # buildFHSEnv is a bubblewrap sandbox with a normal Linux layout.
      # It is *not* the challenge's libc — still use pwninit/patchelf when
      # the remote libc differs from what we ship.
      fhs = pkgs.buildFHSEnv {
        name = "unix-access";
        targetPkgs = _: pwnPkgs;
        # 32-bit copies of these land in /lib so i386 labs and `gcc -m32` work.
        multiPkgs =
          pkgs: with pkgs; [
            glibc
            zlib
            openssl
            ncurses
            curl
            elfutils # provides libelf
            stdenv.cc.cc.lib
          ];
        runScript = "python3 -c 'import ctypes, os; ctypes.CDLL(\"libc.so.6\").personality(0); os.execvp(\"bash\", [\"bash\"])'";
        profile = ''
          export DEBUGINFOD_URLS="''${DEBUGINFOD_URLS:-https://debuginfod.elfutils.org}"
          export PYTHONUNBUFFERED=1
          export LANG="''${LANG:-C.UTF-8}"
          export SSL_CERT_FILE="''${SSL_CERT_FILE:-${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt}"
          export NIX_SSL_CERT_FILE="$SSL_CERT_FILE"

          # Lets qemu-arm automatically find /lib/ld-linux.so.3 and libc.so.6
          export QEMU_LD_PREFIX="${armSoftCross.stdenv.cc.libc}"

          export NIX_LDFLAGS="''${NIX_LDFLAGS:-} --no-warn-search-mismatch"

          # Do not drop a .gdbinit that loads BOTH pwndbg and gef.
          # Commands:  gdb  |  pwndbg  |  gef
          unalias gdb-pwndbg gdb-gef 2>/dev/null || true
          alias gdb-pwndbg='pwndbg'
          alias gdb-gef='gef'

          if [ -z "''${UNIX_ACCESS_MOTD_SHOWN:-}" ]; then
            export UNIX_ACCESS_MOTD_SHOWN=1
            cat <<'MOTD'
Unix Access — RE / CTF pwn (FHS)
  gdb          vanilla
  pwndbg       gdb + pwndbg
  gef          gdb + GEF
  gcc -m32     32-bit labs
  qemu-arm -g 1234 ./chal   then: gdb -ex 'target remote :1234'
  shellcode    python -c 'from pwn import *; context.arch="amd64"; print(shellcraft.sh())'
  libc         pwninit / patchelf  (this FHS libc is NOT the remote libc)
MOTD
          fi
        '';
      };

      plainShell = pkgs.mkShell {
        name = "unix-access-plain";
        packages = pwnPkgs;
        shellHook = ''
          export DEBUGINFOD_URLS="''${DEBUGINFOD_URLS:-https://debuginfod.elfutils.org}"
          echo "unix-access-plain: non-FHS shell."
          echo "  Most CTF binaries will NOT execute (dynamic linker is not at /lib64/ld-linux-x86-64.so.2)."
          echo "  Default environment:  nix develop"
          echo "  This environment:     nix develop .#plain"
        '';
      };
    in
    {
      formatter.${system} = pkgs.nixfmt;

      devShells.${system} = {
        default = fhs.env; # nix develop
        fhs = fhs.env;
        plain = plainShell;
      };

      packages.${system} = {
        default = fhs;
        ghidra = pkgs.ghidra;
      };

      apps.${system}.ghidra = {
        type = "app";
        program = "${pkgs.ghidra}/bin/ghidra";
      };
    };
}
