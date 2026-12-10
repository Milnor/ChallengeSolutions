# callme

The goal is clear. Call the following in order with identical parameters:

```txt
callme_one(0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d);
callme_two(0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d);
callme_three(0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d);
```

There is also a cryptic hint at the top of the
[challenge description](https://ropemporium.com/challenge/callme.html):

> If you keep using the call instructions already present in the binary your
> chains will eventually fail, especially when exploiting 32 bit binaries.
> Consider why this might be the case.

It's been a minute since I've written `x86_32` shellcode, but I think function
parameters are passed on the stack. That does should fragile. In the `x86_64`
case, I don't know what pitfall he is alluding to. Perhaps the takeaway is to
inject the `.got.plt` addresses after they are resolved rather than addresses of
`call callme_one@plt`, etc?

## Early Missteps

Even though we know that the initial offset is 40, I wanted to verify that
empirically.

### Non-Canonical Addresses - :foot: :gun: #1

Recall this technique from the instructions for
[ret2win](https://ropemporium.com/challenge/ret2win.html):

> For a quick and dirty confirmation of how many bytes are needed to cause an
> overflow in the 64 bit binary you can use `$ sudo dmesg -C` to clear the
> kernel ring buffer, run the program and type 40 characters followed by 5
> capital X's (why let the A's have all the fun) then type `$ dmesg -t` to see
> output that hopefully looks similar to the sample below:
>
> ret2win[14987]: segfault at a5858585858 ip 00000a5858585858 sp 00007ffe8c93d4e0 error 14 in libc-2.24.so[7fef0e075000+195000]

I misconstrued this as a quick and dirty method for *finding* offsets; in
reality it only provides *confirmation* that you've found the right offset.

```sh
$ sudo dmesg -C
$ ./callme
callme by ROP Emporium
x86_64

Hope you read the instructions...

> AAAAAAAAAABBBBBBBBBBCCCCCCCCCCDDDDDDDDDDXXXXXXXXXX
Thank you!
Segmentation fault (core dumped)
$ sudo dmesg -t
traps: callme[7199] general protection fault ip:4008f1 sp:7fff86eb21b8 error:0 in callme[400000+1000]
```

I thought to myself, "let's pretend we don't already know the offset is 40" and
fed the program 10 bytes of "X" (0x58). To my horror, the kernel ring buffer
(accessed via the `dmesg` command) reported a general protection fault and did
not report my "XXX..." (0x585858...) in the instruction pointer or stack
pointer. Thus, I caused a crash without creating artifacts to pinpoint where it
happened.

The problem is that not all of the 64-bit address space is actually addressable
by the Operating System. The non-canonical address `0x5858585858585858`
triggered a general protection fault rather than a segfault. Overwriting the
high order two bytes produced an impossible address that faulted *before* the
CPU could attempt to jump to it.

Since the most significant two bytes aren't fair game for arbitrary values, we
can only use the `dmesg` trick to verify offsets (by just overwriting the low
order 5 or 6 bytes of the address) but not determine the offset with an
arbitrarily large overwrite. OS Paging schemes vary, but 48-bit addresses where
the high order 16 bits are are `0x0000` are common for 64-bit userspace Linux.

See also [mm.rst](https://elixir.bootlin.com/linux/v7.3.4/source/Documentation/arch/x86/x86_64/mm.rst)
in the kernel source documentation.

### Neglecting `pwn cyclic` Flags - :foot: :gun: #2

The CLI tools in [PwnTools](https://docs.pwntools.com/en/latest/commandline.html)
include `pwn cyclic` to generate [De Bruijn](https://en.wikipedia.org/wiki/De_Bruijn_sequence)
sequences that one can feed into buffer overflows and then calculate offsets
based on the sequence of bytes that overwrote the return pointer. This is its
help text:

```sh
$ pwn cyclic -h
usage: pwn cyclic [-h] [-a alphabet] [-n length] [-c context] [-l lookup_value | count]

Cyclic pattern creator/finder

positional arguments:
  count                 Number of characters to print

options:
  -h, --help            show this help message and exit
  -a, --alphabet alphabet
                        The alphabet to use in the cyclic pattern (defaults to all lower case letters)
  -n, --length length   Size of the unique subsequences (defaults to 4).
  -c, --context context
                        The os/architecture/endianness/bits the shellcode will run in (default: linux/i386),
                        choose from: ['16', '32', '64', 'baremetal', 'freebsd', 'windows', 'android', 'darwin',
                        'linux', 'cgc', 'powerpc64', 'aarch64', 'powerpc', 'riscv32', 'riscv64', 'sparc64',
                        'mips64', 'msp430', 'alpha', 'amd64', 'sparc', 'thumb', 'cris', 'i386', 'ia64', 'm68k',
                        'mips', 's390', 'none', 'avr', 'arm', 'vax', 'little', 'big', 'be', 'eb', 'le', 'el']
  -l, -o, --offset, --lookup lookup_value
                        Do a lookup instead printing the alphabet
```

Based on past experience or whatever tutorial I most recently Googled, I tried
finding the offset like this:

1. Generate a De Bruijn sequence using the default alphabet.

   ```sh
   $ pwn cyclic 70
   aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaamaaanaaaoaaapaaaqaaara
   ```

2. Run the program through `gdb` and paste in the sequence to the prompt. (The
`-q` flag makes `gdb` quieter.)

   ```sh
   $ gdb -q ./callme
   Reading symbols from ./callme...

   This GDB supports auto-downloading debuginfo from the following URLs:
     <https://debuginfod.elfutils.org>
   Enable debuginfod for this session? (y or [n]) n
   Debuginfod has been disabled.
   To make this setting permanent, add 'set debuginfod enabled off' to .gdbinit.
   (No debugging symbols found in ./callme)
   (gdb) r
   Starting program: /home/seaver/rop_emporium_all_challenges/03_callme/callme
   [Thread debugging using libthread_db enabled]
   Using host libthread_db library "/nix/store/754mnxiiif3q5jm5qvczm0a0d50bp9zf-glibc-2.44-57/lib/libthread_db.so.1".
   callme by ROP Emporium
   x86_64

   Hope you read the instructions...

   > aaaabaaacaaadaaaeaaafaaagaaahaaaiaaajaaakaaalaaamaaanaaaoaaapaaaqaaara
   Thank you!

   Program received signal SIGSEGV, Segmentation fault.
   0x00000000004008f1 in pwnme ()
   (gdb) bt
   #0  0x00000000004008f1 in pwnme ()
   #1  0x6161616c6161616b in ?? ()
   #2  0x6161616e6161616d in ?? ()
   #3  0x616161706161616f in ?? ()
   #4  0x000a617261616171 in ?? ()
   #5  0x00007fffffffb6a8 in ?? ()
   #6  0x00000001f7fc0000 in ?? ()
   #7  0x0000000000400847 in frame_dummy ()
   Backtrace stopped: Cannot access memory at address 0x6161616a61616171
   (gdb) exit
   A debugging session is active.

            Inferior 1 [process 17083] will be killed.

   Quit anyway? (y or n) y
   ```

   Inspecting the backtrace (`bt` is the short hand) tells us that the memory
   address `0x6161616a61616171` is inaccessible. This is much more helpful than
   the general protection fault that `dmesg` would have logged for trying to
   jump to a non-canonical memory address.

3. Perform a lookup by passing the `-l <address>` flag to `pwn cyclic`.

   ```sh
   $ pwn cyclic -l 0x6161616a61616171
   64
   ```

At this point I mistakenly believed that the challenge description was wrong --
or that `callme` was an exception to the rule. Here I had proof the offset was
64, not 40.

Ultimately, dirty rotten cheater than I am, I asked AI about the offset and
learned where I had gone astray. By default, `pwn cyclic` generates unique 4
byte sequences. This is what you want for 32-bit architectures, but this is a
64-bit challenge. When I repeated the process with `pwn cyclic 70 -n 8` (which
generated a different 70 byte sequence) and performed the lookup with
`pwn cyclic -l 0x6161616161616166 -n 8`, lo and behold, the true offset was 40.

