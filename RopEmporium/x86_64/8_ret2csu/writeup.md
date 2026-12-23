# ret2csu

According to the [challenge description](https://ropemporium.com/challenge/ret2csu.html),
the task at hand is to call `ret2win()` in `libret2csu.so` with the parameters:

```c
ret2win(0xdeadbeefdeadbeef, 0xcafebabecafebabe, 0xd00df00dd00df00d)
```

The challenge warns us that the available gadgets will be inconvenient --
visions of `./fluff` -- but implies reading the entire description could be
spoilery.

> If you're all out of ideas go ahead and read the last paragraph.

Thus, **Plan A** is to complete the challenge with no further guidance. **Plan
B** is to consult additional resources like the **BlackHat Asia paper**
mentioned in the penultimate paragraph or whatever hints reside in the final
paragraph. I deliberately averted my eyes. :see_no_evil:

## Survey of Gadgets and Addresses

ROP Emporium has made me a lot more confident at reading `objdump` output. I
can see that the `.plt` has stubs for `pwnme` and `ret2win` at 0x400500 and
0x400510, respectively. The `main()` function will call `pwnme()`; if
`usefulFunction()` gets called -- presumably by our ROP chain -- it will call
`ret2win(1, 2, 3)`. Those junk parameters will not get us a flag. There is no
`usefulGadgets` symbol this time, so probably no use in sharing the output of
`objdump -M intel -d ret2csu`.

By analogy with the previous challenge, `./pivot`, I think it's likely we'll
need to find the `.got.plt` entries for `pwnme` and `ret2win`.

```sh
$ readelf -rW ret2csu

Relocation section '.rela.dyn' at offset 0x470 contains 2 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
0000000000600ff0  0000000300000006 R_X86_64_GLOB_DAT      0000000000000000 __libc_start_main@GLIBC_2.2.5 + 0
0000000000600ff8  0000000400000006 R_X86_64_GLOB_DAT      0000000000000000 __gmon_start__ + 0

Relocation section '.rela.plt' at offset 0x4a0 contains 2 entries:
    Offset             Info             Type               Symbol's Value  Symbol's Name + Addend
0000000000601018  0000000100000007 R_X86_64_JUMP_SLOT     0000000000000000 pwnme + 0
0000000000601020  0000000200000007 R_X86_64_JUMP_SLOT     0000000000000000 ret2win + 0
```

Next, we'll scroll through `objdump -M intel -d libret2csu.so | less` in search
of treasure...

- The `.plt` of `libret2csu.so` contains many familiar glibc functions: `puts()`,
`fclose()`, `memset()`, `malloc()`, etc.

- The offset of `pwnme` is 0x93a and the offset of `ret2win` is 0x9d3. The
distance from `pwnme` to `ret2win` is thus 0x99 or 153 in decimal.

- Since `0x200` (512) is moved into `edx` before the call to `read()` in
`pwnme()`, we can expect a generous amount of space for our ROP chain. Isn't it
fun how our familiarity with the ABI and `man` pages makes a lot of these things
obvious now?

- The `ret2win()` function is large. My suspicion is that it contains the code
to decrypt `encrypted_flag.dat`. It also contains the hardcoded 64-bit values
0xdeadbeefdeadbeef, 0xcafebabecafebabe, and 0xd00df00dd00df00d.

We would be remiss to not at least *try* and jump to offset `0xa5f` in
`ret2win()` without passing all the nice function parameters.

```sh
 a49:   48 8d 3d e8 02 00 00    lea    rdi,[rip+0x2e8]        # d38 <_fini+0xbc>
 a50:   e8 4b fd ff ff          call   7a0 <puts@plt>
 a55:   bf 01 00 00 00          mov    edi,0x1
 a5a:   e8 e1 fd ff ff          call   840 <exit@plt>
 a5f:   bf 21 00 00 00          mov    edi,0x21
 a64:   e8 a7 fd ff ff          call   810 <malloc@plt>
 a69:   48 89 05 10 16 20 00    mov    QWORD PTR [rip+0x201610],rax        # 202080 <g_buf>
```

The 0x21 (decimal 33) moved into `edi` before calling `malloc()` sounds like
allocating memory for a 32-byte flag with a NULL terminator. It also takes
place *after* a series of `cmp / jne` tests and an `exit(1)`.

I'm being a little cocky and making assumptions based on a quick look at
assembly. If we can't get the easy win that seems possible, we'll just have to
try harder.

What gadgets are available? Here is selectively redacted and commented summary
of things `ropper` found that look promising:

```sh
$ ropper -f ret2csu

# Call what RAX points to
0x0000000000400793: call qword ptr [rax];

# Call value in RAX itself
0x00000000004004e0: call rax;

# Jump to where RBP is pointing
0x00000000004007d3: jmp qword ptr [rbp];

# Jump to location in RAX, then pop RBP -- fancy nop is still a nop?
0x0000000000400581: jmp rax; nop dword ptr [rax + rax]; pop rbp; ret;

# Jump to RSP
0x00000000004006f3: jmp rsp;

# Zero out EAX with side-effect of pop RBP
0x0000000000400610: mov eax, 0; pop rbp; ret;

# Maybe usable, if we're desperate
0x00000000004005e5: or ah, byte ptr [rax]; add byte ptr [rcx], al; pop rbp; ret;

# Pop available for r12-r15
0x000000000040069c: pop r12; pop r13; pop r14; pop r15; ret;
0x000000000040069e: pop r13; pop r14; pop r15; ret;
0x00000000004006a0: pop r14; pop r15; ret;
0x00000000004006a2: pop r15; ret;

# Pop available for RBP, RDI, and RSP without convoluted side-effects
0x0000000000400588: pop rbp; ret;
0x00000000004006a3: pop rdi; ret;
0x00000000004006a1: pop rsi; pop r15; ret;
0x000000000040069d: pop rsp; pop r13; pop r14; pop r15; ret;

# Maybe, but let's hope not
0x00000000004004dd: sal byte ptr [rdx + rax - 1], 0xd0; add rsp, 8; ret;

95 gadgets found
```

As was the case with the `./fluff` challenge, we really have to fight to set
`rax`. Time to commit, push, and sleep on it...
