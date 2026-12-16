# badchars

The `badchars` executable politely tells us which characters it won't accept:

```sh
$ ./badchars
badchars by ROP Emporium
x86_64

badchars are: 'x', 'g', 'a', '.'
> AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA]
Thank you!
Segmentation fault         (core dumped) ./badchars
```

Unlike the typical binary that truncates input at a NULL `0x00` byte, this
challenge throws a monkey wrench by rejecting four printable characters:

| ASCII Character | Byte in Hexadecimal |
| ---             | ---                 |
| .               | 2E                  |
| a               | 61                  |
| g               | 67                  |
| x               | 78                  |

Based on the [challenge description](https://ropemporium.com/challenge/badchars.html),
the task is the same as `write4`: construct a ROP chain that will call
`print_file` on `flag.txt`. The trick will be to manipulate data to avoid bytes
that are taboo.

## Raw Materials

I ran `strings` on the binary, but nothing promising caught my eye. Then
`rabin2 -z` yielded a single result:

```sh
nth paddr      vaddr      len size section type  string
―――――――――――――――――――――――――――――――――――――――――――――――――――――――
0   0x000006c4 0x004006c4 11  12   .rodata ascii nonexistent
```

Although "nonexistent" is a potential source for the bad character "x", I am
more interested in the possibility of using it as an XOR key.

Look at these `ropper` results:

```sh
0x0000000000400628: xor byte ptr [r15], r14b; ret;
0x0000000000400629: xor byte ptr [rdi], dh; ret;
```

Before I even check their disassembly for bad characters, I want to see if
XOR'ing "nonexistent" with "flag.txt" would contain any bad bytes.

```python
$ python3
Python 3.14.10 (main, Oct 25 2026, 17:12:00) [GCC 16.2.0] on linux
Type "help", "copyright", "credits" or "license" for more information.
>>> thing1 = "nonexistent"
>>> thing2 = "flag.txt"
>>> for i, char in enumerate(thing2):
...     print(chr(ord(char) ^ ord(thing1[i])))
...




V




>>> chr(ord('n') ^ ord('f'))
'\x08'
>>> chr(ord('o') ^ ord('l'))
'\x03'
>>> chr(ord('n') ^ ord('a'))
'\x0f'
>>> chr(ord('e') ^ ord('g'))
'\x02'
>>> chr(ord('x') ^ ord('.'))
'V'
>>> chr(ord('i') ^ ord('t'))
'\x1d'
>>> chr(ord('s') ^ ord('x'))
'\x0b'
>>> chr(ord('t') ^ ord('t'))
'\x00'
```

There were some non-printable bytes, but it seems to me that we could probably
XOR the byte array `08030f02561d0b0065` with the string "nonexistent" to get
"flag.txt" plus a terminating NULL byte. That final `0x65` has an ASCII value of
"e", so XOR'ing it with itself will result in a NULL.

Running `objdump -M intel -d badchars | less` reveals that those nice `xor`
instructions live inside `usefulGadget`. Even better, they do not contain the
bad bytes `2e`, `61`, `67`, or `78`.

```sh
0000000000400617 <usefulFunction>:
  400617:       55                      push   rbp
  400618:       48 89 e5                mov    rbp,rsp
  40061b:       bf c4 06 40 00          mov    edi,0x4006c4
  400620:       e8 eb fe ff ff          call   400510 <print_file@plt>
  400625:       90                      nop
  400626:       5d                      pop    rbp
  400627:       c3                      ret

0000000000400628 <usefulGadgets>:
  400628:       45 30 37                xor    BYTE PTR [r15],r14b
  40062b:       c3                      ret
  40062c:       45 00 37                add    BYTE PTR [r15],r14b
  40062f:       c3                      ret
  400630:       45 28 37                sub    BYTE PTR [r15],r14b
  400633:       c3                      ret
  400634:       4d 89 65 00             mov    QWORD PTR [r13+0x0],r12
  400638:       c3                      ret
  400639:       0f 1f 80 00 00 00 00    nop    DWORD PTR [rax+0x0]
```

The fact that the `xor` instructions use a `BYTE PTR` in the destination
operand is a little cumbersome; we can't XOR a string with a byte array all in
just one or two passes. The nice thing about the `sub` gadget is that it
provides another means of arbitrarily tweaking a byte of interest.

One wonders how large a ROP chain we'll be able to use. To measure the length of
the buffer overflow we are exploiting, I ran `strace ./badchars` and then held
down the `A` key.

```sh
write(1, "> ", 2> )                       = 2
read(0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAa
, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"..., 512) = 279
```

Apparently I fed it a string of 279 bytes, but the `write` syscall was prepared
to accept up to 512. That is a generous buffer to work with.
