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

Recall this technique from the instructions for
[ret2win](https://ropemporium.com/challenge/ret2win.html):

> For a quick and dirty confirmation of how many bytes are needed to cause an
> overflow in the 64 bit binary you can use `$ sudo dmesg -C` to clear the
> kernel ring buffer, run the program and type 40 characters followed by 5
> capital X's (why let the A's have all the fun) then type `$ dmesg -t` to see
> output that hopefully looks similar to the sample below:
>
> ret2win[14987]: segfault at a5858585858 ip 00000a5858585858 sp 00007ffe8c93d4e0 error 14 in libc-2.24.so[7fef0e075000+195000]
