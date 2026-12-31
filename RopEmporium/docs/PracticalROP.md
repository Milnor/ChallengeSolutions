# Practical ROP

**ROP (Return-Oriented Programming)** is a technique for bypassing a category of
protections called **NX** (non-executable stack) or Microsoft's term **DEP**
(data execution prevention). The term ROP was coined by Hovav Shacham -- after
the `ret` (return) instruction in x86 -- in his seminal paper *The geometry of
innocent flesh on the bone* (2007).

When an attacker exploits a stack buffer overflow, DEP/NX prevents them from
injecting executable code. ROP utilizes the executable's own code against it by
stringing together small snippets -- "gadgets" if you will -- that perform
malicious operations. On a large binary the collection of available gadgets has
been shown to be Turing complete.

Specifics of the technique vary by architecture.

> [!NOTE]
> JOP (Jump-Oriented Programming) is a close cousin of ROP that (on x86)
> utilizes gadgets ending in `jmp` or `call` instead of `ret`. Again, the
> specific means of chaining code snippets together is architecture dependent.

## ARMv5

### ABI Basics

Registers and Usage adapted from (AAPCS32, 2026).

| Register | Synonym | Special | Role |
| ---      | ---     | ---     | ---  |
| r15      |         | PC      | Program Counter |
| r14      |         | LR      | Link Register   |
| r13      |         | SP      | Stack Pointer   |
| r12      |         | IP      | Intra-Procedure-call scratch register |
| r11      | v8      | FP      | Frame Pointer of variable 8 |
| r10      | v7      |         | variable 7 |
| r9       | v6      | SB / TR | variable 6 |
| r8       | v5      |         | variable 5 |
| r7       | v4      |         | variable 4 |
| r6       | v3      |         | variable 3 |
| r5       | v2      |         | variable 2 |
| r4       | v1      |         | variable 1 |
| r3       | a4      |         | arg / scratch 4 |
| r2       | a3      |         | arg / scratch 3 |
| r1       | a2      |         | arg / result / scratch 2 |
| r0       | a1      |         | arg / result / scratch 1 |

Registers `r0-r3` (a.k.a. `a1-a4`) are used to pass the first four arguments to
a function. I *think* `r0` is the primary register used for return values, but
`r1` is also used if it's something big, like a 64-bit value.

### ROP Gadgets on ARM

This section was drafted by xAI (2026), then tweaked by a human.

**ARM ROP uses the same core idea as x86_64 (hijack control flow by chaining
short instruction sequences that end in a control transfer), but the mechanics
map to ARM’s register file, calling convention, and `ldm`/`pop` instructions.**

ARM is a load/store RISC ISA. The first four arguments go in `r0`–`r3` (AAPCS),
return value in `r0`, `lr` (r14) holds the return address, `pc` (r15) is the
program counter, and `sp` (r13) is the stack pointer. There is no single `ret`
opcode the way x86 has; functions typically return with `bx lr` or
(very commonly) `pop {..., pc}` / `ldmia sp!, {regs, pc}`. That last form is why
ROP on ARM feels different when you look at ropper output.

#### Mental model: how a gadget consumes the stack

A typical useful gadget is a single `ldm`/`pop` that writes several registers
and then `pc`:

```asm
pop {r0, r1, r4, pc}     @ or ldmia sp!, {r0, r1, r4, pc}
```

When execution reaches that gadget, it does:

- `r0` ← next word on stack
- `r1` ← next word
- `r4` ← next word
- `pc` ← next word   ← this is your “ret” / next gadget (or a function)

So the payload after you have already redirected `pc` to the gadget looks
exactly like:

```txt
[ value for r0 ]
[ value for r1 ]
[ dummy or useful value for r4 ]
[ address of next gadget or function ]
```

Compare to x86_64 `pop rdi; ret` followed by `pop rsi; ret`: you interleave
gadget addresses with the values they consume. ARM just packs more pops into one
instruction (function epilogues restore many callee-saved registers + `pc` in
one go). If you don’t care about a register, put junk. Alignment is 4 bytes.

You chain gadgets the same way: the value popped into `pc` is the address of the
next gadget. Start the chain by overwriting the saved return address / `lr` of
the vulnerable function with your first gadget.

#### Passing parameters

- Put the first argument in `r0`, second in `r1`, etc.

- Use a `pop {r0, pc}` (or a bigger pop that includes `r0`) to load it, then
continue the chain.

- A single large pop such as `pop {r0, r1, r2, r3, pc}` can load all four
argument registers at once. Fill the slots you need and junk the rest.

If you only have small pops, sequence them: first gadget loads `r0` and jumps
to a gadget that loads `r1`, and so on. Order matters only if a later gadget
clobbers an earlier register; you generally work from the registers you need
last, or pick gadgets that don’t touch the ones you already set.

#### “Calling” a real function (system, execve, …)

Jumping to a function by popping its address into `pc` leaves `lr` as whatever
it was. When the function returns it will go to a garbage address. Two practical
patterns solve this:

1. **The golden gadget** (very common in real binaries):
   `pop {r0, r1, r2, r3, lr, pc}`
   Payload:
   `[arg0] [arg1] [arg2] [arg3] [address of gadget that should run after the function returns] [function address]`
   The gadget loads the arguments, sets `lr` to your continuation, then sets `pc` to the function. The function returns via `bx lr` (or equivalent) into your next gadget. This is the ARM equivalent of a “call”.

2. If you only have `pop {lr, pc}` (or a pop that includes `lr`): first load the argument registers with other gadgets, then use this one to set `lr` = continuation and `pc` = function.

If the function never returns (or you don’t care), you can just pop `pc` to it
after the arguments are in registers. For one-shot payloads this is often enough.

You can also treat a gadget that ends in `bx lr` as a mini-function: set `lr` to
the next gadget first, then jump to it.

#### Common gadgets you actually find and string together

Ropper (and similar tools) surface these because they appear in function
prologues/epilogues and in compiler-generated code. Typical useful ones:

- `pop {pc}` — pure “ret”, useful for stack adjustment or as a terminator.
- `pop {rN, pc}` for each register you need (`r0` is the most valuable).
- `pop {r0, r1, r2, r3, pc}` or with extra callee-saved registers — bulk argument loading.
- `pop {r0, r1, r2, r3, lr, pc}` (or similar) — the call primitive above.
- `pop {r3, pc}` / `pop {r4, pc}` etc. — sometimes you load a function pointer into a register and then `bx r3`.
- Store gadgets: `str r0, [r1]` (or `str rX, [rY, #imm]`) followed by `pop {pc}` or `bx lr`. Classic write-what-where. Pair with a pop that loads both address and value.
- Load gadgets: `ldr r0, [r1]` or `ldr r0, [sp], #4` (the latter can also be used for stack pivoting / extra pops).
- Arithmetic / move: `add r0, r0, r1`, `mov r0, r1`, `mov r0, #0`, etc., usually ending in `pop {pc}` or `bx lr`. Useful for adjusting pointers or clearing registers.
- `bx rN` or `blx rN` — register-indirect jump (JOP-style). Load the target into `rN` first.
- Stack adjustment: `add sp, sp, #imm` then `pop {pc}` (or a big `ldm` that skips words). Handy when you need to skip junk or realign.

Thumb gadgets (ARMv5 has Thumb) appear at odd addresses; the LSB of the address selects the mode when you load `pc` or do `bx`. Ropper usually shows them; just use the address it gives you. They are often shorter and denser.

**Practical construction order** (the way people actually build chains):

1. Find the string or data you need (or a write-what-where gadget + a place to write).

2. Find a way to get that address into `r0` (and other args into `r1`…).

3. Find a way to get the target function address into `pc` while `lr` points at a continuation (or a clean exit / infinite loop / another payload).

4. Fill unused popped registers with dummy values (or useful constants if the gadget lets you).

5. Watch for clobbers: a later `pop {r0, r4, pc}` will overwrite `r0` if you already set it.

Because one ARM instruction can restore many registers, chains are often shorter than the equivalent x86_64 chain. The confusing part of ropper output is just the `ldm` syntax and the fact that `pc` is an ordinary register you pop. Once you treat “pop {regs, pc}” as “load these registers from the stack, then jump to the next address I supply,” the rest is the same discipline as x86: keep the stack layout matching exactly what each gadget consumes, and make sure the value that lands in `pc` is always a valid next gadget (or a function you intend to execute).

That mapping — stack words become register values, last word becomes next `pc` — is the entire mental model. Everything else is just finding which pops, stores, and `bx` sequences exist in the particular binary.

## x86_64

TODO: this, the familiar one

## References

- AAPCS32. (2026). *Procedure Call Standard for the Arm® Architecture*, https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst

- Shacham, H. (October 2007). "The geometry of innocent flesh on the bone: return-into-libc without function calls (on the x86)". Proceedings of the 14th ACM conference on Computer and communications security - CCS '07. pp. 552–561. https://dl.acm.org/doi/pdf/10.1145/1315245.1315313?download=true

- xAI. (2026). Grok (Dec 30 version) [Large language model]. https://grok.x.ai

    - Grok was responding to the following prompt:

    "I've made a lot of progress in the x86_64 ROP Emporium exercises. Now I've branched out to ARMv5. I don't know the ISA well.

    In x86_64 I get how to combine a pop gadget with the address to pop into a register and follow it up with another gadget. In ARMv5, I stare at the ropper output confused. How do you pass parameters and combine gadgets. Help me build the mental model. Also, from a practical perspective, what are common gadgets you can find and string together in ARM?

    In your answer do not make reference to ROP Emporium because I just want help with generic strategies, not hints on the specific challenges."
