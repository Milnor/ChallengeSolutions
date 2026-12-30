# Practical ROP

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

## x86_64

TODO: this, the familiar one

## References

- AAPCS32. (2026). *Procedure Call Standard for the Arm® Architecture*, https://github.com/ARM-software/abi-aa/blob/main/aapcs32/aapcs32.rst
