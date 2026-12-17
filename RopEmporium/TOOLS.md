# TOOLS - A Cheatsheet

## [GNU Binutils](https://www.gnu.org/software/binutils/)

### objdump

* `objdump -M intel -d an_elf | less`
  * `-M intel` is a personal syntax preference
  * `-d` is *disassemble* only sections that contain instructions

### readelf

### strings

## [pwntools](https://docs.pwntools.com/en/latest/)

There are two libraries:

1. `pwn` is intended for quick-and-dirty CTF use; it has many side effects
2. `pwnlib` is a normal python library

## Radare2

### r2

### rabin2

* `rabin2 -z an_elf`
  * Locate strings in the `.data` section

* `rabin2 -I an_elf`
  * Similar to `checksec`
