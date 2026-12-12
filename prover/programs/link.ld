ENTRY(_start)
SECTIONS {
  . = 0x0;
  .text : { *(.text._start) *(.text*) *(.rodata*) . = ALIGN(4); }
  .data : { *(.data*) *(.sdata*) . = ALIGN(4); }
  .bss (NOLOAD) : { *(.bss*) *(.sbss*) *(COMMON) }
  /DISCARD/ : { *(.eh_frame) *(.comment) *(.riscv.attributes) *(.note*) }
}
