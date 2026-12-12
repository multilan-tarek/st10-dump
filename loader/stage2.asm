; ST10F269 RAM stage 2, loaded to 00'FA60h by stage 1.
;
; It sends "ST10F269DUMP\n", streams the selected internal flash ranges,
; then sends "\nDONE\n". It never issues erase/program commands.
;
; Default flash ranges streamed in order (256 KiB total):
;   00'0000-00'7FFF
;   01'8000-01'FFFF
;   02'0000-02'FFFF
;   03'0000-03'FFFF
;   04'0000-04'FFFF
;
; If ST10F269 code protection is active, RAM data reads from flash do not return
; user code. That protection cannot be bypassed by this loader.

        org     0FA60h

; The checked-in Python script contains the tiny assembler that emits this file's
; instruction pattern. Pseudocode:
;
; send_magic();
; for each (seg, start, end) in ranges:
;     r8 = seg
;     r1 = start
; loop:
;     exts r8, #1
;     movb rl4, [r1]
;     movb S0TBUF, rl4
; tx_wait:
;     jnb S0TIR, tx_wait
;     bclr S0TIR
;     cmpi1 r1, #end
;     jmpr cc_NE, loop
; send_done();
