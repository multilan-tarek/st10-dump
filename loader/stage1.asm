; ST10F269 BSL stage 1, loaded by Boot-ROM to 00'FA40h.
; The host patches the CMPI1 end address to FA60h + sizeof(stage2) - 1.
;
; Uses ASC0 exactly as initialized by the on-chip BSL. Each stage2 byte is
; stored at [R0], echoed, then R0 is advanced by CMPI1. When the last byte has
; been received, execution falls through to 00'FA60h.

        org     0FA40h

        mov     r0, #0FA60h
rx_loop:
        jnb     S0RIR, rx_loop
        movb    [r0], S0RBUF
        bclr    S0RIR
        movb    S0TBUF, [r0]
tx_wait:
        jnb     S0TIR, tx_wait
        bclr    S0TIR
        cmpi1   r0, #(0FA60h + STAGE2_SIZE - 1)
        jmpr    cc_NE, rx_loop
        nop
