/*
MIT License

Copyright (c) 2026 Luigi C.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
.equ MAILBOX, 0x2038360
.equ BOOT_MAGIC, 0x41495242
.equ RESPONSE_XOR, 0xb1771a5d
.equ RING, 0x2040000
.equ HEADERS, 0x2040100
.equ ENERGY_RING, 0x2040200
.equ GATE_VARS, 0x2040240
.equ CP_RE, 0x2040300
.equ CP_IM, 0x2040380
.equ STAGE_BUF, 0x2041000
.equ PAYLOAD, 0x2041000
.equ SLOT_STRIDE, 0x3000
.equ RING_COUNT, 0x4
.equ PAYLOAD_BYTES, 0x2000

/* GATE_VARS ($gp = 0x02040240) scratch offsets */
.equ GV_WIN_ENERGY, 0
.equ GV_RING_POS,   4
.equ GV_WARMUP,     8
.equ GV_POST_LEFT,  12
.equ GV_SCAN_CHUNK, 16
.equ GV_LAST_HB,    20
.equ GV_TRIG_US,    24
.equ GV_TRIG_W,     28
.equ GV_TRIG_F,     32
.equ GV_DRAIN_T0,   36
.equ GV_CFG_DELTA,  40
.equ GV_CFG_POST,   44
.equ GV_CFG_CHUNKS, 48
.equ GV_CFG_STRIDE, 52
.equ GV_CFG_COUNT,  56
.equ GV_CFG_SHIFT,  60
.equ GV_CP_SCORE,   64
.equ GV_CS8_SHIFT,  68
.equ GV_CP_DELAY,   72
.equ GV_SAVED_R8,   76
.equ GV_SAVED_R9,   80
.equ GV_SAVED_R10,  84
.equ GV_SAVED_LP,   88
.equ GV_CP_MEAN_RE, 92
.equ GV_CP_MEAN_IM, 96
/*
 * Original continuous I/Q exporter + optional on-chip energy burst gate.
 * The only ROM call powers on the PHY. No vendor RAM firmware is downloaded.
 * The immutable boot ROM handles USB enumeration and program download.
 * The host owns RF tuning and gain, then releases GO after queuing USB reads.
 * All descriptors and headers reside in dedicated MCU data memory.
 * The program parks after publishing a terminal state until a subsystem reset.
 * Opted-in continuous reads instead recover source faults inside this program.
 *
 * Mailbox offsets are bytes from MAILBOX. The host supplies the nonce at +4,
 * packet limit at +32 (zero means until STOP), STOP at +36 and GO at +60.
 * The program reports state at +28, submitted/completed counts at +40/+44,
 * elapsed microseconds at +48 and DMA error status at +52.
 * The exporter submits one SRAM descriptor at a time and waits for completion
 * before releasing its source bytes. It tracks producer progress while waiting
 * for both data and DMA, reporting source overrun or ambiguous producer timing
 * as explicit gaps or terminal failures rather than hiding overwritten samples.
 *
 * State values: 1 ready/running, 2 finite done, 3 host stop, 4 DMA timeout,
 * 5 GO timeout, 6 initial DMA busy, 8 ambiguous wrap, 9 source overrun and
 * 10 source timeout. Source faults and normal stops drain the descriptor before
 * stopping capture.
 * Extra mailbox offsets: +64 produced units, +68 final capture control,
 * +72 producer position, +76 ROM power-on result, +80 maximum backlog and
 * +84 maximum poll interval in microseconds. The scratch words at +88/+92
 * hold the preceding poll time and completed source units.
 * The host enables local recovery at +96. The words at +100/+104 hold the
 * packet count at the current SRAM epoch and the cumulative gap count.
 * The scratch flag at +108 records whether ICAP is actively producing.
 * A 48-byte event (extended ID 0xf6) precedes each new epoch. It carries the
 * fault at header +8, gap count at +12, next data sequence at +36 and nonce
 * at +40. Its four-byte trailer is not data. The host must discard the last
 * held data packet because DMA may have read it while ICAP overwrote it.
 * Recovery drains DMA, stops ICAP, sends and drains this marker, then restarts
 * ICAP at offset zero. It does not reset USB, the PHY, gain or the synthesizer.
 * Only known source faults are recoverable. DMA errors and timeouts still park.
 *
 * Gated mailbox extensions (+112..+176):
 *   +112 H->M gate_mode (0=continuous, 1=raw SRAM, 2=20MS/s compacted, 3=20MS/s cs8)
 *   +116 H->M thresh_q4 (threshold num/16, default 21, clamped 17..64)
 *   +120 H->M post_chunks (default 18, clamped 1..24)
 *   +124 H->M burst_chunks (default 30/28, clamped 2..30 / 4..28 aligned)
 *   +128 H->M rate_packed (0=dense 40/80 MS/s, 1=packed 10/20 MS/s)
 *   +132 H->M scan_shift (0..2 => 64/32/16 samples per 8 KiB chunk)
 *   +136 M->H bursts_sent
 *   +140 M->H chunks_scanned
 *   +144 M->H noise_floor
 *   +148 M->H max_scan_us
 *   +152 M->H last_drain_us
 *   +156 M->H gate_overruns
 *   +160 H->M min_floor (default 1024 if 0)
 *   +164 H->M cp_thresh_q8 (0=disabled, 1..255 Q8 Stage 2 CP threshold)
 *   +168 M->H cp_rejected
 *   +172 M->H last_cp_us
 *   +176 M->H max_cp_us
 * Extended events 0xf7 (burst header), 0xf8 (heartbeat), 0xf9 (CP telemetry)
 * carry current $r4 at +36 and nonce at +40 without incrementing $r4.
 */
    .section .text.entry,"ax"
    .global _start
    .type _start, @function
    .macro load32 reg,value
    .if ((\value) >= -524288) && ((\value) <= 524287)
    movi \reg, \value
    .elseif ((\value) & 0xfff) == 0
    sethi \reg, (((\value) >> 12) & 0xfffff)
    .else
    sethi \reg, (((\value) >> 12) & 0xfffff)
    ori \reg, \reg, ((\value) & 0xfff)
    .endif
    .endm
_start:
    load32 $fp, MAILBOX
    mfsr $r0, $psw
    swi $r0, [$fp + 12]
    swi $sp, [$fp + 16]
    swi $gp, [$fp + 20]
    swi $lp, [$fp + 24]
    lwi $r0, [$fp + 4]
    load32 $r1, RESPONSE_XOR
    xor $r0, $r0, $r1
    swi $r0, [$fp + 8]
    /* Use the immutable ROM only for PHY power-on. */
    load32 $r2, 0x00837142
    jral5 $r2
    swi $r0, [$fp + 76]
    load32 $r6, 0x54000300
    load32 $r7, RING
    /* ROM handoff disables both directions. Only take an idle engine. */
    lwi $r0, [$r6 - 248]
    andi $r1, $r0, 10
    bnez $r1, initial_busy
    bitci $r0, $r0, 5
    bclr $r0, $r0, 30
    swi $r0, [$r6 - 248]
    movi $r0, 0
    swi $r0, [$r6 - 252]  /* 0x54000204: mask DMA interrupts */
    /* Clear ring slots (0x2040000) and 64-byte event headers (0x2040100). */
    addi $r1, $r7, 0
    movi $r2, 128
clear_ring:
    swi.bi $r0, [$r1], 4
    addi $r2, $r2, -1
    bnez $r2, clear_ring
    dsb
    swi $r7, [$r6 + 0]
    movi $r0, RING_COUNT
    swi $r0, [$r6 + 4]
    movi $r0, 1
    swi $r0, [$r6 - 244] /* 0x5400020c: reset TX0 DMA index */
    movi $r4, 0          /* sequence */
    swi $r4, [$r6 + 8]
    lwi $r0, [$r6 - 248]
    ori $r0, $r0, 1      /* TX enabled; RX remains disabled */
    swi $r0, [$r6 - 248]
    movi $r0, 1
    swi $r0, [$fp + 28]
    dsb
    load32 $r0, BOOT_MAGIC
    swi $r0, [$fp]
    dsb
    movi $r5, 0          /* producer index */
    swi $r4, [$fp + 108]
    load32 $r2, 0x5f5e000
wait_go:
    lwi $r0, [$fp + 60]
    bnez $r0, begin_stream
    lwi $r0, [$fp + 36]
    bnez $r0, stopped
    addi $r2, $r2, -1
    bnez $r2, wait_go
    movi $r0, 5
    j finish
begin_stream:
    jal rd_us
    swi $r0, [$fp + 56]
    movi $r1, 0
    swi $r1, [$fp + 104]
    swi $r1, [$fp + 80]
    swi $r1, [$fp + 84]
    lwi $r1, [$fp + 112]
    bnez $r1, gate_init
restart_capture:
    /* Reset only ICAP's capture cursor, after all DMA readers have drained. */
    swi $r4, [$fp + 100]
    jal icap_restart_common
    j publish

icap_restart_common:
    addi $r2, $lp, 0
    jal rd_us
    swi $r0, [$fp + 88]
    load32 $r0, 0x80021090
    movi $r1, 0x4f1
    swi $r1, [$r0]
    dsb
    movi $r1, 0
    swi $r1, [$fp + 64]      /* produced address units, modulo 2^32 */
    swi $r1, [$fp + 72]      /* last 16-bit producer index */
    swi $r1, [$fp + 92]      /* completed address units, modulo 2^32 */
    movi $r1, 0x24f3
    movi $r3, 1
    swi $r3, [$fp + 108]
    swi $r1, [$r0]
    jr $r2
publish:
    lwi $r0, [$fp + 36]
    bnez $r0, stopped
    lwi $r0, [$fp + 32]
    beqz $r0, next_packet
    beq $r4, $r0, done
next_packet:
    /* Wait for the preceding SRAM descriptor before publishing the next one. */
    load32 $r2, 0x5f5e000
wait_space:
    lwi $r0, [$r6 + 12]
    sub $r1, $r5, $r0
    andi $r1, $r1, (RING_COUNT - 1)
    sub $r1, $r4, $r1
    swi $r1, [$fp + 44]
    lwi $r0, [$fp + 100]
    sub $r1, $r1, $r0
    slli $r1, $r1, 11
    swi $r1, [$fp + 92]
    jal observe_source_fn
    lwi $r0, [$r6 + 12]
    /* SRAM reads require serial descriptors on this part. Multiple queued
     * SRAM packets have reproduced silent payload corruption. */
    beq $r0, $r5, space_ready
    lwi $r0, [$fp + 36]
    bnez $r0, stopped
    addi $r2, $r2, -1
    bnez $r2, wait_space
    movi $r0, 4
    j finish
space_ready:
    lwi $r1, [$fp + 100]
    sub $r1, $r4, $r1
    slli $r1, $r1, 11
    swi $r1, [$fp + 92]
    load32 $r2, 1000000
wait_source:
    lwi $r0, [$fp + 36]
    bnez $r0, stopped
    jal observe_source_fn
    slti $r3, $r0, (PAYLOAD_BYTES / 4)
    beqz $r3, source_ready
    addi $r2, $r2, -1
    bnez $r2, wait_source
    movi $r10, 10
    j drain
source_ready:
    /* Direct DMA from SRAM: no CPU copying or sample conversion.
     * USB consumes four bytes past the RXD0 length. They come from the zeroed
     * end of the header slot, so the SRAM read is exactly the payload. Reading
     * them from SRAM after the payload occasionally left DMA one 8-byte beat
     * off, repeating the first 8 bytes of a later 128-byte line and losing its
     * last 8. */
    lwi $r0, [$fp + 100]
    sub $r0, $r4, $r0
    jal sram_chunk_ptr
    jal submit_f5
    j publish
done:
    movi $r10, 2
    j drain
stopped:
    movi $r10, 3
drain:
    /* Drain before disabling SRAM. The final source packet is untrusted after
     * a source fault, so the ordered marker tells the host to discard it. */
    load32 $r2, 0x5f5e000
wait_dma:
    /* A normal STOP must still detect overwrite of its final descriptor. */
    lwi $r0, [$fp + 108]
    beqz $r0, drain_fault
    slti $r0, $r10, 8
    beqz $r0, drain_fault
    jal observe_source_fn
drain_fault:
    lwi $r0, [$r6 + 12]
    beq $r0, $r5, completed
    addi $r2, $r2, -1
    bnez $r2, wait_dma
    movi $r0, 4
    j finish
completed:
    swi $r4, [$fp + 44]
    slti $r0, $r10, 8
    bnez $r0, terminal
    slti $r0, $r10, 10
    beqz $r0, terminal
    lwi $r0, [$fp + 96]
    beqz $r0, terminal
    lwi $r0, [$fp + 32]
    bnez $r0, terminal
    lwi $r0, [$r6 - 496]
    bnez $r0, terminal
    j recover_source
terminal:
    addi $r0, $r10, 0
    j finish
recover_source:
    /* The RF chain stays configured. Stop only the SRAM writer, and keep it
     * stopped until the ordered gap marker has left the device DMA engine. */
    jal stop_icap
    jal gate_hdr_ptr
    swi $r10, [$r2 + 8]
    lwi $r0, [$fp + 104]
    addi $r0, $r0, 1
    swi $r0, [$fp + 104]
    swi $r0, [$r2 + 12]
    /* Both marker fragments are in MCU data RAM, not the stopped SRAM path. */
    movi $r0, 0xf6
    jal gate_submit_ev48
    jal wait_dma_simple
marker_complete:
    lwi $r0, [$r6 - 496]
    bnez $r0, terminal
    lwi $r0, [$fp + 36]
    bnez $r0, stopped
    j restart_capture
initial_busy:
    movi $r0, 6
finish:
    addi $r10, $r0, 0
    jal stop_icap
    lwi $r1, [$r0]
    swi $r1, [$fp + 68]
    lwi $r1, [$r0 + 36]
    lwi $r2, [$fp + 72]
    swi $r1, [$fp + 72]
    sub $r1, $r1, $r2
    zeh33 $r1, $r1
    lwi $r2, [$fp + 64]
    add $r1, $r1, $r2
    swi $r1, [$fp + 64]
    jal rd_us
    lwi $r1, [$fp + 56]
    sub $r0, $r0, $r1
    swi $r0, [$fp + 48]
    lwi $r0, [$r6 - 496] /* 0x54000110: DMA errors */
    swi $r0, [$fp + 52]
    dsb
    swi $r10, [$fp + 28] /* Publish terminal state after all result fields. */
    dsb
park:
    j park
timing_fault:
    movi $r10, 8
    j drain
source_overrun:
    movi $r10, 9
    j drain

/* Common producer/timing step ($r3 = dt_limit). Returns $r3=1 OK ($r0=produced, $r1=dt),
 * $r3=0 if dt >= dt_limit ($r1=dt). Preserves $r2, $r4..$r10, $fp, $gp, $sp. */
obs_prod_step:
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    lwi $r1, [$fp + 88]
    swi $r0, [$fp + 88]
    sub $r1, $r0, $r1
    slt $r3, $r1, $r3
    beqz $r3, .Lobs_step_fail
    load32 $r0, 0x800210b4
    lwi $r0, [$r0]
    zeh33 $r0, $r0
    lwi $r3, [$fp + 72]
    swi $r0, [$fp + 72]
    sub $r3, $r0, $r3
    zeh33 $r3, $r3
    lwi $r0, [$fp + 64]
    add $r0, $r0, $r3
    swi $r0, [$fp + 64]
    movi $r3, 1
    jr $lp
.Lobs_step_fail:
    jr $lp

    /* Observe the live capture even while USB is stalled.
     * Scratch r0/r1/r3/r8, preserve the DMA wait counter (r2) and ring registers. */
observe_source_fn:
    addi $r8, $lp, 0
    movi $r3, 750
    jal obs_prod_step
    addi $lp, $r3, 0
    lwi $r3, [$fp + 84]
    slt $r3, $r3, $r1
    beqz $r3, 90f
    swi $r1, [$fp + 84]
90:
    beqz $lp, timing_fault
    lwi $r1, [$fp + 92]
    sub $r0, $r0, $r1
    lwi $r3, [$fp + 80]
    slt $r3, $r3, $r0
    beqz $r3, 91f
    swi $r0, [$fp + 80]
91:
    movi $r3, 61440
    slt $r3, $r0, $r3
    beqz $r3, source_overrun
    jr $r8

rd_us:
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    jr $lp

stop_icap:
    load32 $r0, 0x80021090
    movi $r1, 0x4f0
    swi $r1, [$r0]
    movi $r1, 0
    swi $r1, [$fp + 108]
    dsb
    jr $lp

sram_chunk_ptr:
    andi $r0, $r0, 31
    slli $r0, $r0, 13
    load32 $r1, 0xe0200000
    add $r0, $r1, $r0
    jr $lp

gate_hdr_ptr:
    slli $r1, $r5, 6
    addi $r2, $r7, 0x100
    add $r2, $r2, $r1
    jr $lp

wait_dma_simple:
    movi $r3, 0
    j 1f
gate_dma_wait:
    movi $r3, 1
1:
    load32 $r2, 0x5f5e000
2:
    lwi $r0, [$r6 + 12]
    beq $r0, $r5, 3f
    beqz $r3, 4f
    lwi $r0, [$fp + 36]
    bnez $r0, gate_stopped_wait
4:
    addi $r2, $r2, -1
    bnez $r2, 2b
    movi $r0, 4
    j finish
3:
    beqz $r3, 5f
    lwi $r0, [$r6 - 496]
    bnez $r0, gate_dma_error
5:
    jr $lp

    /* Submit 8 KiB data packet ($r0 = payload address). Preserves $r8..$r10. */
submit_f5:
    addi $r3, $r0, 0
    slli $r1, $r5, 6
    addi $r2, $r7, 0x100
    add $r2, $r2, $r1
    movi $r1, 0
    swi $r1, [$r2 + 4]
    swi $r1, [$r2 + 8]
    swi $r1, [$r2 + 12]
    swi $r1, [$r2 + 16]
    swi $r1, [$r2 + 20]
    movi $r0, 0xf5
    load32 $r1, PAYLOAD_BYTES
    j .L_sub_common

    /* Fill common 48-byte event fields ($r2 = hdr, $r0 = ext_id) and submit TX0 DMA. */
gate_submit_ev48:
    addi $r3, $r2, 44
    movi $r1, 0
.L_sub_common:
    swi $r0, [$r2 + 32]
    load32 $r0, 0x3800002c
    add $r0, $r0, $r1
    swi $r0, [$r2]
    addi $r0, $r0, -24
    swi $r0, [$r2 + 24]
    movi $r0, 0xed
    swi $r0, [$r2 + 28]
    swi $r4, [$r2 + 36]
    lwi $r0, [$fp + 4]
    swi $r0, [$r2 + 40]
    movi $r0, 0
    swi $r0, [$r2 + 44]
    slli $r0, $r5, 4
    add $r0, $r7, $r0
    swi $r2, [$r0]
    swi $r3, [$r0 + 8]
    movi $r3, 0
    swi $r3, [$r0 + 12]
    beqz $r1, .L_sub_ev48_desc
    load32 $r1, ((48 << 16) | (1 << 14) | PAYLOAD_BYTES)
    addi $r4, $r4, 1
    swi $r4, [$fp + 40]
    j .L_sub_kick
.L_sub_ev48_desc:
    load32 $r1, ((44 << 16) | (1 << 14) | 4)
.L_sub_kick:
    swi $r1, [$r0 + 4]
    dsb
    addi $r5, $r5, 1
    andi $r5, $r5, (RING_COUNT - 1)
    swi $r5, [$r6 + 8]
    jr $lp

/* ======================== Energy-Gated Burst Mode ======================== */

/* Clamp $r0: if 0 -> $r1; clamp unsigned [$r2, $r3]. */
clamp_cfg:
    bnez $r0, 1f
    addi $r0, $r1, 0
1:
    slt $r1, $r0, $r2
    beqz $r1, 2f
    addi $r0, $r2, 0
2:
    slt $r1, $r3, $r0
    beqz $r1, 3f
    addi $r0, $r3, 0
3:
    jr $lp

gate_init:
    addi $gp, $r7, 0x240
    movi $r0, 0
    addi $r1, $fp, 136
    movi $r2, 6
1:
    swi.bi $r0, [$r1], 4
    addi $r2, $r2, -1
    bnez $r2, 1b
    swi $r0, [$fp + 168]     /* cp_rejected */
    swi $r0, [$fp + 172]     /* last_cp_us */
    swi $r0, [$fp + 176]     /* max_cp_us */
    lwi $r0, [$fp + 56]
    swi $r0, [$gp + GV_LAST_HB]

    /* GV_CP_DELAY = rate_packed ? 10660 : 10668 */
    lwi $r1, [$fp + 128]
    movi $r0, 10668
    slli $r2, $r1, 3
    sub $r0, $r0, $r2
    swi $r0, [$gp + GV_CP_DELAY]

    /* thresh_q4 (+116): default 20, clamp 17..64, delta = thresh_q4 - 16 */
    lwi $r0, [$fp + 116]
    movi $r1, 20
    movi $r2, 17
    movi $r3, 64
    jal clamp_cfg
    addi $r0, $r0, -16
    swi $r0, [$gp + GV_CFG_DELTA]

    /* post_chunks (+120): default 16 (adaptive: +4/+8 when W > limit + F/16), clamp 1..24 */
    lwi $r0, [$fp + 120]
    movi $r1, 16
    movi $r2, 1
    movi $r3, 24
    jal clamp_cfg
    swi $r0, [$gp + GV_CFG_POST]

    /* burst_chunks (+124): mode 3 packed => 4..28 (default 28, align 4); else 2..30 (even in mode 2 / 40M mode 3) */
    lwi $r0, [$fp + 124]
    lwi $r8, [$fp + 112]
    lwi $r9, [$fp + 128]
    movi $r1, 30
    movi $r2, 2
    addi $r3, $r8, -3
    bnez $r3, .Lg_b_cmp
    beqz $r9, .Lg_b_cmp
    movi $r1, 28
    movi $r2, 4
.Lg_b_cmp:
    addi $r3, $r1, 0
    jal clamp_cfg
    addi $r8, $r8, -1
    beqz $r8, .Lg_b_save
    bclr $r0, $r0, 0
    addi $r8, $r8, -2
    bnez $r8, .Lg_b_save
    beqz $r9, .Lg_b_save
    bitci $r0, $r0, 3
.Lg_b_save:
    swi $r0, [$gp + GV_CFG_CHUNKS]

    /* scan_shift (+132): clamp 0..2; count = 64 >> shift; stride = 128 << shift */
    lwi $r0, [$fp + 132]
    slti $r1, $r0, 3
    bnez $r1, .Lg_s1
    movi $r0, 2
.Lg_s1:
    swi $r0, [$gp + GV_CFG_SHIFT]
    movi $r1, 64
    srl $r1, $r1, $r0
    swi $r1, [$gp + GV_CFG_COUNT]
    movi $r1, 128
    sll $r1, $r1, $r0
    swi $r1, [$gp + GV_CFG_STRIDE]

    /* min_floor (+160): default 1024 if 0 */
    lwi $r0, [$fp + 160]
    bnez $r0, gate_restart_icap
    movi $r0, 1024
    swi $r0, [$fp + 160]

gate_restart_icap:
    addi $r1, $r7, 0x200
    movi $r2, 21             /* clear 16 ENERGY_RING words + GV_WIN_ENERGY..GV_SCAN_CHUNK */
    movi $r0, 0
.Lg_clr_er:
    swi.bi $r0, [$r1], 4
    addi $r2, $r2, -1
    bnez $r2, .Lg_clr_er
    /* warmup = max(16, 32 - cfg_post) ensures all ring slots are fresh before freeze */
    lwi $r1, [$gp + GV_CFG_POST]
    movi $r2, 32
    sub $r2, $r2, $r1
    slti $r3, $r2, 16
    beqz $r3, .Lg_set_warm
    movi $r2, 16
.Lg_set_warm:
    swi $r2, [$gp + GV_WARMUP]
    jal icap_restart_common

gate_poll:
    lwi $r0, [$fp + 36]      /* STOP */
    bnez $r0, gate_stopped
    lwi $r0, [$fp + 32]      /* packet_limit */
    beqz $r0, .Lg_chk_hb
    beq $r4, $r0, gate_done
.Lg_chk_hb:
    jal rd_us
    addi $r8, $r0, 0         /* $r8 = now_us */
    lwi $r1, [$gp + GV_POST_LEFT]
    bnez $r1, .Lg_chk_timing
    lwi $r1, [$gp + GV_LAST_HB]
    sub $r1, $r8, $r1
    load32 $r2, 500000
    slt $r3, $r1, $r2
    bnez $r3, .Lg_chk_timing
    swi $r8, [$gp + GV_LAST_HB]
    j gate_send_heartbeat
.Lg_chk_timing:
    jal gate_obs_prod
    beqz $r3, gate_resync
    slti $r3, $r0, 2048
    bnez $r3, gate_poll

gate_scan_chunk:
    lwi $r0, [$gp + GV_POST_LEFT]
    beqz $r0, .Lg_do_scan
    lwi $r1, [$gp + GV_SCAN_CHUNK]
    addi $r1, $r1, 1
    swi $r1, [$gp + GV_SCAN_CHUNK]
    addi $r0, $r0, -1
    swi $r0, [$gp + GV_POST_LEFT]
    beqz $r0, gate_emit_burst
    j gate_poll

.Lg_do_scan:
    jal rd_us
    addi $r10, $r0, 0        /* $r10 = scan_t0 */
    lwi $r0, [$gp + GV_SCAN_CHUNK]
    jal sram_chunk_ptr
    addi $r1, $r0, 0         /* SRAM chunk pointer */
    lwi $r2, [$gp + GV_CFG_COUNT]
    lwi $r3, [$gp + GV_CFG_STRIDE]
    movi $r8, 0              /* chunk energy accumulator */
.Lg_word_loop:
    lw.bi $r0, [$r1], $r3
    slli $r9, $r0, 18
    srai $r9, $r9, 18        /* signed Q (-8192..8191) */
    slli $r0, $r0, 2
    srai $r0, $r0, 18        /* signed I (-8192..8191) */
    mul $r9, $r9, $r9
    mul $r0, $r0, $r0
    add $r0, $r0, $r9
    srli $r0, $r0, 4         /* preserve weak-signal resolution without overflow */
    add $r8, $r8, $r0
    addi $r2, $r2, -1
    bnez $r2, .Lg_word_loop
    lwi $r0, [$gp + GV_CFG_SHIFT]
    sll $r8, $r8, $r0
    srli $r8, $r8, 3         /* total /128 scale, 16-chunk sum <= 0x40000000 */

    /* Update max_scan_us (+148) */
    jal rd_us
    sub $r0, $r0, $r10
    lwi $r1, [$fp + 148]
    slt $r2, $r1, $r0
    beqz $r2, .Lg_cnt_scan
    swi $r0, [$fp + 148]
.Lg_cnt_scan:
    lwi $r0, [$gp + GV_SCAN_CHUNK]
    addi $r0, $r0, 1
    swi $r0, [$gp + GV_SCAN_CHUNK]
    lwi $r0, [$fp + 140]
    addi $r0, $r0, 1
    swi $r0, [$fp + 140]

    /* Update 16-chunk ENERGY_RING and win_energy ($r3) */
    lwi $r0, [$gp + GV_RING_POS]
    slli $r1, $r0, 2
    addi $r2, $r7, 0x200
    add $r1, $r2, $r1
    lwi $r2, [$r1]
    swi $r8, [$r1]
    lwi $r3, [$gp + GV_WIN_ENERGY]
    sub $r3, $r3, $r2
    add $r3, $r3, $r8
    swi $r3, [$gp + GV_WIN_ENERGY]
    addi $r0, $r0, 1
    andi $r0, $r0, 15
    swi $r0, [$gp + GV_RING_POS]

    /* Warmup countdown */
    lwi $r0, [$gp + GV_WARMUP]
    beqz $r0, .Lg_chk_trig
    addi $r0, $r0, -1
    swi $r0, [$gp + GV_WARMUP]
    bnez $r0, gate_poll
    lwi $r1, [$fp + 144]
    bnez $r1, gate_poll      /* keep persistent floor across burst restarts */
    lwi $r2, [$fp + 160]
    slt $r0, $r3, $r2
    beqz $r0, .Lg_seed_flr
    addi $r3, $r2, 0
.Lg_seed_flr:
    swi $r3, [$fp + 144]
    j gate_poll

.Lg_chk_trig:
    lwi $r0, [$fp + 144]     /* $r0 = noise_floor */
    srli $r1, $r0, 4
    lwi $r2, [$gp + GV_CFG_DELTA]
    mul $r1, $r1, $r2
    add $r1, $r0, $r1        /* limit = F + ((F >> 4) * delta) */
    slt $r2, $r1, $r3        /* W > limit (unsigned) */
    beqz $r2, .Lg_upd_flr
    swi $r3, [$gp + GV_TRIG_W]
    swi $r0, [$gp + GV_TRIG_F]
    /* Adaptive post_chunks when host left +120 == 0: 16 (717 us pre) for weak/slow
     * triggers (W <= limit + F/16), +4 -> 20 when CP gate (+164) is enabled, and
     * +8 -> 24 (307 us pre, 1229 us post) when CP gate is off so ~900 B DSRC MAPs fit. */
    srli $r2, $r0, 4
    add45 $r2, $r1
    lwi $r1, [$gp + GV_CFG_POST]
    slt $r2, $r2, $r3
    beqz38 $r2, 1f
    lwi $r0, [$fp + 120]
    bnez38 $r0, 1f
    addi45 $r1, 4
    lwi $r2, [$fp + 164]
    bnez38 $r2, 1f
    addi45 $r1, 4
1:
    swi $r1, [$gp + GV_POST_LEFT]
    jal rd_us
    swi $r0, [$gp + GV_TRIG_US]
    j gate_poll

.Lg_upd_flr:
    slt $r1, $r3, $r0        /* W < F ? */
    beqz $r1, .Lg_flr_up
    sub $r1, $r0, $r3
    srli $r1, $r1, 4
    bnez $r1, .Lg_flr_sub
    movi $r1, 1
.Lg_flr_sub:
    sub $r0, $r0, $r1
    lwi $r2, [$fp + 160]
    slt $r1, $r0, $r2
    beqz $r1, .Lg_flr_save
    addi $r0, $r2, 0
.Lg_flr_save:
    swi $r0, [$fp + 144]
    j gate_poll
.Lg_flr_up:
    srli $r1, $r0, 3
    add $r1, $r0, $r1        /* 1.125 * F */
    slt $r2, $r3, $r1
    beqz $r2, gate_poll
    sub $r1, $r3, $r0
    srli $r1, $r1, 7
    add $r0, $r0, $r1
    swi $r0, [$fp + 144]
    j gate_poll

gate_resync:
    lwi $r0, [$fp + 156]
    addi $r0, $r0, 1
    swi $r0, [$fp + 156]
    j gate_restart_icap

/* Observe ICAP producer while gated. Returns $r3=1 if OK ($r0=unread backlog),
 * $r3=0 if timing >= 1200 us or backlog >= 57344. Preserves $r2, $r4..$r7, $r9, $r10, $fp, $gp, $sp. */
gate_obs_prod:
    addi $r8, $lp, 0
    movi $r3, 1200
    jal obs_prod_step
    beqz $r3, .Lg_obs_fail
    lwi $r1, [$gp + GV_SCAN_CHUNK]
    slli $r1, $r1, 11
    sub $r0, $r0, $r1
    movi $r3, 57344
    slt $r3, $r0, $r3
.Lg_obs_fail:
    jr $r8

gate_hb_wait:
    addi $r10, $lp, 0
    movi $r9, 0
    load32 $r2, 0x5f5e000
.Lg_hb_wait:
    lwi $r0, [$fp + 36]
    bnez $r0, gate_stopped
    bnez $r9, .Lg_hb_chk_done
    jal gate_obs_prod
    bnez $r3, .Lg_hb_chk_done
    movi $r9, 1
.Lg_hb_chk_done:
    lwi $r0, [$r6 + 12]
    beq $r0, $r5, .Lg_hb_done
    addi $r2, $r2, -1
    bnez $r2, .Lg_hb_wait
    movi $r0, 4
    j finish
.Lg_hb_done:
    lwi $r0, [$r6 - 496]
    bnez $r0, gate_dma_error
    bnez $r9, gate_resync
    jr $r10

gate_send_heartbeat:
    lwi $r0, [$fp + 164]
    beqz $r0, .Lg_hb_f8
    jal gate_hdr_ptr
    addi $r0, $fp, 168
    lmw.bi $r8, [$r0], $r10, 0
    addi $r0, $r2, 4
    smw.bi $r8, [$r0], $r10, 0
    movi $r0, 0
    swi $r0, [$r2 + 16]
    swi $r0, [$r2 + 20]
    movi $r0, 0xf9
    jal gate_submit_ev48
    jal gate_hb_wait
.Lg_hb_f8:
    jal gate_hdr_ptr
    addi $r0, $fp, 136
    lmw.bi $r8, [$r0], $r10, 0
    addi $r0, $r2, 4
    smw.bi $r8, [$r0], $r10, 0
    lwi $r0, [$fp + 148]
    zeh33 $r0, $r0
    lwi $r1, [$fp + 156]
    slli $r1, $r1, 16
    or $r0, $r0, $r1
    swi $r0, [$r2 + 16]
    lwi $r0, [$fp + 152]
    swi $r0, [$r2 + 20]
    movi $r0, 0xf8
    jal gate_submit_ev48
    jal gate_hb_wait
    j gate_poll

/* 14-symbol CP correlation scan ($r0 = off_start, $r1 = mode: 0=Pass1, 1=Pass2).
 * Returns $r8 = re, $r9 = im, and (when mode==1) GV_CS8_SHIFT = en_s. */
cp_scan_14syms:
    swi $lp, [$gp + 100]
    swi $r0, [$gp + GV_SAVED_R10]
    swi $r1, [$gp + 104]
    movi $r0, ((13 << 8) | 4)
    beqz $r1, 1f
    movi $r0, ((13 << 8) | 24)
1:
    swi $r0, [$gp + 108]
    movi $r8, 0
    movi $r9, 0
    swi $r8, [$gp + GV_CS8_SHIFT]
.Lcp_loop:
    lwi $r0, [$gp + GV_SAVED_R10]
    lwi $r1, [$gp + 104]
    movi $r2, 96
    beqz $r1, 2f
    movi $r2, 32
2:
    add $r1, $r0, $r2
    swi $r1, [$gp + GV_SAVED_R10]
    slli $r1, $r0, 14
    srli $r1, $r1, 14
    load32 $r2, 0xe0200000
    add $r1, $r2, $r1
    lwi $r1, [$r1]
    lwi $r3, [$gp + GV_CP_DELAY]
    add $r0, $r0, $r3
    slli $r0, $r0, 14
    srli $r0, $r0, 14
    add $r0, $r2, $r0
    lwi $r3, [$r0]
    slli $r2, $r1, 18
    srai $r2, $r2, 18
    slli $r0, $r1, 2
    srai $r0, $r0, 18
    slli $r1, $r3, 2
    srai $r1, $r1, 18
    slli $r3, $r3, 18
    srai $r3, $r3, 18
    lwi $r10, [$gp + 104]
    beqz $r10, .Lcp_corr
    mul $r10, $r0, $r0
    mul $lp, $r2, $r2
    add $r10, $r10, $lp
    mul $lp, $r1, $r1
    add $r10, $r10, $lp
    mul $lp, $r3, $r3
    add $r10, $r10, $lp
    srli $r10, $r10, 6
    lwi $lp, [$gp + GV_CS8_SHIFT]
    add $lp, $lp, $r10
    swi $lp, [$gp + GV_CS8_SHIFT]
.Lcp_corr:
    mul $r10, $r0, $r1
    mul $r0, $r0, $r3
    mul $r3, $r2, $r3
    mul $r2, $r2, $r1
    add $r10, $r10, $r3
    srai $r10, $r10, 6
    add $r8, $r8, $r10
    sub $r2, $r2, $r0
    srai $r2, $r2, 6
    add $r9, $r9, $r2
    lwi $r0, [$gp + 108]
    addi $r0, $r0, -1
    swi $r0, [$gp + 108]
    andi $r1, $r0, 0xff
    bnez $r1, .Lcp_loop
    beqz $r0, .Lcp_done
    lwi $r1, [$gp + 104]
    addi $r0, $r0, -256
    ori $r0, $r0, 4
    movi $r3, 11040
    beqz $r1, 3f
    addi $r0, $r0, 20
    movi $r3, 10656
3:
    swi $r0, [$gp + 108]
    lwi $r0, [$gp + GV_SAVED_R10]
    add $r0, $r0, $r3
    swi $r0, [$gp + GV_SAVED_R10]
    j .Lcp_loop
.Lcp_done:
    lwi $lp, [$gp + 100]
    jr $lp

gate_emit_burst:
    jal stop_icap
    /* Skip active write chunk P = (*0x800210b4 >> 11) & 31 */
    lwi $r8, [$r0 + 36]      /* stop_icap returns $r0 = 0x80021090 */
    jal rd_us
    swi $r0, [$gp + GV_DRAIN_T0]
    srli $r0, $r8, 11
    andi $r0, $r0, 31
    lwi $r1, [$gp + GV_CFG_CHUNKS]
    sub $r8, $r0, $r1
    andi $r8, $r8, 31        /* $r8 = start_chunk */

    lwi $r0, [$fp + 164]
    bnez $r0, gate_cp_check
    swi $r0, [$gp + GV_CP_SCORE]
    j .Lg_cp_ok

/* Stage 2 frozen-SRAM 2-pass CP verifier (falls through to .Lg_cp_ok). */
gate_cp_check:
    swi $r8, [$gp + GV_SAVED_R8]
    jal rd_us
    swi $r0, [$gp + GV_CP_SCORE]     /* t0 */

    /* Pass 1: 14 syms x 32 bins x 4 pairs (accumulate mean_re/mean_im on the fly) */
    slli $r0, $r8, 13
    movi $r1, 32768
    add $r0, $r0, $r1
    swi $r0, [$gp + 116]             /* start_off */
    swi $r0, [$gp + GV_CP_MEAN_RE]   /* running bin base offset */
    movi $r0, 0
    swi $r0, [$gp + GV_SAVED_R9]     /* b = 0 */
    swi $r0, [$gp + GV_CP_MEAN_IM]   /* sum_im */
    swi $r0, [$gp + 112]             /* sum_re */
.Lg_p1_b:
    lwi $r0, [$gp + GV_CP_MEAN_RE]
    movi $r1, 0
    jal cp_scan_14syms
    lwi $r0, [$gp + GV_CP_MEAN_RE]
    addi $r0, $r0, 352
    swi $r0, [$gp + GV_CP_MEAN_RE]
    lwi $r0, [$gp + GV_SAVED_R9]
    slli $r1, $r0, 2
    addi $r2, $gp, 0xc0
    add $r2, $r2, $r1
    swi $r8, [$r2]
    swi $r9, [$r2 + 128]
    srai $r8, $r8, 2
    lwi $r2, [$gp + 112]
    add $r2, $r2, $r8
    swi $r2, [$gp + 112]
    srai $r9, $r9, 2
    lwi $r2, [$gp + GV_CP_MEAN_IM]
    add $r2, $r2, $r9
    swi $r2, [$gp + GV_CP_MEAN_IM]
    addi $r0, $r0, 1
    swi $r0, [$gp + GV_SAVED_R9]
    slti $r1, $r0, 32
    bnez $r1, .Lg_p1_b

    lwi $r8, [$gp + 112]
    srai $r8, $r8, 3
    swi $r8, [$gp + GV_CP_MEAN_RE]
    slli $r8, $r8, 1
    swi $r8, [$gp + 112]             /* 2 * mean_re */
    lwi $r9, [$gp + GV_CP_MEAN_IM]
    srai $r9, $r9, 3
    swi $r9, [$gp + GV_CP_MEAN_IM]
    slli $r9, $r9, 1
    swi $r9, [$gp + 108]             /* 2 * mean_im */

    /* 2-bin peak search (subtracting 2*mean on the fly) */
    movi $r8, 0
    movi $r9, 0
    movi $r10, 0
    addi $r2, $gp, 0xc0
.Lg_peak_b:
    slli $r0, $r10, 2
    addi $r1, $r10, 1
    andi $r1, $r1, 31
    slli $r1, $r1, 2
    add $r0, $r2, $r0
    add $r1, $r2, $r1
    lwi $r3, [$r0]
    lwi $lp, [$r1]
    add $r3, $r3, $lp
    lwi $lp, [$gp + 112]
    sub $r3, $r3, $lp
    bgez $r3, 1f
    subri $r3, $r3, 0
1:
    lwi $lp, [$r0 + 128]
    lwi $r1, [$r1 + 128]
    add $r1, $lp, $r1
    lwi $lp, [$gp + 108]
    sub $r1, $r1, $lp
    bgez $r1, 2f
    subri $r1, $r1, 0
2:
    add $r3, $r3, $r1
    slt $r0, $r8, $r3
    beqz $r0, 3f
    addi $r8, $r3, 0
    addi $r9, $r10, 0
3:
    addi $r10, $r10, 1
    slti $r0, $r10, 32
    bnez $r0, .Lg_peak_b

    /* Pass 2: 14 syms x 24 disjoint pairs */
    lwi $r0, [$gp + 116]
    movi $r1, 352
    mul $r1, $r9, $r1
    add $r0, $r0, $r1
    addi $r0, $r0, 16
    movi $r1, 1
    jal cp_scan_14syms

.Lg_p2_done:
    movi $r2, 6
    lwi $r0, [$gp + GV_CP_MEAN_RE]
    mul $r0, $r0, $r2
    sub $r8, $r8, $r0
    bgez $r8, 1f
    subri $r8, $r8, 0
1:
    lwi $r1, [$gp + GV_CP_MEAN_IM]
    mul $r1, $r1, $r2
    sub $r9, $r9, $r1
    bgez $r9, 2f
    subri $r9, $r9, 0
2:
    add $r8, $r8, $r9                /* mag2 */
    jal rd_us
    lwi $r1, [$gp + GV_CP_SCORE]     /* t0 */
    sub $r0, $r0, $r1
    swi $r0, [$fp + 172]             /* last_cp_us */
    lwi $r1, [$fp + 176]
    slt $r2, $r1, $r0
    beqz $r2, 3f
    swi $r0, [$fp + 176]             /* max_cp_us */
3:
    lwi $r9, [$gp + GV_CS8_SHIFT]    /* en_s */
    slti $r0, $r9, 256
    bnez $r0, .Lg_cp_reject
    srli $r1, $r9, 8                 /* denom */
    slli $r0, $r8, 1                 /* num = mag2 << 1 */
    lwi $r2, [$fp + 164]
    mul $r3, $r1, $r2
    slt $r2, $r0, $r3
    bnez $r2, .Lg_cp_reject
    slli $r8, $r1, 8
    slt $r2, $r0, $r8
    bnez $r2, .Lg_div_start
    movi $r3, 255
    j .Lg_cp_accept
.Lg_div_start:
    movi $r3, 0
    movi $r2, 128
    srli $r8, $r8, 1
.Lg_div_loop:
    slt $r9, $r0, $r8
    bnez $r9, .Lg_div_next
    sub $r0, $r0, $r8
    or $r3, $r3, $r2
.Lg_div_next:
    srli $r8, $r8, 1
    srli $r2, $r2, 1
    bnez $r2, .Lg_div_loop
.Lg_cp_accept:
    swi $r3, [$gp + GV_CP_SCORE]
    lwi $r8, [$gp + GV_SAVED_R8]
    j .Lg_cp_ok
.Lg_cp_reject:
    lwi $r0, [$fp + 168]
    addi $r0, $r0, 1
    swi $r0, [$fp + 168]
    lwi $r0, [$fp + 36]
    bnez $r0, gate_stopped
    j gate_restart_icap

.Lg_cp_ok:
    lwi $r0, [$fp + 136]
    addi $r0, $r0, 1
    swi $r0, [$fp + 136]     /* bursts_sent */

    lwi $r10, [$gp + GV_CFG_CHUNKS]
    lwi $r1, [$fp + 112]
    addi $r0, $r1, -3
    beqz $r0, .Lg_m3_scan
    addi $r0, $r1, -2
    movi $r3, 0
    bnez $r0, .Lg_hdr_f7
    srli $r10, $r10, 1
    movi $r3, 1
    j .Lg_hdr_f7

.Lg_m3_max_abs:
    srai $r3, $r3, 18
    bgez $r3, 1f
    subri $r3, $r3, 0
1:
    slt $r15, $r9, $r3
    beqz $r15, 2f
    addi $r9, $r3, 0
2:
    jr $lp

.Lg_m3_scan:
    movi $r9, 0              /* max_abs */
    movi $r10, 0             /* c = 0..burst_chunks-1 */
.Lg_m3_sc_chk:
    add $r0, $r8, $r10
    jal sram_chunk_ptr
    addi $r1, $r0, 0
    movi $r2, 16
.Lg_m3_sc_smp:
    lwi $r0, [$r1]
    slli $r3, $r0, 18
    jal .Lg_m3_max_abs
    slli $r3, $r0, 2
    jal .Lg_m3_max_abs
    addi $r1, $r1, 512
    addi $r2, $r2, -1
    bnez $r2, .Lg_m3_sc_smp
    addi $r10, $r10, 1
    lwi $r0, [$gp + GV_CFG_CHUNKS]
    slt $r1, $r10, $r0
    bnez $r1, .Lg_m3_sc_chk

    movi $r0, 0
.Lg_sh_loop:
    srl $r1, $r9, $r0
    slti $r2, $r1, 101
    bnez $r2, .Lg_sh_ok
    addi $r0, $r0, 1
    slti $r2, $r0, 6
    bnez $r2, .Lg_sh_loop
.Lg_sh_ok:
    swi $r0, [$gp + GV_CS8_SHIFT]
    lwi $r10, [$gp + GV_CFG_CHUNKS]
    lwi $r1, [$fp + 128]
    addi $r1, $r1, 1
    srl $r10, $r10, $r1
    slli $r3, $r0, 2
    ori $r3, $r3, 2

.Lg_hdr_f7:
    lwi $r1, [$gp + GV_CP_SCORE]
    slli $r1, $r1, 8
    or $r3, $r3, $r1
    slli $r3, $r3, 16
    or $r3, $r3, $r10        /* (flags << 16) | payload_packets */

    jal gate_hdr_ptr
    lwi $r0, [$fp + 136]
    swi $r0, [$r2 + 4]
    lwi $r1, [$gp + GV_TRIG_US]
    swi $r1, [$r2 + 8]
    lwi $r1, [$gp + GV_TRIG_W]
    swi $r1, [$r2 + 12]
    lwi $r1, [$gp + GV_TRIG_F]
    swi $r1, [$r2 + 16]
    swi $r3, [$r2 + 20]
    movi $r0, 0xf7
    jal gate_submit_ev48
    jal gate_dma_wait

    movi $r9, 0
.Lg_pkt_loop:
    lwi $r0, [$fp + 36]
    bnez $r0, gate_stopped
    lwi $r0, [$fp + 32]
    beqz $r0, .Lg_pkt_prep
    beq $r4, $r0, gate_done
.Lg_pkt_prep:
    lwi $r0, [$fp + 112]
    addi $r1, $r0, -1
    bnez $r1, .Lg_pack_prep

    add $r0, $r8, $r9
    jal sram_chunk_ptr
    j .Lg_send_f5

.Lg_pack_prep:
    addi $r3, $r7, 0x1000
.Lg_pack_chunk:
    addi $r0, $r7, 0x1000
    sub $r0, $r3, $r0
    lwi $r2, [$fp + 112]
    addi $r2, $r2, -3
    bnez $r2, 1f
    lwi $r1, [$fp + 128]
    beqz $r1, 1f
    srli $r0, $r0, 11
    slli $r1, $r9, 2
    j 2f
1:
    srli $r0, $r0, 12
    slli $r1, $r9, 1
2:
    add $r0, $r0, $r1
    add $r0, $r0, $r8
    jal sram_chunk_ptr
    addi $r1, $r0, 0
    beqz $r2, .Lg_m3_chunk
.Lg_m2_word:
    lwi $r2, [$r1]
    swi.bi $r2, [$r3], 4
    lwi $r2, [$r1 + 4]
    swi.bi $r2, [$r3], 4
    addi $r1, $r1, 16
    slli $r0, $r1, 19
    bnez $r0, .Lg_m2_word
    j .Lg_pack_next_chk

.Lg_m3_chunk:
    addi $r0, $gp, GV_SAVED_R8
    smw.bi $r8, [$r0], $r10, 0
    addi $r8, $r3, 0
    lwi $r9, [$gp + GV_CS8_SHIFT]
    addi $r9, $r9, 18
    lwi $r10, [$fp + 128]
    slli $r10, $r10, 3
.Lg_m3_word:
    lmw.bim $r2, [$r1], $r3, 0
    add $r1, $r1, $r10
    slli $r0, $r2, 18
    jal .Lg_q8
    slli $r0, $r2, 2
    jal .Lg_q8
    slli $r0, $r3, 18
    jal .Lg_q8
    slli $r0, $r3, 2
    jal .Lg_q8
    swi.bi $r15, [$r8], 4
    slli $r0, $r1, 19
    bnez $r0, .Lg_m3_word
    addi $r3, $r8, 0
    addi $r0, $gp, GV_SAVED_R8
    lmw.bi $r8, [$r0], $r10, 0
    j .Lg_pack_next_chk

.Lg_q8:
    sra $r0, $r0, $r9
    addi $r0, $r0, 128
    bgez $r0, 1f
    movi $r0, 0
1:
    addi $r0, $r0, -256
    bltz $r0, 2f
    movi $r0, -1
2:
    addi $r0, $r0, 128
    slli $r0, $r0, 24
    srli $r15, $r15, 8
    or $r15, $r15, $r0
    jr $lp
.Lg_pack_next_chk:
    addi $r0, $r7, 0x3000
    slt $r0, $r3, $r0
    bnez $r0, .Lg_pack_chunk
    dsb
    addi $r0, $r7, 0x1000

.Lg_send_f5:
    jal submit_f5
    jal gate_dma_wait
    swi $r4, [$fp + 44]

    addi $r9, $r9, 1
    slt $r0, $r9, $r10
    bnez $r0, .Lg_pkt_loop

    jal rd_us
    lwi $r1, [$gp + GV_DRAIN_T0]
    sub $r1, $r0, $r1
    swi $r1, [$fp + 152]
    swi $r0, [$gp + GV_LAST_HB]
    lwi $r0, [$fp + 32]
    beqz $r0, gate_restart_icap
    beq $r4, $r0, gate_done
    j gate_restart_icap

gate_dma_error:
    swi $r4, [$fp + 44]
    movi $r0, 3
    j finish

gate_stopped_wait:
    movi $r10, 3
    j .Lg_halt_wait

gate_done:
    movi $r10, 2
    j gate_halt
gate_stopped:
    movi $r10, 3
gate_halt:
    jal stop_icap
.Lg_halt_wait:
    jal wait_dma_simple
    swi $r4, [$fp + 44]
    addi $r0, $r10, 0
    j finish
    .size _start, .-_start

