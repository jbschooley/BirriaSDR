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
 * Gated mailbox extensions (+112..+160):
 *   +112 H->M gate_mode (0=continuous legacy, 1=gated raw SRAM, 2=gated 20 MS/s compacted)
 *   +116 H->M thresh_q4 (threshold num/16, default 21, clamped 17..64)
 *   +120 H->M post_chunks (default 18, clamped 1..24)
 *   +124 H->M burst_chunks (default 30, clamped 2..30, even in mode 2)
 *   +128 H->M rate_packed (0=dense 40/80 MS/s, 1=packed 10/20 MS/s)
 *   +132 H->M scan_shift (0..2 => 64/32/16 samples per 8 KiB chunk)
 *   +136 M->H bursts_sent
 *   +140 M->H chunks_scanned
 *   +144 M->H noise_floor
 *   +148 M->H max_scan_us
 *   +152 M->H last_drain_us
 *   +156 M->H gate_overruns
 *   +160 H->M min_floor (default 1024 if 0)
 * Extended events 0xf7 (burst header) and 0xf8 (heartbeat) carry current $r4 at +36
 * and nonce at +40 without incrementing packet sequence $r4.
 */
    .section .text.entry,"ax"
    .global _start
    .type _start, @function
    .macro load32 reg,value
    sethi \reg, (\value >> 12)
    ori \reg, \reg, (\value & 0xfff)
    .endm
    /* Observe the live capture even while USB is stalled. One address unit is
     * four SRAM bytes: one complex sample at 40 and 80 MSps, or one of the
     * four words in a packed record at 10 and 20 MSps, where each record holds
     * two samples and two zero words. The ring contains 65536 units, which
     * last 1.6384 ms at 20 and 40 MSps and 0.8192 ms at 80 MSps. The 750 us
     * poll guard, still shorter than the 80 MSps ring, rejects ambiguous
     * producer movement before a whole ring can pass unnoticed.
     * Scratch r0/r1/r3, preserve the DMA wait counter (r2) and ring registers. */
    .macro observe_source
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    lwi $r1, [$fp + 88]
    swi $r0, [$fp + 88]
    sub $r1, $r0, $r1
    lwi $r3, [$fp + 84]
    slt $r3, $r3, $r1
    beqz $r3, 90f
    swi $r1, [$fp + 84]
90:
    slti $r3, $r1, 750
    beqz $r3, timing_fault
    load32 $r0, 0x800210b4
    lwi $r0, [$r0]
    zeh33 $r0, $r0
    lwi $r1, [$fp + 72]
    swi $r0, [$fp + 72]
    sub $r1, $r0, $r1
    zeh33 $r1, $r1
    lwi $r0, [$fp + 64]
    add $r0, $r0, $r1
    swi $r0, [$fp + 64]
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
    /* Clear all our ring slots and 64-byte event headers. */
    load32 $r1, RING
    movi $r2, (RING_COUNT * 4)
clear_ring:
    swi.bi $r0, [$r1], 4
    addi $r2, $r2, -1
    bnez $r2, clear_ring
    load32 $r1, HEADERS
    movi $r2, (RING_COUNT * 16)
clear_headers:
    swi.bi $r0, [$r1], 4
    addi $r2, $r2, -1
    bnez $r2, clear_headers
    /* Initialize each event header with this acquisition's nonce. */
    load32 $r8, HEADERS
    load32 $r9, PAYLOAD
    movi $r10, RING_COUNT
initialize_slot:
    load32 $r0, (0x3800002c + PAYLOAD_BYTES)
    swi $r0, [$r8 + 0]
    load32 $r0, (0x38000014 + PAYLOAD_BYTES)
    swi $r0, [$r8 + 24]
    movi $r0, 0xed
    swi $r0, [$r8 + 28]
    movi $r0, 0xf5
    swi $r0, [$r8 + 32]
    lwi $r0, [$fp + 4]
    swi $r0, [$r8 + 40]
    addi $r8, $r8, 64
    addi $r9, $r9, SLOT_STRIDE
    addi $r10, $r10, -1
    bnez $r10, initialize_slot
    dsb
    swi $r7, [$r6 + 0]
    movi $r0, RING_COUNT
    swi $r0, [$r6 + 4]
    movi $r0, 1
    swi $r0, [$r6 - 244] /* 0x5400020c: reset TX0 DMA index */
    movi $r0, 0
    swi $r0, [$r6 + 8]
    lwi $r0, [$r6 - 248]
    ori $r0, $r0, 1      /* TX enabled; RX remains disabled */
    swi $r0, [$r6 - 248]
    movi $r0, 1
    swi $r0, [$fp + 28]
    dsb
    load32 $r0, BOOT_MAGIC
    swi $r0, [$fp]
    dsb
    movi $r4, 0          /* sequence */
    movi $r5, 0          /* producer index */
    swi $r4, [$fp + 108]
    load32 $r2, 100000000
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
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    swi $r0, [$fp + 56]
    movi $r1, 0
    swi $r1, [$fp + 104]
    swi $r1, [$fp + 80]
    swi $r1, [$fp + 84]
    lwi $r1, [$fp + 112]
    bnez $r1, gate_init
restart_capture:
    /* Reset only ICAP's capture cursor, after all DMA readers have drained. */
    load32 $r0, 0x80021090
    movi $r1, 0x4f1
    swi $r1, [$r0]
    dsb
    swi $r4, [$fp + 100]
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    swi $r0, [$fp + 88]
    movi $r0, 0
    swi $r0, [$fp + 64]  /* produced address units, modulo 2^32 */
    swi $r0, [$fp + 72]  /* last 16-bit producer index */
    swi $r0, [$fp + 92]  /* completed address units, modulo 2^32 */
    load32 $r0, 0x80021090
    movi $r1, 0x24f3
    movi $r3, 1
    swi $r3, [$fp + 108]
    swi $r1, [$r0]
publish:
    lwi $r0, [$fp + 36]
    bnez $r0, stopped
    lwi $r0, [$fp + 32]
    beqz $r0, next_packet
    beq $r4, $r0, done
next_packet:
    /* Wait for the preceding SRAM descriptor before publishing the next one. */
    addi $r10, $r5, 1
    andi $r10, $r10, (RING_COUNT - 1)
    load32 $r2, 100000000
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
    observe_source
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
    observe_source
    slti $r3, $r0, (PAYLOAD_BYTES / 4)
    beqz $r3, source_ready
    addi $r2, $r2, -1
    bnez $r2, wait_source
    movi $r10, 10
    j drain
source_ready:
    slli $r0, $r5, 6
    load32 $r8, HEADERS
    add $r8, $r8, $r0
    /* A slot previously used for a gap must become an ordinary data header. */
    load32 $r0, (0x3800002c + PAYLOAD_BYTES)
    swi $r0, [$r8]
    load32 $r0, (0x38000014 + PAYLOAD_BYTES)
    swi $r0, [$r8 + 24]
    movi $r0, 0xf5
    swi $r0, [$r8 + 32]
    movi $r0, 0
    swi $r0, [$r8 + 8]
    swi $r0, [$r8 + 12]
    /* Direct DMA from SRAM: no CPU copying or sample conversion.
     * USB consumes four bytes past the RXD0 length. They come from the zeroed
     * end of the header slot, so the SRAM read is exactly the payload. Reading
     * them from SRAM after the payload occasionally left DMA one 8-byte beat
     * off, repeating the first 8 bytes of a later 128-byte line and losing its
     * last 8. */
    lwi $r0, [$fp + 100]
    sub $r0, $r4, $r0
    andi $r0, $r0, 31
    slli $r0, $r0, 13
    load32 $r9, 0xe0200000
    add $r9, $r9, $r0
    swi $r4, [$r8 + 36]
    slli $r0, $r5, 4
    add $r0, $r7, $r0
    swi $r8, [$r0]
    swi $r9, [$r0 + 8]
    movi $r1, 0
    swi $r1, [$r0 + 12]
    load32 $r1, ((48 << 16) | (1 << 14) | PAYLOAD_BYTES)
    swi $r1, [$r0 + 4]
    dsb
    addi $r5, $r10, 0
    swi $r5, [$r6 + 8]
    addi $r4, $r4, 1
    swi $r4, [$fp + 40]
    j publish
done:
    movi $r10, 2
    j drain
stopped:
    movi $r10, 3
drain:
    /* Drain before disabling SRAM. The final source packet is untrusted after
     * a source fault, so the ordered marker tells the host to discard it. */
    load32 $r2, 100000000
wait_dma:
    /* A normal STOP must still detect overwrite of its final descriptor. */
    lwi $r0, [$fp + 108]
    beqz $r0, drain_fault
    slti $r0, $r10, 8
    beqz $r0, drain_fault
    observe_source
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
    load32 $r0, 0x80021090
    movi $r1, 0x4f0
    swi $r1, [$r0]
    movi $r1, 0
    swi $r1, [$fp + 108]
    dsb
    slli $r0, $r5, 6
    load32 $r8, HEADERS
    add $r8, $r8, $r0
    load32 $r0, 0x3800002c
    swi $r0, [$r8]
    swi $r10, [$r8 + 8]
    lwi $r0, [$fp + 104]
    addi $r0, $r0, 1
    swi $r0, [$fp + 104]
    swi $r0, [$r8 + 12]
    load32 $r0, 0x38000014
    swi $r0, [$r8 + 24]
    movi $r0, 0xf6
    swi $r0, [$r8 + 32]
    swi $r4, [$r8 + 36]
    /* Both marker fragments are in MCU data RAM, not the stopped SRAM path. */
    slli $r0, $r5, 4
    add $r0, $r7, $r0
    swi $r8, [$r0]
    addi $r1, $r8, 44
    swi $r1, [$r0 + 8]
    movi $r1, 0
    swi $r1, [$r0 + 12]
    load32 $r1, ((44 << 16) | (1 << 14) | 4)
    swi $r1, [$r0 + 4]
    dsb
    addi $r5, $r5, 1
    andi $r5, $r5, (RING_COUNT - 1)
    swi $r5, [$r6 + 8]
    load32 $r2, 100000000
wait_marker:
    lwi $r0, [$r6 + 12]
    beq $r0, $r5, marker_complete
    addi $r2, $r2, -1
    bnez $r2, wait_marker
    movi $r0, 4
    j finish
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
    load32 $r0, 0x80021090
    movi $r1, 0x4f0
    swi $r1, [$r0]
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
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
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

/* ======================== Energy-Gated Burst Mode ======================== */

gate_init:
    load32 $gp, GATE_VARS
    movi $r0, 0
    swi $r0, [$fp + 136]     /* bursts_sent */
    swi $r0, [$fp + 140]     /* chunks_scanned */
    swi $r0, [$fp + 144]     /* noise_floor */
    swi $r0, [$fp + 148]     /* max_scan_us */
    swi $r0, [$fp + 152]     /* last_drain_us */
    swi $r0, [$fp + 156]     /* gate_overruns */
    lwi $r0, [$fp + 56]
    swi $r0, [$gp + GV_LAST_HB]

    /* thresh_q4 (+116): default 21, clamp 17..64, delta = thresh_q4 - 16 */
    lwi $r0, [$fp + 116]
    bnez $r0, .Lg_t1
    movi $r0, 21
.Lg_t1:
    slti $r1, $r0, 17
    beqz $r1, .Lg_t2
    movi $r0, 17
.Lg_t2:
    slti $r1, $r0, 65
    bnez $r1, .Lg_t3
    movi $r0, 64
.Lg_t3:
    addi $r0, $r0, -16
    swi $r0, [$gp + GV_CFG_DELTA]

    /* post_chunks (+120): default 18, clamp 1..24 */
    lwi $r0, [$fp + 120]
    bnez $r0, .Lg_p1
    movi $r0, 18
.Lg_p1:
    slti $r1, $r0, 25
    bnez $r1, .Lg_p2
    movi $r0, 24
.Lg_p2:
    swi $r0, [$gp + GV_CFG_POST]

    /* burst_chunks (+124): default 30, clamp 2..30, force even in mode 2 */
    lwi $r0, [$fp + 124]
    bnez $r0, .Lg_b1
    movi $r0, 30
.Lg_b1:
    slti $r1, $r0, 2
    beqz $r1, .Lg_b2
    movi $r0, 2
.Lg_b2:
    slti $r1, $r0, 31
    bnez $r1, .Lg_b3
    movi $r0, 30
.Lg_b3:
    lwi $r1, [$fp + 112]
    addi $r1, $r1, -2
    bnez $r1, .Lg_b4
    bclr $r0, $r0, 0
.Lg_b4:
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
    load32 $r0, 0x80021090
    movi $r1, 0x4f1
    swi $r1, [$r0]
    dsb
    load32 $r1, ENERGY_RING
    movi $r2, 16
    movi $r0, 0
.Lg_clr_er:
    swi.bi $r0, [$r1], 4
    addi $r2, $r2, -1
    bnez $r2, .Lg_clr_er
    swi $r0, [$fp + 64]      /* produced = 0 */
    swi $r0, [$fp + 72]      /* last_prod = 0 */
    swi $r0, [$fp + 92]      /* completed_units = 0 */
    swi $r0, [$gp + GV_WIN_ENERGY]
    swi $r0, [$gp + GV_RING_POS]
    swi $r0, [$gp + GV_POST_LEFT]
    swi $r0, [$gp + GV_SCAN_CHUNK]
    /* warmup = max(16, 32 - cfg_post) ensures all ring slots are fresh before freeze */
    lwi $r1, [$gp + GV_CFG_POST]
    movi $r2, 32
    sub $r2, $r2, $r1
    slti $r3, $r2, 16
    beqz $r3, .Lg_set_warm
    movi $r2, 16
.Lg_set_warm:
    swi $r2, [$gp + GV_WARMUP]
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    swi $r0, [$fp + 88]      /* prev_poll_us */
    load32 $r0, 0x80021090
    movi $r1, 0x24f3
    movi $r3, 1
    swi $r3, [$fp + 108]     /* icap_producing = 1 */
    swi $r1, [$r0]

gate_poll:
    lwi $r0, [$fp + 36]      /* STOP */
    bnez $r0, gate_stopped
    lwi $r0, [$fp + 32]      /* packet_limit */
    beqz $r0, .Lg_chk_hb
    beq $r4, $r0, gate_done
.Lg_chk_hb:
    load32 $r0, 0x89020068
    lwi $r8, [$r0]           /* $r8 = now_us */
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
    lwi $r1, [$fp + 88]
    swi $r8, [$fp + 88]
    sub $r1, $r8, $r1
    slti $r3, $r1, 1200
    beqz $r3, gate_resync
    load32 $r0, 0x800210b4
    lwi $r0, [$r0]
    zeh33 $r0, $r0
    lwi $r1, [$fp + 72]
    swi $r0, [$fp + 72]
    sub $r1, $r0, $r1
    zeh33 $r1, $r1
    lwi $r0, [$fp + 64]
    add $r0, $r0, $r1
    swi $r0, [$fp + 64]
    lwi $r1, [$gp + GV_SCAN_CHUNK]
    slli $r1, $r1, 11
    sub $r0, $r0, $r1        /* unread backlog in 4-byte units */
    movi $r3, 57344
    slt $r3, $r0, $r3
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
    load32 $r0, 0x89020068
    lwi $r10, [$r0]          /* $r10 = scan_t0 */
    lwi $r0, [$gp + GV_SCAN_CHUNK]
    andi $r1, $r0, 31
    slli $r1, $r1, 13
    load32 $r2, 0xe0200000
    add $r1, $r2, $r1        /* SRAM chunk pointer */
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
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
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
    load32 $r2, ENERGY_RING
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
    load32 $r1, 0x89020068
    lwi $r1, [$r1]
    swi $r1, [$gp + GV_TRIG_US]
    swi $r3, [$gp + GV_TRIG_W]
    swi $r0, [$gp + GV_TRIG_F]
    lwi $r1, [$gp + GV_CFG_POST]
    swi $r1, [$gp + GV_POST_LEFT]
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

gate_send_heartbeat:
    slli $r0, $r5, 6
    load32 $r8, HEADERS
    add $r8, $r8, $r0
    load32 $r0, 0x3800002c
    swi $r0, [$r8]
    lwi $r0, [$fp + 136]
    swi $r0, [$r8 + 4]
    lwi $r0, [$fp + 140]
    swi $r0, [$r8 + 8]
    lwi $r0, [$fp + 144]
    swi $r0, [$r8 + 12]
    lwi $r0, [$fp + 148]
    zeh33 $r0, $r0
    lwi $r1, [$fp + 156]
    slli $r1, $r1, 16
    or $r0, $r0, $r1
    swi $r0, [$r8 + 16]
    lwi $r0, [$fp + 152]
    swi $r0, [$r8 + 20]
    load32 $r0, 0x38000014
    swi $r0, [$r8 + 24]
    movi $r0, 0xed
    swi $r0, [$r8 + 28]
    movi $r0, 0xf8
    swi $r0, [$r8 + 32]
    swi $r4, [$r8 + 36]
    lwi $r0, [$fp + 4]
    swi $r0, [$r8 + 40]
    movi $r0, 0
    swi $r0, [$r8 + 44]
    slli $r0, $r5, 4
    add $r0, $r7, $r0
    swi $r8, [$r0]
    addi $r1, $r8, 44
    swi $r1, [$r0 + 8]
    movi $r1, 0
    swi $r1, [$r0 + 12]
    load32 $r1, ((44 << 16) | (1 << 14) | 4)
    swi $r1, [$r0 + 4]
    dsb
    addi $r5, $r5, 1
    andi $r5, $r5, (RING_COUNT - 1)
    swi $r5, [$r6 + 8]
    movi $r9, 0
    load32 $r2, 100000000
.Lg_hb_wait:
    lwi $r0, [$fp + 36]
    bnez $r0, gate_stopped
    bnez $r9, .Lg_hb_chk_done
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    lwi $r1, [$fp + 88]
    swi $r0, [$fp + 88]
    sub $r1, $r0, $r1
    slti $r3, $r1, 1200
    beqz $r3, .Lg_hb_mark_resync
    load32 $r0, 0x800210b4
    lwi $r0, [$r0]
    zeh33 $r0, $r0
    lwi $r1, [$fp + 72]
    swi $r0, [$fp + 72]
    sub $r1, $r0, $r1
    zeh33 $r1, $r1
    lwi $r0, [$fp + 64]
    add $r0, $r0, $r1
    swi $r0, [$fp + 64]
    lwi $r1, [$gp + GV_SCAN_CHUNK]
    slli $r1, $r1, 11
    sub $r0, $r0, $r1
    movi $r3, 57344
    slt $r3, $r0, $r3
    bnez $r3, .Lg_hb_chk_done
.Lg_hb_mark_resync:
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
    j gate_poll

gate_emit_burst:
    load32 $r0, 0x80021090
    movi $r1, 0x4f0
    swi $r1, [$r0]
    movi $r1, 0
    swi $r1, [$fp + 108]
    dsb
    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    swi $r0, [$gp + GV_DRAIN_T0]

    /* Skip active write chunk P = (*0x800210b4 >> 11) & 31 */
    load32 $r0, 0x800210b4
    lwi $r0, [$r0]
    srli $r0, $r0, 11
    andi $r0, $r0, 31
    lwi $r1, [$gp + GV_CFG_CHUNKS]
    sub $r8, $r0, $r1
    andi $r8, $r8, 31        /* $r8 = start_chunk */

    lwi $r0, [$fp + 136]
    addi $r0, $r0, 1
    swi $r0, [$fp + 136]     /* $r0 = bursts_sent */

    lwi $r10, [$gp + GV_CFG_CHUNKS]
    lwi $r1, [$fp + 112]
    addi $r1, $r1, -2
    movi $r3, 0
    bnez $r1, .Lg_hdr_f7
    srli $r10, $r10, 1
    movi $r3, 1
.Lg_hdr_f7:
    slli $r3, $r3, 16
    or $r3, $r3, $r10        /* (flags << 16) | payload_packets */

    slli $r1, $r5, 6
    load32 $r2, HEADERS
    add $r2, $r2, $r1
    load32 $r1, 0x3800002c
    swi $r1, [$r2]
    swi $r0, [$r2 + 4]
    lwi $r1, [$gp + GV_TRIG_US]
    swi $r1, [$r2 + 8]
    lwi $r1, [$gp + GV_TRIG_W]
    swi $r1, [$r2 + 12]
    lwi $r1, [$gp + GV_TRIG_F]
    swi $r1, [$r2 + 16]
    swi $r3, [$r2 + 20]
    load32 $r1, 0x38000014
    swi $r1, [$r2 + 24]
    movi $r1, 0xed
    swi $r1, [$r2 + 28]
    movi $r1, 0xf7
    swi $r1, [$r2 + 32]
    swi $r4, [$r2 + 36]
    lwi $r1, [$fp + 4]
    swi $r1, [$r2 + 40]
    movi $r1, 0
    swi $r1, [$r2 + 44]

    slli $r0, $r5, 4
    add $r0, $r7, $r0
    swi $r2, [$r0]
    addi $r1, $r2, 44
    swi $r1, [$r0 + 8]
    movi $r1, 0
    swi $r1, [$r0 + 12]
    load32 $r1, ((44 << 16) | (1 << 14) | 4)
    swi $r1, [$r0 + 4]
    dsb
    addi $r5, $r5, 1
    andi $r5, $r5, (RING_COUNT - 1)
    swi $r5, [$r6 + 8]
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
    addi $r0, $r0, -2
    beqz $r0, .Lg_mode2_pack

    add $r0, $r8, $r9
    andi $r0, $r0, 31
    slli $r0, $r0, 13
    load32 $r1, 0xe0200000
    add $r0, $r1, $r0
    j .Lg_send_f5

.Lg_mode2_pack:
    load32 $r3, STAGE_BUF
    slli $r0, $r9, 1
    add $r0, $r8, $r0
    andi $r0, $r0, 31
    slli $r0, $r0, 13
    load32 $r1, 0xe0200000
    add $r1, $r1, $r0
    movi $r2, 512
.Lg_m2_c0:
    lwi $r0, [$r1]
    swi.bi $r0, [$r3], 4
    lwi $r0, [$r1 + 4]
    swi.bi $r0, [$r3], 4
    addi $r1, $r1, 16
    addi $r2, $r2, -1
    bnez $r2, .Lg_m2_c0

    slli $r0, $r9, 1
    add $r0, $r8, $r0
    addi $r0, $r0, 1
    andi $r0, $r0, 31
    slli $r0, $r0, 13
    load32 $r1, 0xe0200000
    add $r1, $r1, $r0
    movi $r2, 512
.Lg_m2_c1:
    lwi $r0, [$r1]
    swi.bi $r0, [$r3], 4
    lwi $r0, [$r1 + 4]
    swi.bi $r0, [$r3], 4
    addi $r1, $r1, 16
    addi $r2, $r2, -1
    bnez $r2, .Lg_m2_c1
    dsb
    load32 $r0, STAGE_BUF

.Lg_send_f5:
    slli $r1, $r5, 6
    load32 $r2, HEADERS
    add $r2, $r2, $r1
    load32 $r1, (0x3800002c + PAYLOAD_BYTES)
    swi $r1, [$r2]
    movi $r1, 0
    swi $r1, [$r2 + 4]
    swi $r1, [$r2 + 8]
    swi $r1, [$r2 + 12]
    swi $r1, [$r2 + 16]
    swi $r1, [$r2 + 20]
    load32 $r1, (0x38000014 + PAYLOAD_BYTES)
    swi $r1, [$r2 + 24]
    movi $r1, 0xed
    swi $r1, [$r2 + 28]
    movi $r1, 0xf5
    swi $r1, [$r2 + 32]
    swi $r4, [$r2 + 36]
    lwi $r1, [$fp + 4]
    swi $r1, [$r2 + 40]
    movi $r1, 0
    swi $r1, [$r2 + 44]

    slli $r1, $r5, 4
    add $r1, $r7, $r1
    swi $r2, [$r1]
    swi $r0, [$r1 + 8]
    movi $r3, 0
    swi $r3, [$r1 + 12]
    load32 $r3, ((48 << 16) | (1 << 14) | PAYLOAD_BYTES)
    swi $r3, [$r1 + 4]
    addi $r4, $r4, 1
    swi $r4, [$fp + 40]
    dsb
    addi $r5, $r5, 1
    andi $r5, $r5, (RING_COUNT - 1)
    swi $r5, [$r6 + 8]
    jal gate_dma_wait
    swi $r4, [$fp + 44]

    addi $r9, $r9, 1
    slt $r0, $r9, $r10
    bnez $r0, .Lg_pkt_loop

    load32 $r0, 0x89020068
    lwi $r0, [$r0]
    lwi $r1, [$gp + GV_DRAIN_T0]
    sub $r1, $r0, $r1
    swi $r1, [$fp + 152]
    swi $r0, [$gp + GV_LAST_HB]
    lwi $r0, [$fp + 32]
    beqz $r0, gate_restart_icap
    beq $r4, $r0, gate_done
    j gate_restart_icap

gate_dma_wait:
    load32 $r2, 100000000
.Lg_wait_loop:
    lwi $r0, [$r6 + 12]
    beq $r0, $r5, .Lg_wait_ok
    lwi $r0, [$fp + 36]
    bnez $r0, gate_stopped_wait
    addi $r2, $r2, -1
    bnez $r2, .Lg_wait_loop
    movi $r0, 4
    j finish
.Lg_wait_ok:
    lwi $r0, [$r6 - 496]
    bnez $r0, gate_dma_error
    jr $lp

gate_dma_error:
    swi $r4, [$fp + 44]
    movi $r0, 3
    j finish

gate_stopped_wait:
    load32 $r2, 100000000
.Lg_sw_loop:
    lwi $r0, [$r6 + 12]
    beq $r0, $r5, .Lg_sw_ok
    addi $r2, $r2, -1
    bnez $r2, .Lg_sw_loop
    movi $r0, 4
    j finish
.Lg_sw_ok:
    swi $r4, [$fp + 44]
    movi $r0, 3
    j finish

gate_done:
    movi $r10, 2
    j gate_halt
gate_stopped:
    movi $r10, 3
gate_halt:
    load32 $r0, 0x80021090
    movi $r1, 0x4f0
    swi $r1, [$r0]
    movi $r1, 0
    swi $r1, [$fp + 108]
    dsb
    load32 $r2, 100000000
.Lg_halt_loop:
    lwi $r0, [$r6 + 12]
    beq $r0, $r5, .Lg_halt_ok
    addi $r2, $r2, -1
    bnez $r2, .Lg_halt_loop
    movi $r0, 4
    j finish
.Lg_halt_ok:
    swi $r4, [$fp + 44]
    addi $r0, $r10, 0
    j finish
    .size _start, .-_start

