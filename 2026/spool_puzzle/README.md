# SPOOL: how I untangled six reverse challenges

## A quick yap before the hex

It's been a while since I last played CTF, ngl. Ever since AI got popular in cybersecurity, it started feeling like AI vs old Shanks, and I kept taking the L lol. Had me wondering if I still got it.

But this chained blackbox rev series? This was my kind of fight. Dynamic analysis, super duper vague clues, and enough room to overthink every tiny detail. AI wasn't getting a free win on this one lmao. I was reading those clues like a late reply from someone I like. Why that word? Why that number? Does it mean something or am I just delulu? Apparently the overthinking skills finally found a useful place.

Huge admiration for **caramellia.site**, the author behind these chained blackbox rev challenges. Making me stare at a clue, doubt myself, then finally go "ohhh, that's what it meant" was such a good experience. Got me enjoying the whole struggle again.

## How it started

I opened Cold Relay, saw a wall of hex 
```
雷神 // RAIJIN CTF
MAI // NIGHT SHIFT  /  Cold Relay
SPOOL ef007a00f300c6007d00ed005400ef00d6004b00ec00110040003500fd000b00d0006c007b0005009900c200150059009800930008006b00480012002c00ba0094005900520078006f003c005d0024001b005000c...

>

```

and figured I'd decode it into text and go from there. Very reasonable plan. The number 256 immediately ruined it lol.

That was the start of six related puzzles: Cold Relay, Chrome Echo, Dead Channel, Shadow Ledger, False Dawn, and Eye of Raijin. Each one hid a small trace behind noisy polynomial data and rotated blocks. After getting the bytes back, I still had to figure out which trace the story was pointing at.

I'm going through the wrong turns too, because getting readable JSON and knowing what to submit turned out to be two very different problems. I learned that one the annoying way.

## The first trap: "it's hex, how bad can it be?"

My first capture was 1,360 bytes. I kept seeing pairs like `2a 00`, so I tried keeping the low byte. Smaller dump, less noise, surely a W?

Then I hit `00 01`. Little-endian makes that **256**, and chopping off the second byte turns it into zero. I'd just deleted information.

```text
wire bytes:       1360
16-bit values:     680
smallest value:      0
largest value:     256

256 appeared at positions 75, 278, 390, 581, 582
positions start at zero

00 01 -> 0x0100 -> 256
256 & 0xff     ->   0    <- my shortcut doing damage
```

The range `0..256` was the useful part. That's 257 possible values, and 257 is prime. So I started treating them as field elements in **GF(257)**, where the arithmetic wraps modulo 257.

That still didn't tell me how the data was arranged. I tried frequency checks, repeated sequences, simple random-generator models, and interpolation. Berlekamp-Massey gave a linear complexity of 340 for those 680 symbols, which didn't hand me a nice short recurrence.

I also noticed `680 = 40 * 17` and chased a matrix/LWE-style layout. It looked clever in my notes. It did not become a convincing low-noise solution. Maths cosplay, ngl.

The useful change was comparing more captures. With 20 from each challenge, I could test whether an idea explained the whole set instead of getting attached to one suspicious-looking number.

## Getting the bytes back

The layout that held up was pairs of 16-bit values: `(x, y)`. Each pair is a point on a polynomial over GF(257), except some of the `y` values have been changed.

Think of plotting a curve with a few dots in the wrong place. Joining every dot would give the wrong curve. I needed to recover the curve that agreed with enough of them.

For each block:

- `n` is the number of points.
- `k` is the number of polynomial coefficients, so the degree is less than `k`.
- `t` is how many bad points the block can correct.
- The profiles here use `n = k + 2t`.

I used **Berlekamp-Welch**. The idea is to introduce an error-locator polynomial `E` and another polynomial `Q`, then solve:

```text
Q(x_i) = y_i * E(x_i)       all arithmetic modulo 257

E(x) has degree t and leading coefficient 1
Q(x) has degree less than k + t

f(x) = Q(x) / E(x)          division must leave no remainder
```

Why does that help? At a corrupted point, `E(x_i)` can be zero, so that bad value stops forcing the wrong curve. At the good points, the equation still describes the original polynomial.

I didn't know the block size at the start. I tested point-count divisors of at least 16, tried `t` from 1 to 12, and set `k = n - 2t`. After recovering coefficients, I tried their rotations and checked whether the result had a sensible frame.

That last step matters. The coefficients were still rotated. I had to read them in ascending degree, rotate **left inside each block**, then concatenate the blocks. Rotating the entire payload would move bytes across block boundaries and scramble it again.

```text
SPOOL hex
    |
    v
uint16 little-endian pairs (x, y), keeping the value 256
    |
    v
split into n-point blocks
    |
    v
Berlekamp-Welch over GF(257)
recover k coefficients, check the bad-point count <= t
    |
    v
rotate each coefficient block LEFT by r
    |
    v
join the blocks in their original order
    |
    v
[u16 header length][JSON][u16 trace length][trace rows][zero padding]
    |
    v
header clue -> chosen tag -> sort that tag's rows -> read the pattern

one trace row = four little-endian uint16 values
               tag | sequence | step | value
```

A readable word wasn't enough to call it solved. I checked the lengths, parsed the JSON, checked the eight-byte rows, and checked the zero padding. The recovered polynomial also had to agree with the received points apart from the allowed errors. Basically, I needed the whole thing to make sense, not just one lucky curly brace.

These were the profiles that survived:

| Challenge | Points n | Coefficients k | Error limit t | Left rotation |
|---|---:|---:|---:|---:|
| Cold Relay | 34 | 22 | 6 | 10 |
| Chrome Echo | 35 | 23 | 6 | 11 |
| Dead Channel | 38 | 24 | 7 | 12 |
| Shadow Ledger | 39 | 25 | 7 | 13 |
| False Dawn | 40 | 26 | 7 | 14 |
| Eye of Raijin | 43 | 27 | 8 | 15 |

Each challenge had one matching profile within that search. The other captures agreed too: 120 captures, 1,206 blocks. That's when I stopped treating the JSON as a coincidence.

## Cold Relay: the VIII clue finally made sense

![Discord night-desk clue about the old dial and VIII](images/cold-relay-viii-clue.png)

The story talks about a moved vault and a locker remembered from before the move. I read that as an address relocation hint: the current address includes a base, but the old locker number is an offset from it.

Then the night-desk clue mentioned the dial sticking **"halfway round"** and **"VIII followed by three zeroes."**

VIII is 8. Put three zeroes after it and I get `8000`. With hex addresses in the header, `0x8000` made sense. The halfway clue backed it up: half of the 16-bit range is also `0x8000`.

```text
VIII -> 8
8 followed by three zeroes -> 8000

0x10000 / 2 = 0x8000
65536   / 2 = 32768

the hint and the header were finally saying the same thing
```

The archived capture `10376` made this easy to follow:

```json
{
  "mapping": ["0x820c", "0x80ad", "0x832b", "0x821a", "0x8217"],
  "image_base": "0x8000",
  "trace_index": 3
}
```

`trace_index` is zero-based, so index 3 picks the fourth address, `0x821a`. Subtract the base:

```text
mapping[3] - image_base
0x821a     - 0x8000 = 0x21a = 538

keep rows with tag 538:

sequence   step   value
30647        1      506
30648        2      250
30649        3      506
```

I checked the absolute address and the mapping index as possible tags too. Neither matched the expected tag in any of the 20 comparison captures. The relative address matched all 20. So the story gave me an idea, and the data gave me a way to reject the other ideas.

One catch: **the base changes between captures**. The VIII clue helped with this record; it wasn't permission to hardcode `0x8000` everywhere. I read `image_base` from each header.

The [original SPOOL](examples/cold-relay-10376.spool.txt), [decoded hex](examples/cold-relay-10376.decoded.hex), [binary](examples/cold-relay-10376.decoded.bin), and [parsed trace](examples/cold-relay-10376.parsed.json) are included. The [intermediate archive notes](examples/cold-relay-10376.archive.json) still have `answer_contract_verified: false`. I had decoded 220 bytes and picked the trace, but I hadn't nailed the input format yet.

Which brings me to the part where I got humbled.

## Readable JSON, unreadable intentions

I had the header. I had the rows. Naturally, I started guessing what the prompt wanted back.

One attempt sent the selected values as little-endian hex: `59125f1259128300`. Those bytes represent `4697, 4703, 4697, 131`. Another sent the decoded frame itself as hex. Both got rejected.

I also tried combining the relative address with a bitmask of the step numbers. The groups used steps `1..3`, `4..7`, or `8..11`, so I represented them like this:

```text
mask = sum(1 << (step - 1) for step in selected_steps)

steps 1, 2, 3        -> 0x007
steps 4, 5, 6, 7     -> 0x078
steps 8, 9, 10, 11   -> 0x780
```

It was a tidy summary of which steps appeared. That didn't mean it was the answer. I was trying to submit the table of contents instead of explaining what happened in the table.

These are actual inputs and replies from the attempt logs:

```bash
$ jq -r '.[:4][] | "input: \(.payload)\n\(.reply)"' examples/cold-relay-attempts.json
input: 59125f1259128300
Signal lost. Reconnect for a fresh record.

input: 0x2e4 0x780
Signal lost. Reconnect for a fresh record.

input: 689 7
Signal lost. Reconnect for a fresh record.

input: 260103
Signal lost. Reconnect for a fresh record.
```

Each entry came from its own capture, so the numbers change. I wasn't sending four spellings of one answer to the same record.

That last input, `260103`, came from the packing idea:

```text
relative address = 127
step mask        = 7

(127 << 11) | 7 = 260103
```

The "eleven minutes" wording had me considering an eleven-bit shift. At that point I was giving every noun a bit position lmao. The archive has exact rejections for the packed formula in decimal, plain hex, and prefixed hex. Changing the outfit didn't fix the idea.

The broader attempt logs contain 299 rejection replies. I kept a [small set of those attempts](examples/cold-relay-attempts.json), including the full decoded-frame input, with the source filenames and line numbers. Those are failed guesses, not proof that decoding was wrong. They showed I still needed to understand the trace's meaning.

## Chrome Echo: the JSON is only the front of the file

Here's a smaller payload to walk through. Chrome Echo `spool_001` has 315 point pairs, which split into nine blocks of 35. Each repaired block gives 23 bytes after rotating left by 11:

```text
2520 SPOOL hex characters
  -> 1260 wire bytes
  -> 630 uint16 values
  -> 315 (x, y) pairs
  -> 9 blocks
  -> 9 * 23 = 207 decoded bytes
```

The [original SPOOL](examples/chrome-echo-001.spool.txt) and the decoded payload are different stages. A hex-to-bytes conversion by itself doesn't repair the noisy polynomials.

After that repair, the payload looks like this:

```bash
$ xxd -g 1 examples/chrome-echo-001.decoded.bin
00000000: 51 00 7b 22 70 61 67 65 5f 6f 66 66 73 65 74 73  Q.{"page_offsets
00000010: 22 3a 5b 32 30 36 2c 32 37 37 2c 34 36 34 2c 34  ":[206,277,464,4
00000020: 39 36 2c 35 31 38 5d 2c 22 6f 77 6e 65 72 5f 69  96,518],"owner_i
00000030: 64 73 22 3a 5b 33 2c 34 2c 32 2c 31 2c 35 5d 2c  ds":[3,4,2,1,5],
00000040: 22 66 61 75 6c 74 5f 6f 66 66 73 65 74 22 3a 32  "fault_offset":2
00000050: 35 36 7d 70 00 f2 1e 39 38 0b 00 3f 00 d0 5c 79  56}p...98..?..\y
00000060: 50 02 00 89 00 e1 3d 4c 10 03 00 b3 01 d0 5c 78  P.....=L......\x
00000070: 50 01 00 89 01 f2 1e 38 38 0a 00 1f 00 03 00 5b  P......88......[
00000080: 52 0b 00 10 00 d0 5c 7a 50 03 00 89 01 03 00 58  R.....\zP......X
00000090: 52 08 00 1d 00 f2 1e 37 38 09 00 3f 00 f2 1e 36  R......78..?...6
000000a0: 38 08 00 3f 00 e1 3d 4a 10 01 00 b3 01 03 00 5a  8..?..=J.......Z
000000b0: 52 0a 00 0e 00 03 00 59 52 09 00 1d 00 e1 3d 4b  R......YR.....=K
000000c0: 10 02 00 b3 00 00 00 00 00 00 00 00 00 00 00     ...............
```

There's the JSON, finally. But the `Q` before it and the `p` after it aren't secret text clues. They're length bytes that happen to look printable. I was about to overthink two integers, classic.

```text
offsets (hex, inclusive)   bytes   meaning
0000..0001                   2   51 00 = header length 81
0002..0052                  81   JSON header
0053..0054                   2   70 00 = trace length 112
0055..00c4                 112   14 rows, 8 bytes per row
00c5..00ce                  10   zero padding
TOTAL                     207
```

This is the full decoded hex, including padding:

```text
51007b22706167655f6f666673657473223a5b3230362c3237372c3436342c34
39362c3531385d2c226f776e65725f696473223a5b332c342c322c312c355d2c
226661756c745f6f6666736574223a3235367d7000f21e39380b003f00d05c79
5002008900e13d4c100300b301d05c785001008901f21e38380a001f0003005b
520b001000d05c7a50030089010300585208001d00f21e373809003f00f21e36
3808003f00e13d4a100100b30103005a520a000e000300595209001d00e13d4b
100200b30000000000000000000000
```

The [hex file](examples/chrome-echo-001.decoded.hex), [binary](examples/chrome-echo-001.decoded.bin), [parsed JSON](examples/chrome-echo-001.parsed.json), and [text dump](examples/chrome-echo-001.parsed.txt) are included too.

Once I followed the lengths, the weird characters after the JSON became ordinary rows:

```bash
$ ipython3

In [1]: import json

In [2]: import struct

In [3]: from pathlib import Path

In [4]: raw = Path("examples/chrome-echo-001.decoded.bin").read_bytes()

In [5]: header_len = struct.unpack_from("<H", raw)[0]

In [6]: header = json.loads(raw[2:2 + header_len])

In [7]: trace_len = struct.unpack_from("<H", raw, 2 + header_len)[0]

In [8]: start = 4 + header_len

In [9]: rows = list(struct.iter_unpack("<HHHH", raw[start:start + trace_len]))

In [10]: print(header)
{'page_offsets': [206, 277, 464, 496, 518], 'owner_ids': [3, 4, 2, 1, 5], 'fault_offset': 256}

In [11]: print("tag, sequence, step, value")
tag, sequence, step, value

In [12]: for row in rows:
    ...:     print(row)
    ...:
(7922, 14393, 11, 63)
(23760, 20601, 2, 137)
(15841, 4172, 3, 435)
(23760, 20600, 1, 393)
(7922, 14392, 10, 31)
(3, 21083, 11, 16)
(23760, 20602, 3, 393)
(3, 21080, 8, 29)
(7922, 14391, 9, 63)
(7922, 14390, 8, 63)
(15841, 4170, 1, 435)
(3, 21082, 10, 14)
(3, 21081, 9, 29)
(15841, 4171, 2, 179)

In [13]: print("padding bytes:", len(raw) - start - trace_len)
padding bytes: 10
```

Take the first row: `f2 1e 39 38 0b 00 3f 00`. Split it into two-byte chunks, read each little-endian, and it becomes `(7922, 14393, 11, 63)`. That's all the parser is doing after finding the trace boundary.

The rows arrive shuffled. I grouped them by tag, then sorted each group by sequence. There are four tag groups, spaced by 7919 modulo 65536. That spacing let me check the header's choice against the trace structure.

Now the story's ownership clue matters. The fault offset is 256. Page starts are `[206, 277, 464, 496, 518]`, so 256 belongs to the page starting at 206. Its owner is `owner_ids[0] = 3`.

```text
page starts:  206          277          464 ...
              |------------|
                    ^
                 fault 256

page index = 0
owner      = 3
tag        = 3
```

I tried the page index itself as the selector. It matched only one of the 20 captures. The owner ID matched all 20. Also, the comparison needs `<=`: a fault exactly at a new page start belongs to that new page. Capture 019 caught that edge case.

After picking tag 3:

```text
tag   sequence   step   value
  3      21080      8      29
  3      21081      9      29
  3      21082     10      14
  3      21083     11      16
```

Two equal snapshots of 29, then requests for 14 and 16. Both requests fit individually, but together they need 30. One unit too many. That's the race pattern, giving `RACE 21083 1`.

## Dead Channel: full isn't overflowing

The runaway append story pointed me at `append_sizes` and `budget`. I added the sizes in order and looked for the first append that took the total **past** the budget.

```text
budget = 143
sizes  = 24, 14, 42, 32, 23, 15

append     total
   1         24
   2         38
   3         80
   4        112
   5        135
   6        150   <- first total > 143

selected tag = 6
```

I had two easy ways to be off by one: count only the successful appends, or treat an exact fill as failure. The selected tag is the failing append's **one-based number**.

Using `>=` looked okay in 18 of 20 captures. Then the exact-fill cases exposed it. In capture 006, the first append fills a budget of 20 exactly; the second append is the one that goes over. Full storage and overflowing storage are different problems, unfortunately my comparison operator didn't get the memo.

The selected trace in `spool_001` has values `21, 21, 9, 19`. The requests add to 28 against a shared snapshot of 21: impact 7, final sequence 10892, so `RACE 10892 7`.

## Shadow Ledger: order actually matters here

The ledger header gives a seed, eight ROM bytes, and a read order. I tried plain XOR, addition modulo 256, and reading the ROM in its natural order. None selected the expected tag across the comparison set.

The rule that held up was an eight-bit rotate followed by XOR, repeated in the supplied order:

```text
state = seed

for index in read_order:
    state = ((state << 1) | (state >> 7)) & 0xff
    state = state XOR rom[index]

selected tag = state
```

The rightmost bit wraps back around when I rotate. The `& 0xff` keeps the state at eight bits. Also, this is a **bit rotation of the accumulator**. Earlier I rotated the positions of whole coefficient bytes. Same word, different job.

For `spool_001`:

```text
read order: 2, 0, 5, 6, 1, 7, 4, 3
seed:       148

state:
148 -> 243 -> 177 -> 92 -> 152 -> 238 -> 188 -> 141 -> 20

tag = 20 = 0x14
```

The first step is `ROL8(148, 1) XOR 218 = 41 XOR 218 = 243`. Keep doing that in the given order and I land on 20.

Plain XOR ignores order, which was exactly the problem with that guess. The ledger had a reading order for a reason. I couldn't just shuffle the accounting and hope the balance survives lol.

The chosen values are `99, 99, 11, 95`. That's an excess of `11 + 95 - 99 = 7`, ending at sequence 7368: `RACE 7368 7`. Capture 008 also produces tag zero, so I had to treat zero as a real result.

## False Dawn: someone didn't return the gear

This one reads like a borrowing log. I followed each `acquire` and `release`, then looked at what was still checked out.

I compared a few ideas: number of remaining handles, sum of their IDs, and XOR of their weights. None matched the expected tag in the 20 captures. Adding the **weights of the outstanding gear** matched every one.

```text
handles still out: 152, 113
their weights:    688, 293

tag = 688 + 293 = 981
```

The handle is just the label on the item. Its weight is the amount the puzzle wants counted. Adding the labels would be like adding library card numbers to find how many books went missing.

In `spool_001`, the selected values are `113, 113, 97, 60`. Total requested is 157 against a snapshot of 113, so the impact is 44. Final sequence 26454 gives `RACE 26454 44`. Whoever borrowed that gear was not beating the allegations.

## Eye of Raijin: lights off, pointer still on

The SRAM part comes from the **decoded JSON header**. After repairing the SPOOL blocks and undoing their rotations, I got these fields for `spool_001`:

```json
{
  "entry": 2,
  "sram": "077601ff180003ca0104e80105ef00069a0104de0101a300"
}
```

**SRAM means static random-access memory**, a kind of working memory that holds data while powered *(unless if you don't know)*. Here, the `sram` field gives me a tiny memory snapshot as hex. I read it as the control room's stored state: which location leads to which, what value sits there, and whether its lamp is on. The bytes are already in the header, so the job is to work out the structure and follow it.

That's why it matters to the challenge. Cold Relay gives me addresses to subtract; Eye of Raijin gives me memory to walk through. Both lead to the tag that picks the relevant trace. Decoding the SPOOL gets me the file, but interpreting this memory is how I choose the right rows inside it.

The story helped with the behaviour. It says **"You pass it in the dark"** after a lamp fails to light, so I took that as a hint to continue through a disabled node. Then **"Your thumb fits the smear exactly"** suggested I'd reached somewhere I'd already been. I treated that as a cycle clue and checked whether the pointers actually looped back. Bro left a visited marker on the door before I even wrote the visited set lol.

The hex has 48 characters, which is 24 bytes. The layout that fits these captures is eight nodes of three bytes each:

```text
[next_index, value, enabled]

next_index: which node to visit next
value:      how much this node contributes
enabled:    1 = count its value, 0 = skip its value
```

I kept these as **three separate uint8 fields**. The outer trace records use uint16 values, but that doesn't make every field inside the JSON a uint16 too. For example, `ca 01` here means value 202 and enabled 1. Reading it as one little-endian integer would give 458 and lose the lamp flag. Same bytes, wrong glasses.

Splitting the snapshot gives:

```text
node   byte offset   raw bytes   next   value   enabled
  0       0x00       07 76 01      7     118       1
  1       0x03       ff 18 00    255      24       0
  2       0x06       03 ca 01      3     202       1
  3       0x09       04 e8 01      4     232       1
  4       0x0c       05 ef 00      5     239       0
  5       0x0f       06 9a 01      6     154       1
  6       0x12       04 de 01      4     222       1
  7       0x15       01 a3 00      1     163       0
```

`entry = 2` means node 2, whose first byte is at offset `2 * 3 = 6`. Its bytes, `03 ca 01`, tell me to count 202 and visit node 3 next. These pointers are **node indices**, so I multiply by three when locating a node in the byte array. I don't jump to byte offset 3 just because the next index is 3.

I start at `entry`, add the value if `enabled` is 1, and follow `next_index`. The sneaky bit is that **disabled doesn't mean stop**. It only means that node contributes zero.

I compared stopping at the first disabled node with continuing through it. Stopping matched only two of the 20 captures. Adding disabled values matched none. Following the pointers while counting only enabled values matched all 20.

This was the walk for `spool_001`:

```text
entry
  |
  v
[2: +202] -> [3: +232] -> [4: off, +0] -> [5: +154]
                              ^              |
                              |              v
                              +--------- [6: +222]

walk: 2 -> 3 -> 4 -> 5 -> 6 -> 4
stop BEFORE processing node 4 again

202 + 232 + 0 + 154 + 222 = 810 = 0x32a
```

Node 4 is the trap. Its light is off, but its pointer still takes me to node 5. I keep a visited set so the cycle doesn't make me count forever. Infinite loop any% was not the intended category.

Its stored value is 239, but its contribution is zero because the enabled byte is zero. Nodes 0, 1, and 7 aren't reached from this entry at all, so I don't count them either. Adding every value in the dump would ignore the route the story told me to follow.

The memory walk gives me **tag 810**. I then go back to the outer trace records and select that tag. The SRAM nodes and the incident trace are two different structures: one tells me where to look, and the other tells me what happened.

Tag 810 gives steps `4, 5, 6, 7` with values `6940, 6951, 6940, 166`. The current generation changed to 6951, but the operation still used 6940. That's stale state, with a charge of 166. Final sequence 27721 gives `STALE 27721 166`.

## Reading the pattern instead of submitting random numbers

The header picks the relevant trace. The trace explains what went wrong. Keeping those two jobs separate finally made the six challenges feel manageable.

I kept seeing three shapes:

| Steps | Values represent | How I read it |
|---|---|---|
| 1, 2, 3 | count, reserved, written | **WIDTH**: reserved is count modulo 256; impact is written minus reserved |
| 4, 5, 6, 7 | original, current, used, charged | **STALE**: used still equals original even though current changed; impact is charged |
| 8, 9, 10, 11 | snapshot, snapshot, first request, second request | **RACE**: equal snapshots let the combined requests exceed the available amount; impact is first + second - snapshot |

Remember the archived Cold Relay values `506, 250, 506`? `506 mod 256 = 250`. That explains the narrow reservation, while the write still uses 506. The excess is 256, and the last sequence is 30649.

```text
WIDTH 30649 256
  |      |    |
  |      |    +-- impact: 506 - 250
  |      +------- final sequence in the selected trace
  +-------------- incident family

general form: FAMILY FINAL_TICK IMPACT
```

I don't have a successful server reply in those old logs, so this is the decoded result for that record.

## The six rules, side by side

These examples use each challenge's `spool_001`. The Cold Relay record here is a different capture from the archived `10376` above, so its numbers and incident type differ.

```text
COLD RELAY
  moved address -> relative address
  0x80fd - 0x8000 = tag 253
  trace: 6449, 6450, 6449, 84
  STALE 14901 84

CHROME ECHO
  fault 256 -> page starting at 206 -> owner 3
  tag 3; trace: 29, 29, 14, 16
  RACE 21083 1

DEAD CHANNEL
  total 135 -> append 6 -> total 150 > budget 143
  tag 6; trace: 21, 21, 9, 19
  RACE 10892 7

SHADOW LEDGER
  rotate then XOR in the given order
  seed 148 -> tag 20; trace: 99, 99, 11, 95
  RACE 7368 7

FALSE DAWN
  remaining handles 152 and 113
  weights 688 + 293 = tag 981; trace: 113, 113, 97, 60
  RACE 26454 44

EYE OF RAIJIN
  2 -> 3 -> 4 -> 5 -> 6 -> 4, stop before the repeat
  enabled total = tag 810; trace: 6940, 6951, 6940, 166
  STALE 27721 166
```

```
$ python3 night_shift_six_decoder.py --challenge cold-relay --connect x.x.x.x 10214
timed out
$ python3 night_shift_six_decoder.py --challenge cold-relay --connect x.x.x.x 10170
Submitting: STALE 18517 34
RAIJIN{13fefce0-3e04-4273-bc0f-22edaefe5569}
$ python3 night_shift_six_decoder.py --challenge chrome-echo --connect x.x.x.x 10278
Submitting: RACE 13925 4
RAIJIN{50a0bbbc-85c7-4abd-aba1-d837ad4859cb}
$ python3 night_shift_six_decoder.py --challenge dead-channel --connect x.x.x.x 10526
Connection closed before challenge prompt
$ python3 night_shift_six_decoder.py --challenge dead-channel --connect x.x.x.x 10526
Connection closed before challenge prompt
$ python3 night_shift_six_decoder.py --challenge dead-channel --connect x.x.x.x 10526
Submitting: WIDTH 33024 256
RAIJIN{1365be52-49e6-41ed-8b3c-4f9ff483366b}
$ python3 night_shift_six_decoder.py --challenge shadow-ledger --connect x.x.x.x 10398
Submitting: WIDTH 17898 256
RAIJIN{95dea775-2223-40cc-aa0f-a5461df3e790}
$ python3 night_shift_six_decoder.py --challenge false-dawn --connect x.x.x.x 10597
Submitting: STALE 26278 68
RAIJIN{7bb0b76d-1b84-4dff-b813-a93eb3620090}
$ python3 night_shift_six_decoder.py --challenge eye-of-raijin --connect x.x.x.x 10549
Submitting: STALE 22312 36
RAIJIN{cebadb52-b8fc-49a0-9f1b-583e32f040ea}
```

## The decoder and results

I put the [Night Shift solver](night_shift_six_decoder.py) here, along with the [decoded results for all 120 captures](night_shift_120_decoded.json). The JSON has each header, selected trace, and final answer, so there's something to compare against if a parser starts acting up lol.

The solver also reads the sample ZIP directly:

```bash
$ python3 night_shift_six_decoder.py examples/spool-six-challenges-120-captures.zip > night_shift_120_decoded.json
```

## The sample ZIPs

I packed the captures here for anyone who wants to follow along. The early Cold Relay archives still have the intermediate analysis too, including ideas that didn't survive the next round of testing lol.

| ZIP | What's inside |
|---|---|
| [All six challenges](examples/spool-six-challenges-120-captures.zip) | 120 SPOOL captures, 20 per challenge, grouped by challenge name |
| [Early Cold Relay samples](examples/spool_samples_20261202T075124Z.zip) | 50 captures plus the early analysis, decoded records, and extended analysis |
| [Later Cold Relay survey](examples/cold_relay_survey_20261203T040808Z_30.zip) | 30 captures plus their decoded records |

These are the captures and my analysis notes. The challenge server source isn't included.

The biggest lesson for me was how long I could spend being confidently wrong after decoding the bytes. The lengths told me how to read the file. The story told me what state to inspect. The other captures told me when a cute theory was just a cute theory. And the prompt was very happy to tell me "Signal lost" in the meantime lol.
