# crypto-lab-multivariate

## What It Is

A hands-on demonstration of multivariate cryptography, the post-quantum family whose security rests on the hardness of solving systems of multivariate quadratic equations (the MQ problem) over a finite field. The lab runs a real, working Unbalanced Oil-and-Vinegar (UOV) signature scheme over GF(256) entirely in the browser: it generates a keypair, signs a message by inverting a trapdoored central map, and verifies the result. The trapdoor is made visible — fixing the "vinegar" variables turns a hard nonlinear system into an easy linear one, which is exactly how the signer cheats. The demo then walks through how Rainbow, the layered version of this scheme and a NIST Round 3 finalist, was broken on a laptop in 2022, illustrating why NIST ultimately chose less-structured lattice assumptions for its primary standards.

In the **Challenge** at the end of the page, students write the Kipnis–Shamir attack themselves in Python: from the public key alone, their program forges a signature on a balanced toy key, and the same program then fails on an unbalanced key. The page measures how often each works.

## When to Use It

- **Teaching the MQ trapdoor** — show concretely how Oil-and-Vinegar separates a public hard problem from a private easy one.
- **Explaining why lattices won standardisation** — multivariate schemes keep falling to structural attacks; this is the clearest worked example.
- **Illustrating short-signature tradeoffs** — multivariate gives the smallest signatures of any PQC family at the cost of enormous public keys.
- **Demonstrating signature binding** — flip one byte of the signature, or change the message, and watch verification fail.
- **Do NOT use this code for real signatures** — it uses tiny teaching parameters and is not constant-time or production-secure.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-multivariate](https://systemslibrarian.github.io/crypto-lab-multivariate/)**

Pick the number of vinegar and oil variables, generate a keypair, and sign a message. The signing panel shows the random vinegar guess, the solved oil values, and the resulting signature, plus how many guesses were needed before a solvable linear system appeared. Three verification cards let you confirm a valid signature, invert every bit in one signature byte, and edit the message — the last two are rejected, showing the signature is bound to both the key and the message. The anatomy panel animates the quadratic → linear collapse and captions it with numbers counted off the live run: how many V×V and V×O coefficients this polynomial actually has, the single constant its vinegar×vinegar terms collapsed to, the solved row of A, and — the trapdoor claim itself — the measured count of the O×O block in the secret map (zero) against the same block in the public map (not zero, because the secret linear transform refills it).

**Break it yourself** runs a real attack rather than describing one. It generates a fresh *balanced* keypair (v = o), hands a Kipnis–Shamir key recovery **only the public key**, and the attack recovers the hidden oil subspace from the eigenspaces of Bₐ⁻¹Bᵇ, checks the candidate against the public map, and forges a signature that the lab's own verifier accepts. The identical code then runs against unbalanced parameters with the *same oil count and two extra vinegar variables*, where it measurably fails — so the claim that v > o is what defeats *this Kipnis–Shamir attack at toy scale* is a result on the page rather than a sentence. This result is not a security test of NIST-scale UOV or MAYO parameters. Toy scale is stated in the exhibit: v = o = 3 or 4 over GF(256) compared with the Round-3 candidate uov-Ip at (v, o) = (74, 45). The 119 field elements and 16-byte salt form a 135-byte candidate signature. The teaching signer returns only the unsalted algebraic solution.

**A layered map with the hiding maps left out** needs no recovery at all. It generates one layered ("Rainbow-type") central map over GF(256) and publishes it twice: once wrapped in secret input and output maps, and once with only a coordinate reordering whose seed is in the public key. One forger, a function whose only input is a public key, is run on both. On the first it finds nothing the verifier accepts. On the second it undoes the public reordering, reads the layers off the key, solves them in order with the routine the signer uses, and the lab's verifier accepts the result. The exhibit is a labelled **model** of the forgery on Origami, a first-round NGCC signature candidate whose specification omits those maps; see [Hiding-maps exhibit: sources, versions and scope](#hiding-maps-exhibit-sources-versions-and-scope).

Below the playground, a five-step walkthrough explains the Beullens attacks on Rainbow — the intersection and rectangular MinRank attacks of Eurocrypt 2021, then the simple attack of Crypto 2022 that finished it — a lineage of Oil-and-Vinegar schemes, and a table comparing signature sizes across the lattice, hash, and multivariate families.

## Challenge: Forge a Signature From the Public Key

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-multivariate/#challenge) lets
students write and run Python in the page. It is an advanced exercise in two parts. Both use
`def forge(oracle) -> bytes:`.

| Exercise | The key | What the program receives | What it must return |
| --- | --- | --- | --- |
| Balanced | v = o = 6, n = 12 over GF(256) | the public map P, a message and its target (the message hash) | 12 bytes s with P(s) = target |
| Unbalanced (the fixed version) | v = 8, o = 6, n = 14 | the same | 14 bytes s with P(s) = target |

Every game makes a new key with the lab's own `keygen()` and a new message, `forge me` and eight
random hex digits. The program may call `oracle.info()` up to 8 times; there is no signing
oracle. A game is won when the lab's own `verify()` accepts the signature on that game's message
with that game's public key. The page counts wins over 10 to 20 fresh games and shows the success
rate with a 95% interval. An exception, a wrong return type or length, or a timeout stops the run
as an error and is never counted as a win.

The starters carry helpers for GF(256) and for matrices (products, inverses, kernels, ranks and
eigenvalues) and return zero bytes, which the verifier rejects, so they win no game. The worked
program builds M = A⁻¹·C from two random mixes of the polar forms, takes one oil vector from an
eigenspace of M (the line where every public polynomial is 0), turns it into six with the maps M,
and then signs with one 6 × 6 linear system. Predicted and measured: it wins every balanced game,
and it wins no unbalanced game, because there M no longer keeps the oil space. The same program
with M taken from one polar form instead of A⁻¹·C (the control) finds no oil vector and wins no
game. A program that guesses wins a game with probability 2⁻⁴⁸. The result is about these toy keys,
not about real UOV parameters.

The keys have six oil variables, more than the three or four of the "Break it yourself" exhibit.
With only four public equations, a general solver that never looks for the oil space also signs:
fix all but four variables, try all 2¹⁶ values of two of them, and remove the three quadratic
terms of the last two with one combination of the four equations. Tried in this page at o = 4,
such a program won 7 of 10 balanced and 8 of 10 unbalanced games. With six equations the same
search needs 2³² steps, far beyond the 4-second limit, so a win here comes from the oil space.

The rules of the game are in `src/challenge/uov-forgery.ts`. Python runs in the browser with
Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `multivariate-python-kit.zip`, which plays the same games on
your own computer. It needs Python 3.10 or newer and nothing else. Its source is in
[`python/`](python/), with its own [README](python/README.md).

## What Can Go Wrong

- **MAYO research update — 16 November 2026.** [Li and Tao, *Extending the Schur–Macaulay Framework for UOV Attacks via Truncated Polynomial Algebras*, ePrint 2026/2444](https://eprint.iacr.org/2026/2444), revised 16 November 2026, reports lower attack-cost estimates for selected additional Round-3 MAYO parameter sets. This is a **preprint; conditional extrapolation** based on conjectural Hilbert-series and structured-rank predictions, not demonstrated production-key recovery. It does not establish the security of historical Round-2 sets or tiny teaching keys. The demo does not execute this attack. See [research note below How Rainbow Fell](https://systemslibrarian.github.io/crypto-lab-multivariate/#mayo-schur-update).

- **UOV structural-attack estimates — 14 November 2026.** [Li and Tao, *Attacking UOV-based Signatures over divided power algebras*, ePrint 2026/2272](https://eprint.iacr.org/2026/2272), revised 14 November 2026, is a **preprint; conditional extrapolation**. Its estimates for selected Round-3 UOV parameters depend on conjectural Hilbert-series predictions supported by small-instance experiments, not demonstrated production-key recovery. Its parameters differ from this lab’s uov-Ip comparison row, which moved to the Round-3 parameter set on 2026-11-18; the word “older” was dropped from the panel copy rather than replaced with a claim that the sets now coincide, which would need the paper read. The estimates must not be transferred to that row or to tiny teaching keys either way. This lab does not execute the divided-power wedge attack. The visible note is below **How Rainbow Fell** ([direct link](https://systemslibrarian.github.io/crypto-lab-multivariate/#uov-research-note)). The executable attack remains the balanced Kipnis–Shamir example.

- **Balanced parameters (v = o)** — the original 1997 Oil-and-Vinegar scheme used equal oil and vinegar counts and was broken by Kipnis and Shamir within a year; the "unbalanced" v > o variant exists to defeat that attack. The **Break it yourself** exhibit runs that break live at toy scale, and runs it again against unbalanced parameters to watch it fail.
- **Extra structure invites attacks** — Rainbow's second Oil-and-Vinegar layer shrank signatures but created the algebraic relationships Beullens exploited to recover the oil subspace.
- **Underestimating the public key** — multivariate public keys run to hundreds of kilobytes, which can be prohibitive for constrained protocols even though signatures are tiny.
- **Leaving the hiding maps out** — a layered central map is easy to invert by design, and the secret maps around it are the only thing that keeps that inversion to the signer. Origami, a first-round candidate in China's NGCC competition, composed its layered map with a public permutation and no secret maps; [Louiso, Guo, Li, Pébereau, Tao and Ding, ePrint 2026/2390](https://eprint.iacr.org/2026/2390) (October 2026) forge signatures from the public key alone at about the cost of one verification. The **hiding maps** exhibit runs the same structural situation on a toy and is labelled as a model. As of November 2026, NGCC is in its first round; the ICCS proposal pages list Round 1 candidates only (checked 18 November 2026). The designers acknowledged the forgery on 24 September 2026 and promised an updated algorithm, so this describes the round-one submission only.
- **Reusing a weak central map** — the security depends entirely on the secret structure being hidden by the affine transforms; a leaked or structured transform exposes the trapdoor.
- **Treating "NP-hard in general" as "hard for this instance"** — MQ is NP-hard in the worst case, but the structured instances used in cryptography have repeatedly proven easier than hoped. [Merz and Ran, ePrint 2026/2181 (September 26, 2026)](https://eprint.iacr.org/2026/2181) present a different structural attack with complexity estimates for round-2 UOV-family parameter sets, including four alternate MAYO sets estimated below their claimed security. It is a preprint analysis, not this lab's demonstrated Kipnis–Shamir recovery and not a blanket break of round-3 candidates.

## Real-World Usage

- **NIST PQC standardisation** — Rainbow reached the Round 3 finals before the 2022 break removed it from contention; NIST standardised lattice and hash schemes instead.
- **NIST additional-signatures on-ramp** — UOV and the modern MAYO variant were submitted to NIST's call for additional post-quantum signatures, keeping the family in active research. Both [advanced to Round 3](https://csrc.nist.gov/News/2026/nist-advances-9-candidates-to-the-3rd-round-of-pqc) on 14 May 2026; NIST IR 8610 gives the rationale, and the round-3 candidates also include the multivariate QR-UOV and SNOVA.
- **Smallest-signature niche** — multivariate schemes remain of interest where signature size dominates and large public keys are acceptable, such as certain constrained verification settings.
- **Cryptanalysis research** — the Oil-and-Vinegar family is a standard teaching and research target for understanding structural attacks like MinRank.
- **Historical lesson** — the repeated breaks of multivariate trapdoors are routinely cited as motivation for preferring lattice-based assumptions.

**Standards reviewed 15 November 2026:** round status taken from NIST IR 8610 (May 2026), which closed round 2 on 14 May 2026 and selected nine third-round candidates — FAEST, HAWK, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign and UOV. HAWK has since been withdrawn (see Related Demos). The size figures on this page keep their Round-2 labels because they are Round-2 values: the UOV round-3 submission (version 3.0, August 2026) moves uov-Ip to (119, 45) with a 321,300 B expanded public key and a 135 B signature, and the MAYO round-3 submission retunes MAYO1 to 1,456 B and 464 B.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-multivariate
cd crypto-lab-multivariate
npm install
npm run dev
```

## Related Demos

- [crypto-lab-mayo-seal](https://systemslibrarian.github.io/crypto-lab-mayo-seal/) — MAYO over GF(16): an Oil-and-Vinegar scheme whose public key is computed from a secret oil space, the dependence the hiding-maps exhibit shows a layered map without.
- [crypto-lab-dilithium-seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/) — ML-DSA lattice signatures, the family NIST chose over multivariate.
- [crypto-lab-falcon-seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/) — Falcon/FN-DSA NTRU lattice signatures with compact output.
- [crypto-lab-sphincs-ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/) — SLH-DSA hash-based signatures, a conservative PQ alternative.
- [crypto-lab-mpcith-sign](https://systemslibrarian.github.io/crypto-lab-mpcith-sign/) — MPC-in-the-Head signatures, another non-lattice PQ approach.
- [crypto-lab-hawk](https://systemslibrarian.github.io/crypto-lab-hawk/) — HAWK lattice signatures with Gaussian sampling; [NIST lists it as withdrawn](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures) after a key-recovery attack, and [its own submission team](https://hawk-sign.info/) dates the withdrawal 29 July 2026 and states that Hawk "is insecure and should not be used".

## Tech

Vite + TypeScript, zero runtime dependencies. `src/gf256.ts` implements GF(2^8) arithmetic with the AES reduction polynomial; `src/uov.ts` is a complete UOV keygen / sign / verify; `src/layered.ts` is the toy layered map behind the hiding-maps exhibit, with its two ways of publishing a key and a forger that takes only a public key; `src/ui.ts` is the interactive playground. Key material and vinegar guesses are drawn from `crypto.getRandomValues` (WebCrypto CSPRNG); the RNG is injectable (`setRngByte`) so the test suite can pin deterministic vectors. The message-to-target map is a disclosed, non-cryptographic FNV-1a digest (called out both in the code and in the UI), used only to produce an `o`-byte target while keeping the demo offline and synchronous — real UOV hashes with a standard collision-resistant function.

```bash
npm run build    # type-check + production build to dist/
npm test         # the Python kit tests, then the unit tests (vitest): GF(256) KATs, UOV round-trip / forgery-rejection, layered-map forgery, the Challenge
npm run test:a11y  # every Playwright spec: the axe-core WCAG A/AA gate, the claims and the Challenge
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

## Tests

`npm test` runs the Python kit tests and then the vitest suite (Playwright e2e specs are excluded):

- **`src/gf256.test.ts`** — GF(2^8) known-answer tests against FIPS-197 reference products (`{57}·{83} = {c1}`, etc.), plus field axioms: commutativity, associativity, distributivity, `a·inv(a) = 1` for every nonzero element.
- **`src/uov.test.ts`** — verifies the trapdoor structure (zero oil×oil block), that `S·Sinv = I`, that the public map really is `F∘S`, sign/verify round-trips across parameter sets, and that verification **rejects** a flipped signature byte, an edited message, an all-zero forgery, and a signature from a different key.

- **`src/layered.test.ts`** — the layered-map toy, checked in both directions: every forgery tried from an exposed public key is accepted by the verifier (60 keys across two shapes) while a changed byte and a different message are rejected; the identical forger gets nothing accepted on 60 keys published with hiding maps, where the honest signer still signs; one central map published both ways gives the two outcomes side by side; the map read off an exposed key equals the secret central map coefficient for coefficient; a singular layer restarts from the first layer. The forger is handed a JSON copy of the public key, so it cannot reach the secret half.
- **`e2e/hiding-maps.spec.ts`** (Playwright) — the same two outcomes on the page at both layer shapes, the model label, the dated status line, each quoted real-case figure, and in-copy link ink under a light system preference.
- **`src/challenge/uov-forgery.test.ts`** — the Challenge: a fixture computed by a separate Python script (with two FIPS 197 products and three FNV-1a values from the FNV draft) reproduced by the lab's own functions; the lab's Kipnis–Shamir attack wins fresh balanced games and loses unbalanced ones; every key and message is new; each part of the rule (all equations, this message, this key) on its own; the words a student reads; wrong types, lengths and call limits.
- **`e2e/challenge.spec.ts`** (Playwright) — the Challenge panel in the page with real Python: the worked attack wins every balanced game, the starter and the control win none, the same attack wins no unbalanced game, misuse is an error, and the finished panel passes axe at three widths.
- **`e2e/system-preference.spec.ts`** (Playwright) — the page is dark-only, so the visitor's system preference must change nothing: every visible link computes to the same colour under a light system as under a dark one, the root's used colour scheme is `dark`, and the gate's arithmetic contrast walk finds nothing under a light system. The WCAG gate itself emulates a dark system only.

## Build & Verify

```bash
npm test                          # the Python kit tests, then the unit tests
npm run build                     # type check and production build
npm run test:a11y                 # browser and accessibility tests on that build
npm run test:challenge-mutations  # proves that the Challenge tests notice a broken rule
```

- **84 unit tests**, 8 of them for the Challenge.
- **17 tests for the Python kit**, which has its own separate Python version of the key
  generator, the message hash and the verifier.
- **30 browser tests**, 14 of them for the Challenge. They run real Python in the page, and the
  accessibility gate scans the panel after a finished run and after an error.
- **28 deliberate mistakes** in the rules of the Challenge, applied one at a time. Each one
  changes the production build and makes a named test fail. The measured hashes are in
  `mutation-evidence-challenge.json`.

`python/fixtures/multivariate-forgery.json` holds the key, signatures and targets that the page and
the kit must both judge in the same way. A separate Python script computed them, not this lab's code.

## Hiding-Maps Exhibit: Sources, Versions and Scope

**What runs is a model.** `src/layered.ts` is a toy written for this lab: a random layered Oil-and-Vinegar map over GF(256) with 12 or 25 variables. It is not Origami. It does not use Origami's field (F16), zones, hidden local algebras, key compression or code, and it reproduces none of Origami's known-answer tests. It shares one structural fact with the real case: the layered map is published in coordinates anyone can compute. The four-layer shape (12 vinegar; 4, 4, 4, 1 oil) is the paper's reading of Origami-128 as a Rainbow-type map, (96; 32, 32, 32, 8), at one-eighth scale (attack paper §8); the field and everything else remain this lab's. Every count and verdict in the exhibit's two cards is measured in the browser on that toy.

**The "not forged" card is not a security claim.** It shows that this forger needs the layer order handed to it. Rainbow had both secret maps and was broken anyway (see *How Rainbow Fell* on the page). The attack paper says restoring the maps to Origami would give "a sparse Rainbow-type construction" still to be assessed against the known Rainbow attacks, and that its authors "do not claim an attack on a hypothetical version with both secret maps" (§8).

**Version targeted.** The round-one Origami submission to the NGCC public-key call, candidate sign-18, Xidian University, specification dated 26 June 2026. The round-one package is `Origami.zip`, SHA-256 `e34f18832e968681dd0c51ce0d4b29d80e01ad29daa83dfb805718b76fdffa80`, as printed in the attack paper (reference [1]) and on the ngcc.dev report page. This lab did not download or open that package. The specification was read from the public mirror `Tongsuo-Project/NGCC-candidates` at commit `1a42dbcc15a086957c5f982a652834449401fa32`, file `sign-18/Algorithm specifications/Origami Algorithm specifications.pdf` (SHA-256 `436569f46829f076141ec52a118b80d5eb8f0a99acbeb627d49e02fa9680e6b3`). **Revision:** the paper records that the designers acknowledged the forgery on the ICCS forum on 24 September 2026 and promised an updated algorithm (§1). No revised specification is described here.

**Status, date-stamped.** As of November 2026, NGCC is in its first round; the ICCS proposal pages list Round 1 candidates only (checked 18 November 2026). Nothing in round one is standardized or deployed.

| Statement on the page | Source |
|---|---|
| Origami composes its central map only with a permutation that is "public because it is derived from the public expansion seed" | Origami specification §2.5.6 |
| "The current construction does not instantiate external input/output linear hiding maps Tin and Tout" | Origami specification §4 (at eq. 77) |
| The stated aim: signing structure kept in the secret key, "a flattened and externally mixed" map published | Origami specification, abstract |
| Origami-128: 128-bit classical and 64-bit quantum security targets; (N, M) = (200, 104) over F16 | Origami specification §3.2, Table 2 |
| The public key "gives an equivalent secret key, allowing signature forgery at about the cost of one verification (about 0.01 s at Origami-128)" | Attack paper, abstract |
| Rebuild the map as the verifier does, undo the public permutation, solve the zones in order | Attack paper §4, Lemma 1 and Algorithm 1 |
| "each main zone is a 32 × 40 solve and the tail an 8 × 8 solve" | Attack paper §4 (cost), Table 1 |
| 300 of 300 forgeries accepted at Origami-128, three negative controls all rejecting; 45/45, 24/24 and 15/15 at the other sets | Attack paper §5, Table 2 |
| "None of the four submitted parameter sets prevents the practical forgery" | Attack paper §8 |
| UOV, MAYO and QR-UOV compute their residual from the secret oil space | Attack paper §8 |
| Designers acknowledged on 24 September 2026 and promised an updated algorithm | Attack paper §1 |
| Finding sign-18-5: design, confirmed, dated 2026-09-24 | [ngcc.dev report sign-18](https://ngcc.dev/reports/sign-18.html), read 18 November 2026 |

The attack paper is H. Louiso, H. Guo, P. Li, P. Pébereau, S. Tao and J. Ding, *A Universal Forgery Attack on the Origami Signature Scheme from the Public Key Alone*, October 2026, [ePrint 2026/2390](https://eprint.iacr.org/2026/2390).

**Not done here.** The attack is not run against Origami-128 itself. A port written from the specification alone could not be checked against the submission: the specification's Table 2 omits the per-zone parameters, which the attack paper takes from the submission's C header (§2), and after listing where the reference code departs from the text the paper concludes that "An implementation written from the text alone would consequently not reproduce the KATs" (§7). The round-one reference code carries no licence, so this lab does not copy from it. A real Origami-128 run, checked against the official known-answer tests, is left as a follow-up that needs either a licence for the reference code or a specification revision that matches it.

## Research review extension 31 October 2026

R20261031-12: The UOV extension computes offline, online and total costs from the paper's category-V AVX2 example and models one-use secret-state inventory. It does not accelerate the live fresh-vinegar signing path, generate precomputed UOV matrices or recommend historical Rainbow/UOV parameters.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **UOV construction.** Aviad Kipnis, Jacques Patarin, Louis Goubin. Unbalanced Oil and Vinegar Signature Schemes. EUROCRYPT 1999, pp. 206–222, 1999. [doi:10.1007/3-540-48910-X_15](https://doi.org/10.1007/3-540-48910-X_15). The 1999 construction paper for Unbalanced Oil and Vinegar signatures.
- **Kipnis–Shamir attack on balanced Oil and Vinegar.** Aviad Kipnis, Adi Shamir. Cryptanalysis of the Oil and Vinegar Signature Scheme. CRYPTO 1998, pp. 257–266, 1998. [doi:10.1007/BFb0055733](https://doi.org/10.1007/BFb0055733). The cryptanalysis that broke the original, balanced Oil and Vinegar scheme (as many vinegar as oil variables), which the unbalanced variant above was designed to resist. Recover the Trapdoor and Forge a Signature runs this key recovery at toy scale, and the Challenge asks you to write it yourself in Python.
- **Original Rainbow paper.** Jintai Ding, Dieter Schmidt. Rainbow, a New Multivariable Polynomial Signature Scheme. Applied Cryptography and Network Security (ACNS 2005), pp. 164–175, 2005. [doi:10.1007/11496137_12](https://doi.org/10.1007/11496137_12). Introduces Rainbow, the multivariate signature scheme built from layers of Oil and Vinegar. A Layered Map With the Hiding Maps Left Out builds a toy map of this layered type, and How Rainbow Fell tells how the scheme was broken.
- **Improved cryptanalysis of UOV and Rainbow.** Ward Beullens. Improved Cryptanalysis of UOV and Rainbow. EUROCRYPT 2021, pp. 348–373, 2021. [doi:10.1007/978-3-030-77870-5_13](https://doi.org/10.1007/978-3-030-77870-5_13). The 2021 attacks on UOV and Rainbow behind step 3 of How Rainbow Fell, which the page names the intersection attack and the rectangular MinRank attack.
- **Practical key recovery for Rainbow.** Ward Beullens. Breaking Rainbow Takes a Weekend on a Laptop. CRYPTO 2022, pp. 464–479, 2022. [doi:10.1007/978-3-031-15979-4_16](https://doi.org/10.1007/978-3-031-15979-4_16). The 2022 key recovery that, as its title says, breaks Rainbow in a weekend on a laptop: step 4 of How Rainbow Fell, and the reason Rainbow was not standardised.
- **Modern Oil and Vinegar parameters.** Ward Beullens, Ming-Shing Chen, Shih-Hao Hung, Matthias J. Kannwischer, Bo-Yuan Peng, Cheng-Jhih Shih, Bo-Yin Yang. Oil and Vinegar: Modern Parameters and Implementations. IACR Transactions on Cryptographic Hardware and Embedded Systems 2023(3), 2023, pp. 321–365. [doi:10.46586/tches.v2023.i3.321-365](https://doi.org/10.46586/tches.v2023.i3.321-365). After the attacks that kept Rainbow and GeMSS from being standardised, argues for returning to classical Oil and Vinegar rather than adding countermeasures to Rainbow and HFEv-, and gives parameters and implementations that compete with the new NIST standards by most measures except key size (at NIST level 1, 128-byte signatures with 44 kB public keys): the trade-off Tiny Signatures, Huge Keys compares.
- **Precomputed UOV signing and its reuse risk.** Kyung-Ah Shim, Sangyub Lee, Namhun Koo. Efficient Implementations of Rainbow and UOV using AVX2. IACR Transactions on Cryptographic Hardware and Embedded Systems 2022(1), 2021, pp. 245–269. [doi:10.46586/tches.v2022.i1.245-269](https://doi.org/10.46586/tches.v2022.i1.245-269). Shows that precomputing the vinegar substitution and the linear solve makes UOV signing many times faster, and that leaking or reusing a precomputed value recovers the full secret key in polynomial time. Precomputation moves the work takes its cycle counts from this paper and lets each modeled item be used only once.
- **SHA-2 component.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). The defining SHA-256 and SHA-512 function specification for the hash component.

<!-- END GENERATED FURTHER READING -->

### Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [MAYO Seal](https://systemslibrarian.github.io/crypto-lab-mayo-seal/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [MPCitH Sign](https://systemslibrarian.github.io/crypto-lab-mpcith-sign/)
- [HAWK](https://systemslibrarian.github.io/crypto-lab-hawk/)

<!-- END GENERATED RELATED DEMOS -->

The page and these two lists share `src/reading.json` and `src/related.json`. Run `npm run reading:write` after editing either; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
