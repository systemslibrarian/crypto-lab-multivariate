# Oil and Vinegar Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-multivariate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/balanced.py` and read it. The helpers at the top do the arithmetic in
   GF(256) and with matrices: products, inverses, kernels, ranks and eigenvalues.
2. Run it. It returns only zero bytes, so it wins no games yet.

   ```sh
   python3 run_game.py starters/balanced.py
   ```

3. Change `forge()` until it wins. Then run the same `forge()` in `starters/unbalanced.py`
   and compare.

On Windows, type `py` instead of `python3`.

## The two exercises

| File | The key | What your program should find |
| --- | --- | --- |
| `balanced.py` | v = o = 6 vinegar and oil variables, n = 12 | a signature that the verifier accepts |
| `unbalanced.py` | v = 8, o = 6, n = 14 (more vinegar than oil, the lab's fixed version) | the same; the attack from the first game should fail here |

Every game makes a new key and a new message. Your program receives `oracle` and may call
`oracle.info()` up to 8 times, with nothing between the parentheses. It returns a dictionary:

- `"n"`, `"v"`, `"o"`: the number of variables, vinegar variables and oil variables;
- `"P"`: the public key, o polynomials. `P[k][i][j]` is the number in front of `x_i·x_j` for
  i <= j, and 0 below the diagonal. A polynomial's value at a vector x is the XOR of all
  `P[k][i][j]·x_i·x_j`, computed in GF(256);
- `"message"`: the text to sign, `forge me ` and eight hex digits;
- `"target"`: the message hash, o bytes.

All arithmetic is in GF(256) with the AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11B).
Adding is XOR.

Your program returns the signature as `bytes`: exactly n numbers from 0 to 255, one for
each variable, for example `return bytes(s)` for a list `s`. You win a game when the lab's
verifier accepts it: `P[k]` at your signature equals `target[k]` for every k. Any other
type or length, an argument to `info()`, a ninth call, an exception or a program that runs for more than 4 seconds stops the run as an error. An error is never a win.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

These keys have six oil variables, more than the three or four on the page's "Break it yourself"
exhibit. With only four public equations, a general equation solver that never looks for the oil
space can also find a signature within 4 seconds. With six equations the same solver needs about
65,000 times more work, so a win here comes from the oil space.

## What to expect

The worked program in `solutions/balanced.py` wins every balanced game. The same program in
`solutions/unbalanced.py` wins no unbalanced game: it finds no oil vector there. A starter
returns zero bytes. Every public polynomial is 0 at zero, so the starters win no game.

## What is in the kit

- `starters/`: programs for you to finish.
- `solutions/`: the worked program, once for each exercise. Try it yourself first.
- `oracle.py`: the key generator, the message hash, the verifier and the rules of the game.
  It is a separate Python version of the lab's `src/uov.ts`.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small byte helpers that the page also offers. This game does not need them.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

These are small teaching parameters. Real UOV uses far more variables, and more vinegar than
oil variables. This kit says nothing about the security of real schemes.
