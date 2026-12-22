"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "multivariate-forgery.json").read_text(encoding="utf-8"))
FILES = {"balanced": "balanced.py", "unbalanced": "unbalanced.py"}


def fixture_key():
    key = FIXTURE["key"]
    return oracle.Key(key["v"], key["o"], key["F"], key["S"], key["P"])


def fixture_game(message=FIXTURE["message"]):
    return oracle.Game("balanced", fixture_key(), message)


def signature(name):
    return bytes.fromhex(FIXTURE[name])


# The worked program's field and matrix helpers, to sign as the key owner does.
HELPERS = {"__name__": "helpers"}
exec(compile((ROOT / "solutions" / "balanced.py").read_text(encoding="utf-8"), "helpers", "exec"), HELPERS)


def owner_sign(target, vinegar=(1, 2, 3, 4, 5, 6)):
    """Fix the vinegar values, solve the o linear equations in the oil values, then y = S^-1 x."""
    key, MUL = FIXTURE["key"], HELPERS["MUL"]
    v, o = key["v"], key["o"]
    A, rhs = [], []
    for Q, t in zip(key["F"], target):
        row, constant = [0] * o, 0
        for i in range(v):
            for j in range(i, v + o):
                if j < v:
                    constant ^= MUL[Q[i][j]][MUL[vinegar[i]][vinegar[j]]]
                else:
                    row[j - v] ^= MUL[Q[i][j]][vinegar[i]]
        A.append(row)
        rhs.append(t ^ constant)
    oil = HELPERS["mat_vec"](HELPERS["inverse"](A), rhs)
    return HELPERS["mat_vec"](key["S_inverse"], list(vinegar) + oil)


class SchemeTests(unittest.TestCase):
    def test_published_values_are_reproduced(self):
        for row in FIXTURE["gf256_products"]:
            self.assertEqual(oracle.gf_mul(row["a"], row["b"]), row["product"])
        for row in FIXTURE["fnv1a32"]:
            self.assertEqual(f"{oracle.fnv1a_32(row['text'].encode()):08x}", row["hash"], row["text"])
        for row in FIXTURE["targets"]:
            self.assertEqual(bytes(oracle.hash_message(row["message"], row["o"])).hex(), row["target"], row["message"])

    def test_the_fixture_key_signature_and_oil_space_are_reproduced(self):
        key = fixture_key()
        self.assertEqual([oracle.compose(Q, key.S) for Q in key.F], key.P)
        values = [oracle.evaluate(Q, list(signature("signature"))) for Q in key.P]
        self.assertEqual(bytes(values).hex(), FIXTURE["target"])
        wrong = [oracle.evaluate(Q, list(signature("wrong_signature"))) for Q in key.P]
        self.assertEqual(bytes(wrong).hex(), FIXTURE["wrong_signature_values"])
        for u in FIXTURE["oil_basis"]:
            self.assertEqual([oracle.evaluate(Q, u) for Q in key.P], [0] * key.o)

    def test_a_fresh_key_has_the_trapdoor_shape(self):
        for exercise, (v, o) in oracle.PARAMS.items():
            key = oracle.keygen(v, o)
            n = v + o
            self.assertEqual((len(key.P), len(key.P[0])), (o, n), exercise)
            self.assertTrue(all(Q[i][j] == 0 for Q in key.F for i in range(v, n) for j in range(i, n)))
            self.assertTrue(all(Q[i][j] == 0 for Q in key.P for i in range(n) for j in range(i)))
            self.assertTrue(oracle._is_invertible(key.S))


class GameTests(unittest.TestCase):
    def test_the_fixture_signature_wins_and_a_changed_one_does_not(self):
        won = fixture_game().finish(signature("signature"))
        self.assertEqual(won.title, "Forged signature accepted")
        self.assertIn(FIXTURE["message"], won.detail)
        lost = fixture_game().finish(signature("wrong_signature"))
        self.assertEqual(lost.title, "The verifier rejected this signature")
        self.assertIn("P(s) is " + " ".join(FIXTURE["wrong_signature_values"][i:i + 2] for i in range(0, 12, 2)), lost.detail)
        zero = fixture_game().finish(bytes(12))
        self.assertFalse(zero.won)
        self.assertIn("P(s) is 00 00 00 00 00 00,", zero.detail)

    def test_each_part_of_the_rule_matters_on_its_own(self):
        target = list(bytes.fromhex(FIXTURE["target"]))
        self.assertTrue(fixture_game().finish(bytes(owner_sign(target))).won)
        # Five of the six equations: signed for a target that differs in its last byte only.
        near = owner_sign(target[:5] + [target[5] ^ 1])
        result = fixture_game().finish(bytes(near))
        self.assertFalse(result.won)
        self.assertTrue(result.detail.startswith("5 of the 6 public equations hold."))
        # The right signature, judged for another message.
        self.assertFalse(fixture_game("forge me 00000000").finish(signature("signature")).won)
        # Another key of the same shape rejects the fixture signature.
        fresh = oracle.Game("balanced", message=FIXTURE["message"])
        self.assertFalse(fresh.finish(signature("signature")).won)

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = fixture_game().info()
        self.assertEqual(set(facts), {"n", "v", "o", "P", "message", "target"})
        self.assertEqual((facts["n"], facts["v"], facts["o"]), (12, 6, 6))
        self.assertEqual(facts["P"], FIXTURE["key"]["P"])
        self.assertEqual(facts["target"], bytes.fromhex(FIXTURE["target"]))
        for exercise, (v, o) in oracle.PARAMS.items():
            first, second = oracle.create_game(exercise).info(), oracle.create_game(exercise).info()
            self.assertEqual((first["n"], first["v"], first["o"]), (v + o, v, o))
            self.assertNotEqual(first["P"], second["P"])
            self.assertNotEqual(first["message"], second["message"])
            self.assertRegex(first["message"], r"^forge me [0-9a-f]{8}$")
        self.assertEqual(oracle.PARAMS, {"balanced": (6, 6), "unbalanced": (8, 6)})

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        for wrong in (None, "", list(signature("signature")), signature("signature").hex(), 7, (b"m", b"t")):
            with self.assertRaisesRegex(TypeError, r"must return the signature as bytes: 12 numbers"):
                fixture_game().finish(wrong)
        for length in (0, 11, 13, 14):
            with self.assertRaisesRegex(ValueError, f"exactly 12 bytes, one for each of the 12 variables, but it has {length}"):
                fixture_game().finish(bytes(length))
        with self.assertRaisesRegex(ValueError, "exactly 14 bytes, one for each of the 14 variables, but it has 12"):
            oracle.create_game("unbalanced").finish(bytes(12))
        # As on the page: info(), info(None), info([]) and info(()) mean "no argument"; anything else is refused.
        for empty in ((), (None,), ([],), ((),)):
            self.assertEqual(fixture_game().info(*empty)["message"], FIXTURE["message"])
        for argument in ("P", 0, False, {}, [None], b""):
            with self.assertRaisesRegex(ValueError, "nothing between the parentheses"):
                fixture_game().info(argument)
        game = fixture_game()
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_balanced_games_and_loses_unbalanced_ones(self):
        start = run_game.load_program(ROOT / "solutions" / "balanced.py")
        for _ in range(3):
            self.assertTrue(run_game.play(start(), "balanced").won)
        start = run_game.load_program(ROOT / "solutions" / "unbalanced.py")
        for _ in range(2):
            self.assertFalse(run_game.play(start(), "unbalanced").won)

    def test_the_control_without_the_inverse_never_wins(self):
        source = (ROOT / "solutions" / "balanced.py").read_text(encoding="utf-8")
        control = source.replace("M = mat_mul(A_inv, mix(B))", "M = mix(B)")
        self.assertNotEqual(control, source)
        namespace = {"__name__": "__student__"}
        exec(compile(control, "control.py", "exec"), namespace)
        for _ in range(2):
            self.assertFalse(run_game.play(namespace["forge"], "balanced").won)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, name, line in (
            ("solutions", "balanced.py", "balanced: 1/1 wins"),
            ("starters", "balanced.py", "balanced: 0/1 wins"),
            ("starters", "unbalanced.py", "unbalanced: 0/1 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / name), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
