import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { kipnisShamirAttack } from '../attack.ts';
import { gmul } from '../gf256.ts';
import { composeQuadLinear, evalMap, hashMessage, keygen, matVec, sign, verify, type Quad, type UovKeys } from '../uov.ts';
import {
  INFO_LIMIT,
  MESSAGE_PREFIX,
  PARAMS,
  createUovForgeryChallenge,
  evaluateSignature,
  explainSignature,
  issueKey,
  type IssuedKey,
  type UovExercise,
} from './uov-forgery.ts';
import fixtureText from '../../python/fixtures/multivariate-forgery.json?raw';

/** Values computed by a separate Python script, with two published FIPS 197 products and three FNV-1a values. */
const fixture = JSON.parse(fixtureText) as {
  gf256_products: { a: number; b: number; product: number }[];
  targets: { message: string; o: number; target: string }[];
  key: { v: number; o: number; F: Quad[]; S: number[][]; S_inverse: number[][]; P: Quad[] };
  message: string;
  target: string;
  signature: string;
  wrong_signature: string;
  wrong_signature_values: string;
  oil_basis: number[][];
};

const bytes = (text: string): number[] => Array.from(text.match(/../g)!, (pair) => parseInt(pair, 16));
const spaced = (text: string): string => text.match(/../g)!.join(' ');

function fixtureIssued(message = fixture.message): IssuedKey {
  const { v, o, F, S, S_inverse: Sinv, P } = fixture.key;
  const keys: UovKeys = { params: { v, o }, n: v + o, F, S, Sinv, P };
  return { keys, message };
}

type Info = { n: number; v: number; o: number; P: Quad[]; message: string; target: Uint8Array };
const info = async (game: StudentGame<Uint8Array>): Promise<Info> =>
  await game.oracles.info(null) as unknown as Info;

/** The lab's own Kipnis-Shamir attack, given exactly what info() returns. */
function attack(given: Info): Uint8Array {
  const result = kipnisShamirAttack({ n: given.n, o: given.o, P: given.P }, Array.from(given.target), () => true);
  return Uint8Array.from(result.forgery ?? new Array(given.n).fill(0));
}

/** A signature made with the private key, as the honest signer makes it. */
const honest = (keys: UovKeys, message: string): Uint8Array =>
  Uint8Array.from(sign(keys, hashMessage(message, keys.params.o)).signature);

const EXERCISES: readonly UovExercise[] = ['balanced', 'unbalanced'];

describe('Oil-and-Vinegar forgery Challenge', () => {
  it('pins the key shapes, the free info calls and what info() discloses', async () => {
    expect(PARAMS).toEqual({ balanced: { v: 6, o: 6 }, unbalanced: { v: 8, o: 6 } });
    expect(INFO_LIMIT).toBe(8);
    expect(MESSAGE_PREFIX).toBe('forge me ');

    const given = await info(createUovForgeryChallenge('balanced', { issued: fixtureIssued() }));
    expect(Object.keys(given).sort()).toEqual(['P', 'message', 'n', 'o', 'target', 'v']);
    expect(given).toMatchObject({ n: 12, v: 6, o: 6, message: fixture.message, P: fixture.key.P });
    expect(Array.from(given.target)).toEqual(bytes(fixture.target));
    // Nothing of the private key: the central map F and the secret map S stay out.
    const disclosed = JSON.stringify(given.P);
    expect(disclosed).not.toBe(JSON.stringify(fixture.key.F));
    expect(disclosed).not.toContain(JSON.stringify(fixture.key.S[0]));

    for (const exercise of EXERCISES) {
      const fresh = await info(createUovForgeryChallenge(exercise));
      const { v, o } = PARAMS[exercise];
      expect(fresh).toMatchObject({ n: v + o, v, o });
      expect(fresh.P).toHaveLength(o);
      for (const Q of fresh.P) {
        expect(Q).toHaveLength(v + o);
        for (const [i, row] of Q.entries()) for (let j = 0; j < i; j += 1) expect(row[j]).toBe(0);
      }
      expect(fresh.message).toMatch(/^forge me [0-9a-f]{8}$/);
      expect(Array.from(fresh.target)).toEqual(hashMessage(fresh.message, o));
    }
  });

  it("reproduces the independent fixture with the lab's own functions", () => {
    for (const { a, b, product } of fixture.gf256_products) expect(gmul(a, b)).toBe(product);
    for (const { message, o, target } of fixture.targets) expect(hashMessage(message, o)).toEqual(bytes(target));

    const { F, S, S_inverse: Sinv, P, v, o } = fixture.key;
    expect(F.map((Q) => composeQuadLinear(Q, S, v + o))).toEqual(P);
    for (let j = 0; j < v + o; j += 1) {
      const unit = Array.from({ length: v + o }, (_, i) => (i === j ? 1 : 0));
      expect(matVec(S, matVec(Sinv, unit))).toEqual(unit);
    }
    const issued = fixtureIssued();
    expect(verify(issued.keys, bytes(fixture.target), bytes(fixture.signature))).toBe(true);
    expect(verify(issued.keys, bytes(fixture.target), bytes(fixture.wrong_signature))).toBe(false);
    expect(evalMap(P, bytes(fixture.wrong_signature))).toEqual(bytes(fixture.wrong_signature_values));
    expect(fixture.oil_basis).toHaveLength(o);
    for (const u of fixture.oil_basis) expect(evalMap(P, u)).toEqual(new Array(o).fill(0));

    const accepted = evaluateSignature(Uint8Array.from(bytes(fixture.signature)), issued);
    expect(accepted).toMatchObject({ equationsHeld: 6, verifierAccepts: true, won: true });
    const rejected = evaluateSignature(Uint8Array.from(bytes(fixture.wrong_signature)), issued);
    expect(rejected.won).toBe(false);
    expect(rejected.values).toEqual(bytes(fixture.wrong_signature_values));
  });

  // The unbalanced attack walks every eigenspace of 24 matrices before it gives up, so this test may take seconds.
  it("is won by the lab's Kipnis-Shamir attack on balanced keys and never on unbalanced ones", { timeout: 60_000 }, async () => {
    for (let trial = 0; trial < 2; trial += 1) {
      const game = createUovForgeryChallenge('balanced');
      const outcome = await game.finish(game.parseResult(attack(await info(game))));
      expect(outcome).toMatchObject({ won: true, title: 'Forged signature accepted' });

      const fixed = createUovForgeryChallenge('unbalanced');
      const lost = await fixed.finish(fixed.parseResult(attack(await info(fixed))));
      expect(lost).toMatchObject({ won: false, title: 'The verifier rejected this signature' });

      // The control: without the oil space, all zeros is the program's only answer.
      const control = createUovForgeryChallenge('balanced');
      const zero = await control.finish(control.parseResult(new Uint8Array((await info(control)).n)));
      expect(zero).toMatchObject({ won: false, title: 'The verifier rejected this signature' });
    }
  });

  it('makes a new key and a new message for every game', () => {
    for (const exercise of EXERCISES) {
      const [first, second] = [issueKey(exercise), issueKey(exercise)];
      expect(first.keys.params).toEqual(PARAMS[exercise]);
      expect(first.keys.P).not.toEqual(second.keys.P);
      expect(first.message).not.toBe(second.message);
      for (const issued of [first, second]) expect(issued.message.startsWith(MESSAGE_PREFIX)).toBe(true);
      // A signature that the first key accepts says nothing about the second key.
      const signed = honest(first.keys, second.message);
      expect(evaluateSignature(signed, { keys: first.keys, message: second.message }).won).toBe(true);
      expect(evaluateSignature(signed, second).won).toBe(false);
    }
  });

  it("needs every public equation, this game's message and this game's key, each on its own", () => {
    const issued = fixtureIssued();
    const conditions = (signature: Uint8Array, judged = issued): unknown => {
      const { equationsHeld, verifierAccepts, won } = evaluateSignature(signature, judged);
      return { equationsHeld, verifierAccepts, won };
    };
    const keys = issued.keys;
    expect(conditions(honest(keys, issued.message))).toEqual({ equationsHeld: 6, verifierAccepts: true, won: true });

    // Five of the six equations: signed for a target that differs in its last byte only.
    const target = hashMessage(issued.message, 6);
    const nearly = target.slice();
    nearly[5] ^= 1;
    const five = Uint8Array.from(sign(keys, nearly).signature);
    expect(conditions(five)).toEqual({ equationsHeld: 5, verifierAccepts: false, won: false });

    // A valid signature on another message.
    expect(conditions(honest(keys, `${MESSAGE_PREFIX}00000000`))).toMatchObject({ verifierAccepts: false, won: false });

    // A valid signature on this message, but for another key of the same shape.
    const other = keygen(PARAMS.balanced);
    expect(conditions(honest(other, issued.message))).toMatchObject({ verifierAccepts: false, won: false });

    // The unbalanced shape needs a 14-byte answer and its own key.
    const fixed = issueKey('unbalanced');
    expect(conditions(honest(fixed.keys, fixed.message), fixed)).toEqual({ equationsHeld: 6, verifierAccepts: true, won: true });
  });

  it('names what happened in plain words', () => {
    const issued = fixtureIssued();
    const explain = (signature: number[]): string => {
      const { title, detail } = explainSignature(evaluateSignature(Uint8Array.from(signature), issued), issued);
      return `${title}: ${detail}`;
    };
    expect(explain(bytes(fixture.signature))).toBe(
      `Forged signature accepted: The lab's verifier accepted your signature on "${fixture.message}" with this game's public key (v = 6, o = 6). The private key was never used.`,
    );
    expect(explain(bytes(fixture.wrong_signature))).toBe(
      `The verifier rejected this signature: ${evalMap(fixture.key.P, bytes(fixture.wrong_signature)).filter((value, k) => value === bytes(fixture.target)[k]).length} of the 6 public equations hold. P(s) is ${spaced(fixture.wrong_signature_values)}, but the target of "${fixture.message}" is ${spaced(fixture.target)}.`,
    );
    expect(explain(new Array(12).fill(0))).toContain('0 of the 6 public equations hold. P(s) is 00 00 00 00 00 00,');

    const fixed = issueKey('unbalanced');
    const { title, detail } = explainSignature(evaluateSignature(honest(fixed.keys, fixed.message), fixed), fixed);
    expect(`${title}: ${detail}`).toContain(`Forged signature accepted: The lab's verifier accepted your signature on "${fixed.message}" with this game's public key (v = 8, o = 6).`);
  });

  it('stops the game on a wrong return type, a wrong length, an argument to info() or too many calls', async () => {
    const issued = fixtureIssued();
    const game = createUovForgeryChallenge('balanced', { issued });
    const good = Uint8Array.from(bytes(fixture.signature));
    expect(game.parseResult(good)).toBe(good);
    for (const wrong of [bytes(fixture.signature), fixture.signature, 7, null, { message: good, tag: good }]) {
      expect(() => game.parseResult(wrong)).toThrow(/must return the signature as bytes: 12 numbers .*return bytes\(s\)/);
    }
    for (const length of [0, 11, 13, 14]) {
      expect(() => game.parseResult(new Uint8Array(length))).toThrow(`exactly 12 bytes, one for each of the 12 variables, but it has ${length}`);
    }
    const fixed = createUovForgeryChallenge('unbalanced');
    expect(() => fixed.parseResult(new Uint8Array(12))).toThrow('exactly 14 bytes, one for each of the 14 variables, but it has 12');

    // info(), info(None) and info([]) all arrive as "no argument"; anything else is refused.
    for (const empty of [null, undefined, []]) {
      expect(await createUovForgeryChallenge('balanced', { issued }).oracles.info(empty)).toHaveProperty('message', fixture.message);
    }
    for (const argument of ['P', 0, false, {}, [null], new Uint8Array(0)]) {
      await expect(createUovForgeryChallenge('balanced', { issued }).oracles.info(argument)).rejects.toThrow(/nothing between the parentheses/);
    }
    await expect(game.oracles.info('P')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info(null)).rejects.toThrow(/ended/);

    const busy = createUovForgeryChallenge('balanced', { issued });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info(null)).rejects.toThrow(/at most 8 calls/);
  });

  it('records the verdict with the result', async () => {
    const game = createUovForgeryChallenge('balanced', { issued: fixtureIssued() });
    const outcome = await game.finish(game.parseResult(Uint8Array.from(bytes(fixture.wrong_signature))));
    expect(outcome.won).toBe(false);
    expect(outcome.record).toEqual({
      exercise: 'balanced',
      v: 6,
      o: 6,
      n: 12,
      message: fixture.message,
      target: spaced(fixture.target),
      signature: spaced(fixture.wrong_signature),
      public_map_at_signature: spaced(fixture.wrong_signature_values),
      equations_held: evalMap(fixture.key.P, bytes(fixture.wrong_signature)).filter((value, k) => value === bytes(fixture.target)[k]).length,
      verifier_accepted: false,
    });
  });
});
