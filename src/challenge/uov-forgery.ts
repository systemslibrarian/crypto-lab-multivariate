/**
 * Challenge game: forge an Oil-and-Vinegar signature from the public key alone.
 *
 * Every game makes a new key with the lab's own keygen() and a new message. The student's
 * program receives only what anyone may read: the public map P, the message and its target
 * (the message hash). It returns a signature, and the lab's own verify() decides. Nothing
 * here re-implements the scheme.
 *
 * - balanced (v = o = 6): Patarin's original shape. The Kipnis-Shamir attack from the
 *   "Break it yourself" exhibit finds the hidden oil space and signs with it.
 * - unbalanced (v = 8, o = 6): the lab's fixed version. The same attack finds no oil
 *   vector, so the same program loses.
 *
 * Why o = 6 and not the exhibit's 3 or 4: with only four public equations over GF(256), a
 * general solver that never looks for the oil space (fix all but four variables, try every
 * value of two of them, and remove the three quadratic terms of the last two with one
 * combination of the four equations) signs in about a second of plain Python. It won 7 of 10
 * balanced and 8 of 10 unbalanced games in the page at o = 4. With six equations the same
 * search needs 2^32 steps instead of 2^16.
 */

import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { evalMap, hashMessage, keygen, verify, type UovKeys, type UovParams } from '../uov.ts';

export type UovExercise = 'balanced' | 'unbalanced';

/** The key shape of each exercise: a balanced key with six oil variables, and the same with two more vinegar variables. */
export const PARAMS: Readonly<Record<UovExercise, UovParams>> = {
  balanced: { v: 6, o: 6 },
  unbalanced: { v: 8, o: 6 },
};
/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** Every message starts with these words, then eight random hex digits. */
export const MESSAGE_PREFIX = 'forge me ';

const hex = (values: ArrayLike<number>, gap = ' '): string =>
  Array.from(values, (value) => value.toString(16).padStart(2, '0')).join(gap);

/** One game's key and the message that the program must sign. */
export interface IssuedKey {
  readonly keys: UovKeys;
  readonly message: string;
}

/** A new key of the exercise's shape and a new message. */
export function issueKey(exercise: UovExercise): IssuedKey {
  const keys = keygen(PARAMS[exercise]);
  const suffix = globalThis.crypto.getRandomValues(new Uint8Array(4));
  return { keys, message: `${MESSAGE_PREFIX}${hex(suffix, '')}` };
}

export interface SignatureEvaluation {
  /** The message hash that P(s) must equal. */
  readonly target: readonly number[];
  /** The public map at the returned signature: P(s). */
  readonly values: readonly number[];
  /** How many of the o public equations P_k(s) = target_k hold. */
  readonly equationsHeld: number;
  /** The lab's own verify() accepted the signature on this game's message and key. */
  readonly verifierAccepts: boolean;
  readonly won: boolean;
}

/** Judge one signature with the lab's own functions. */
export function evaluateSignature(signature: Uint8Array, issued: IssuedKey): SignatureEvaluation {
  const s = Array.from(signature);
  const target = hashMessage(issued.message, issued.keys.params.o);
  const values = evalMap(issued.keys.P, s);
  const equationsHeld = values.filter((value, k) => value === target[k]).length;
  const verifierAccepts = verify(issued.keys, target, s);
  return { target, values, equationsHeld, verifierAccepts, won: verifierAccepts };
}

/** Say what happened in plain words. */
export function explainSignature(
  result: SignatureEvaluation,
  issued: IssuedKey,
): { readonly title: string; readonly detail: string } {
  const { v, o } = issued.keys.params;
  if (result.won) {
    return {
      title: 'Forged signature accepted',
      detail: `The lab's verifier accepted your signature on "${issued.message}" with this game's public key (v = ${v}, o = ${o}). The private key was never used.`,
    };
  }
  return {
    title: 'The verifier rejected this signature',
    detail: `${result.equationsHeld} of the ${o} public equations hold. P(s) is ${hex(result.values)}, but the target of "${issued.message}" is ${hex(result.target)}.`,
  };
}

/** The answer must be bytes, one for each variable. Anything else ends the game as an error. */
export function readSignature(raw: unknown, n: number): Uint8Array {
  if (!(raw instanceof Uint8Array)) {
    throw new Error(`forge(oracle) must return the signature as bytes: ${n} numbers from 0 to 255, one for each variable. For a list s, return bytes(s).`);
  }
  if (raw.length !== n) {
    throw new Error(`Wrong length: the signature must have exactly ${n} bytes, one for each of the ${n} variables, but it has ${raw.length}.`);
  }
  return raw;
}

export interface UovForgeryOptions {
  /** A fixed key and message for tests. Real games always issue new ones. */
  readonly issued?: IssuedKey;
}

/** One fresh game for the browser Challenge. */
export function createUovForgeryChallenge(
  exercise: UovExercise,
  options: UovForgeryOptions = {},
): StudentGame<Uint8Array> {
  const issued = options.issued ?? issueKey(exercise);
  const { v, o } = issued.keys.params;
  const n = issued.keys.n;
  const info: WireValue = {
    n,
    v,
    o,
    P: issued.keys.P.map((Q) => Q.map((row) => row.slice())),
    message: issued.message,
    target: Uint8Array.from(hashMessage(issued.message, o)),
  };

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          // The page receives info(), info(None), info([]) and info(()) alike; the kit accepts the same four.
          const empty = argument === null || argument === undefined || (Array.isArray(argument) && argument.length === 0);
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: (raw) => readSignature(raw, n),
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateSignature(answer, issued);
      return {
        won: result.won,
        ...explainSignature(result, issued),
        record: {
          exercise,
          v,
          o,
          n,
          message: issued.message,
          target: hex(result.target),
          signature: hex(answer),
          public_map_at_signature: hex(result.values),
          equations_held: result.equationsHeld,
          verifier_accepted: result.verifierAccepts,
        },
      };
    },
  });
}
