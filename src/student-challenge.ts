import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import balancedSolution from '../python/solutions/balanced.py?raw';
import unbalancedSolution from '../python/solutions/unbalanced.py?raw';
import balancedStarter from '../python/starters/balanced.py?raw';
import unbalancedStarter from '../python/starters/unbalanced.py?raw';
import { INFO_LIMIT, PARAMS, createUovForgeryChallenge } from './challenge/uov-forgery.ts';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(0); }';

const FORGERY_SUCCESS =
  'Success is the share of fresh games you won. A game counts as won only when the lab’s own verifier accepts your signature on that game’s message with that game’s public key. The result is about this lab’s toy keys over GF(256). It says nothing about real UOV parameters.';

const READING = [
  { href: 'https://doi.org/10.1007/BFb0055733', label: 'CRYPTO 1998: Cryptanalysis of the Oil and Vinegar Signature Scheme' },
  { href: 'https://doi.org/10.1007/3-540-48910-X_15', label: 'EUROCRYPT 1999: Unbalanced Oil and Vinegar Signature Schemes' },
];

const BUDGET = `Reading the public key is free, and you may do it up to ${INFO_LIMIT} times. You return one signature per game. There is no signing oracle: the game never signs a message for you.`;

const apiHint = (n: number): string =>
  `def forge(oracle) -> bytes. oracle.info() takes no argument. It returns a dictionary with "n" (${n}), "v", "o", "P", "message" and "target". P[k][i][j] is the number in front of x_i·x_j in public polynomial k, for i <= j. "target" is the message hash as bytes. Return exactly ${n} bytes.`;

const { balanced, unbalanced } = PARAMS;
const nBalanced = balanced.v + balanced.o;
const nUnbalanced = unbalanced.v + unbalanced.o;

/** The shared quick reference says that forge() returns m, t. Here it returns one byte string. */
const RETURN_SHAPE =
  'Return shape: <code>forge</code> returns the signature as bytes, one byte for each variable: <code>return bytes(s)</code> for a list <code>s</code> of numbers from 0 to 255.';

export const balancedKey: StudentExercise<Uint8Array> = {
  id: 'uov-balanced',
  label: `Balanced key, v = o = ${balanced.o}: forge a signature`,
  description:
    'The first Oil-and-Vinegar scheme had as many vinegar variables as oil variables. Find the hidden oil space from the public key, then sign with it.',
  inputHint: `Return the signature as bytes: exactly ${nBalanced} numbers from 0 to 255, one for each variable. For a list s, return bytes(s).`,
  apiHint: apiHint(nBalanced),
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction: `A toy UOV key over GF(256) with v = ${balanced.v} vinegar and o = ${balanced.o} oil variables, n = ${nBalanced}. The secret central map F has no oil × oil terms. A secret invertible map S hides which directions are oil. The public key is P = F ∘ S: ${balanced.o} quadratic polynomials in ${nBalanced} variables.`,
    game: `You receive the public key, a new message and its target, the message hash. Return ${nBalanced} bytes s with P(s) = target. The lab’s own verifier decides.`,
    budget: BUDGET,
    predict:
      'Before you run anything, decide how often a correct attack wins here: never, sometimes or always. Then decide how often a program that guesses wins.',
    notes: [
      'An oil vector u makes every public polynomial 0. The signer knows the whole oil space, and that is why signing is easy for the signer.',
      'The polar form of a public polynomial Q is the matrix B with x·B·y = Q(x + y) + Q(x) + Q(y). In this field it is symmetric, with zeros on its diagonal.',
      'The starter has helpers for the field and for matrices: products, inverse, kernel, rank and eigenvalues.',
      `These keys have ${balanced.o} oil variables, more than the 3 or 4 in Break it yourself. With only 4 public equations, a general equation solver that never looks for the oil space can also find a signature within the 4-second limit. With ${balanced.o} equations the same solver needs about 65,000 times more work, so a win here comes from the oil space.`,
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: balancedStarter, apiHint: apiHint(nBalanced) },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: balancedSolution,
    title: 'Find the oil space in the eigenspaces of A⁻¹·C, then sign with it',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'In the signer’s coordinates every polar form has a block of zeros where oil meets oil. When v = o, this block is half of the matrix, so M = A⁻¹·C, for two random mixes A and C of the polar forms, maps the oil space into itself. The eigenspaces of M are planes. In each plane the program keeps the one line on which every public polynomial is 0: an oil vector. M and the other maps turn it into six independent oil vectors. With the oil space known, P(x0 + l1·u1 + … + l6·u6) is linear in the numbers l1 to l6, so one 6 × 6 linear system gives the signature, just as for the signer. The unbalanced key has two more vinegar variables, and there the same steps find nothing.',
  },
  createGame: () => createUovForgeryChallenge('balanced'),
};

export const unbalancedKey: StudentExercise<Uint8Array> = {
  id: 'uov-unbalanced',
  label: `Unbalanced key, v = ${unbalanced.v}, o = ${unbalanced.o}: run the same attack`,
  description:
    'The lab signs with more vinegar variables than oil variables. Run the program that won on the balanced key here, without changes, and compare.',
  inputHint: `Return the signature as bytes: exactly ${nUnbalanced} numbers from 0 to 255, one for each variable.`,
  apiHint: apiHint(nUnbalanced),
  metric: { kind: 'forgery', explanation: FORGERY_SUCCESS },
  card: {
    construction: `The same toy UOV over GF(256), now with v = ${unbalanced.v} vinegar and o = ${unbalanced.o} oil variables, n = ${nUnbalanced}. This is the fixed version: more vinegar than oil.`,
    game: `You receive the public key, a new message and its target. Return ${nUnbalanced} bytes s with P(s) = target. The lab’s own verifier decides.`,
    budget: BUDGET,
    predict:
      'Before you run your attack here, decide what happens at its first step. Does A⁻¹·C still map the oil space into itself when v is larger than o?',
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: unbalancedStarter, apiHint: apiHint(nUnbalanced) },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: unbalancedSolution,
    title: 'The same program finds no oil vector',
    prediction: 'No game is won: 0% success.',
    explanation:
      'With v = 8 and o = 6, the block of zeros in a polar form is smaller than half of the matrix. A⁻¹·C then no longer maps the oil space into itself, and its eigenspaces almost never hold an oil vector. The program finds none, returns 14 zero bytes and loses every game. Two more vinegar variables stop this attack on these toy keys. Real UOV uses far more variables, and it has to resist other attacks too.',
  },
  createGame: () => createUovForgeryChallenge('unbalanced'),
};

export function mountMultivariateChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [balancedKey, unbalancedKey],
    kind: 'Forge',
    level: 'Advanced',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Forge a signature on a new message with nothing but the public key of a balanced Oil-and-Vinegar key.',
    intro:
      'In Break it yourself, the lab ran this attack for you. Now you write it in Python and measure how often it works. Your program gets only the public key and a message, and it returns a signature. On a balanced key the hidden oil space can be found from the public key alone, and with it signing is easy. On an unbalanced key the same program should fail.',
    rules:
      `Every game makes a new key and a new message. Your program may call oracle.info() up to ${INFO_LIMIT} times. Then it returns one signature. You win a game when the lab’s own verifier accepts your signature on that game’s message with that game’s public key. An exception, a wrong return type or length, or a timeout stops the run as an error. It is never counted as a win.`,
    runtimeHint:
      'Every game starts your program again from the beginning, with a new key and a new message. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows the calls your program made and what the verifier decided. The private key never reaches your program.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you expect your attack to win on the balanced key and on the unbalanced key.',
        'Run the starter. It returns zero bytes. Explain why the verifier rejects them in every game.',
        'Write the attack for the balanced key: find one oil vector, then six, then sign. Measure 20 games.',
        'Run the same program on the unbalanced key without changing it. Measure 20 games.',
        'Explain in two sentences why two more vinegar variables stop this attack.',
      ],
      handIn: 'Hand in your program, the exported results of both exercises and your two sentences.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'multivariate-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'multivariate-challenge.json',
    onMount: (mounted) => {
      for (const item of mounted.querySelectorAll('#student-python-reference li')) {
        if ((item.textContent ?? '').startsWith('Return shapes')) item.innerHTML = RETURN_SHAPE;
      }
    },
  });
}
