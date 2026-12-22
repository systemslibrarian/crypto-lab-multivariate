/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/uov-forgery.ts';
export const testFile = 'src/challenge/uov-forgery.test.ts';

const contract = 'pins the key shapes, the free info calls and what info() discloses';
const fixture = "reproduces the independent fixture with the lab's own functions";
const attack = "is won by the lab's Kipnis-Shamir attack on balanced keys and never on unbalanced ones";
const fresh = 'makes a new key and a new message for every game';
const conditions = "needs every public equation, this game's message and this game's key, each on its own";
const words = 'names what happened in plain words';
const errors = 'stops the game on a wrong return type, a wrong length, an argument to info() or too many calls';
const record = 'records the verdict with the result';

export const mutations = [
  // The win rule and its parts.
  { name: 'three of four equations are enough', owner: conditions,
    before: 'return { target, values, equationsHeld, verifierAccepts, won: verifierAccepts };',
    after: 'return { target, values, equationsHeld, verifierAccepts, won: equationsHeld >= target.length - 1 };' },
  { name: 'the verifier checks a fixed message instead of this game’s message', owner: conditions,
    before: 'const target = hashMessage(issued.message, issued.keys.params.o);',
    after: "const target = hashMessage(MESSAGE_PREFIX + '00000000', issued.keys.params.o);" },
  { name: 'equations are counted the wrong way round', owner: words,
    before: 'const equationsHeld = values.filter((value, k) => value === target[k]).length;',
    after: 'const equationsHeld = values.filter((value, k) => value !== target[k]).length;' },
  { name: 'the verdict is not reported', owner: record,
    before: 'verifier_accepted: result.verifierAccepts,',
    after: 'verifier_accepted: true,' },

  // The key shapes: the balanced game and the fixed version.
  { name: 'the balanced key is back at four oil variables, where a general solver also signs', owner: contract,
    before: 'balanced: { v: 6, o: 6 },',
    after: 'balanced: { v: 4, o: 4 },' },
  { name: 'the fixed version is balanced too', owner: attack,
    before: 'unbalanced: { v: 8, o: 6 },',
    after: 'unbalanced: { v: 6, o: 6 },' },
  { name: 'the fixed version issues balanced keys', owner: attack,
    before: 'const issued = options.issued ?? issueKey(exercise);',
    after: "const issued = options.issued ?? issueKey('balanced');" },
  { name: 'the fixed version has one more oil variable instead of two more vinegar', owner: contract,
    before: 'unbalanced: { v: 8, o: 6 },',
    after: 'unbalanced: { v: 7, o: 7 },' },

  // Fresh values in every game.
  { name: 'every game signs the same message', owner: fresh,
    before: 'const suffix = globalThis.crypto.getRandomValues(new Uint8Array(4));',
    after: 'const suffix = new Uint8Array(4);' },
  { name: 'every game reuses one key', owner: fresh,
    before: 'const keys = keygen(PARAMS[exercise]);',
    after: 'const keys = ((globalThis as { lastUovKeys?: Record<string, UovKeys> }).lastUovKeys ??= {})[exercise] ??= keygen(PARAMS[exercise]);' },
  { name: 'the message loses its prefix', owner: contract,
    before: "export const MESSAGE_PREFIX = 'forge me ';",
    after: "export const MESSAGE_PREFIX = 'sign me ';" },

  // What info() discloses, and how often.
  { name: 'info() hands out the central map instead of the public map', owner: contract,
    before: 'P: issued.keys.P.map((Q) => Q.map((row) => row.slice())),',
    after: 'P: issued.keys.F.map((Q) => Q.map((row) => row.slice())),' },
  { name: 'info() hands out the secret map too', owner: contract,
    before: 'message: issued.message,\n    target:',
    after: 'message: issued.message,\n    S: issued.keys.S,\n    target:' },
  { name: 'info() reports the vinegar count as the number of variables', owner: contract,
    before: '    n,\n    v,\n    o,\n    P:',
    after: '    n: v,\n    v,\n    o,\n    P:' },
  { name: 'info() swaps the vinegar and oil counts', owner: contract,
    before: '    n,\n    v,\n    o,\n    P:',
    after: '    n,\n    v: o,\n    o: v,\n    P:' },
  { name: 'info() shows a message that is not the one judged', owner: contract,
    before: 'message: issued.message,\n    target:',
    after: "message: MESSAGE_PREFIX + '00000000',\n    target:" },
  { name: 'info() gives a target of zeros', owner: contract,
    before: 'target: Uint8Array.from(hashMessage(issued.message, o)),',
    after: 'target: new Uint8Array(o),' },
  { name: 'more free calls than the page says', owner: contract,
    before: 'export const INFO_LIMIT = 8;',
    after: 'export const INFO_LIMIT = 9;' },
  { name: 'the call limit is not enforced', owner: errors,
    before: 'publicLimit: INFO_LIMIT,',
    after: 'publicLimit: INFO_LIMIT + 1,' },
  { name: 'info() accepts an argument', owner: errors,
    before: 'if (!empty) throw',
    after: 'if (false && !empty) throw' },
  { name: 'info(None) is refused, although the kit accepts it', owner: errors,
    before: 'const empty = argument === null || argument === undefined ||',
    after: 'const empty = argument === undefined ||' },

  // Wrong answers must be errors, never losses or wins.
  { name: 'a list of numbers is accepted', owner: errors,
    before: 'if (!(raw instanceof Uint8Array)) {',
    after: 'if (Array.isArray(raw)) raw = Uint8Array.from(raw as number[]);\n  if (!(raw instanceof Uint8Array)) {' },
  { name: 'every game expects twelve bytes', owner: errors,
    before: 'parseResult: (raw) => readSignature(raw, n),',
    after: 'parseResult: (raw) => readSignature(raw, 12),' },
  { name: 'a longer signature is accepted', owner: errors,
    before: 'if (raw.length !== n) {',
    after: 'if (raw.length < n) {' },

  // The words a student reads.
  { name: 'the win names the wrong key shape', owner: words,
    before: "with this game's public key (v = ${v}, o = ${o}).",
    after: "with this game's public key (v = ${o}, o = ${v})." },
  { name: 'the win has another title', owner: words,
    before: "title: 'Forged signature accepted',",
    after: "title: 'Signature accepted'," },
  { name: 'the loss hides the target', owner: words,
    before: 'but the target of "${issued.message}" is ${hex(result.target)}.',
    after: 'but the target of "${issued.message}" is different.' },

  // The independent fixture.
  { name: 'the verifier evaluates a different map', owner: fixture,
    before: 'const values = evalMap(issued.keys.P, s);',
    after: 'const values = evalMap(issued.keys.F, s);' },
];
