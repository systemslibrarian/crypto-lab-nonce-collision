import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'nonce-challenge-mutations-'));
const target = 'src/crypto/ctr-challenge.ts';
const original = readFileSync(join(root, target), 'utf8');
const digest = text => createHash('sha256').update(text).digest('hex');
const originalSha256 = digest(original);
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];
const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  validationCommand: 'npm run build (npm run reading:check && tsc --noEmit && vite build)',
  source: target,
  originalSha256,
  testsSha256: digest(readFileSync(join(root, 'src/crypto/ctr-challenge.test.ts'), 'utf8')),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  baselineBundle: null,
  mutations: [],
  restored: false,
  allKilled: false,
};
const owners = {
  'inverted actual scorer': 'accepts the actual worked attack and rejects its inverted answer in world 0',
  'reversed real/random worlds': 'matches NIST SP 800-38A F.5.5 across all four AES-256 CTR blocks',
  'fixed key across games': 'matches NIST SP 800-38A F.5.5 across all four AES-256 CTR blocks',
  'fixed challenge bit': 'holds one key within world 0 and performs both AES and random sampling on every query',
  'reused counter in repaired construction': 'uses eight disjoint high-nonce counter ranges in the repaired control',
  'overlapping low counter repair': 'uses eight disjoint high-nonce counter ranges in the repaired control',
  'permitted ninth query': 'enforces exactly eight queries with a sticky ninth-query failure in world 0',
  'forgotten sticky failure': 'keeps a primitive failure fatal in world 0',
  'constant random-world replies': 'holds one key within world 0 and performs both AES and random sampling on every query',
  'scored with pending query': 'rejects a result with an outstanding query, even if the student ignores the request',
  'random-world response becomes a plain Array': 'null construction exposes identical non-byte response observations in both worlds',
  'world-dependent oracle error message': 'null construction exposes identical exact errors for every invalid input and ninth query',
  'fixed counter across games': 'samples a new key, counter and bit for each game and clears no state by reusing an old game',
  'oversized message accepted': 'null construction exposes identical exact errors for every invalid input and ninth query',
  'empty message accepted': 'null construction exposes identical exact errors for every invalid input and ninth query',
  'byte above 255 accepted': 'null construction exposes identical exact errors for every invalid input and ninth query',
  'fractional byte accepted': 'null construction exposes identical exact errors for every invalid input and ninth query',
  'invalid answer turned into a guess': 'rejects missing or invalid result 2 and never converts it into a loss',
  'closed game finished again': 'copies submitted and returned bytes and reveals only the committed guess and transcript',
  'random-world transcript shows the AES output': 'records the random-world reply, not the AES output, in the post-game transcript',
  'separate nonces do not advance': 'uses eight disjoint high-nonce counter ranges in the repaired control',
};
const mutations = [
  ['inverted actual scorer', 'won: guess === bit,', 'won: guess !== bit,'],
  ['reversed real/random worlds', '(bit === 1 ? real : random).slice()', '(bit === 0 ? real : random).slice()'],
  ['fixed key across games', 'const rawKey = freshBytes(32);', 'const rawKey = freshBytes(32).fill(0);'],
  ['fixed challenge bit', 'const bit = (freshBytes(1)[0] & 1) as 0 | 1;', 'const bit = ((freshBytes(1)[0] & 0) + 1) as 0 | 1;'],
  ['reused counter in repaired construction', 'counterForQuery(initialCounter, queryCount, mode)', "counterForQuery(initialCounter, queryCount, 'restart-counter')"],
  ['overlapping low counter repair', 'counter[byte] = Number(nonce & 255n);', 'counter[byte + 8] = Number(nonce & 255n);'],
  ['permitted ninth query', 'if (queryCount >= CTR_QUERY_LIMIT)', 'if (queryCount > CTR_QUERY_LIMIT)'],
  ['forgotten sticky failure', 'if (failure) throw failure;', 'if (false) throw failure;'],
  ['constant random-world replies', 'const random = freshBytes(message.length);', 'const random = freshBytes(message.length).fill(0);'],
  ['scored with pending query', "if (pending !== 0) return fail(new Error('Await every oracle query before returning an answer.'));", "if (false) return fail(new Error('Await every oracle query before returning an answer.'));"],
  ['random-world response becomes a plain Array', '(bit === 1 ? real : random).slice()', '(bit === 1 ? real.slice() : (Array.from(random) as unknown as Uint8Array))'],
  ['world-dependent oracle error message', "failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');", "failure ??= cause instanceof Error ? Object.assign(cause, { message: cause.message + (bit === 1 ? ' (real)' : ' (random)') }) : new Error('The oracle failed.');"],
  ['fixed counter across games', 'const initialCounter = freshBytes(16);', 'const initialCounter = freshBytes(16).fill(0);'],
  ['oversized message accepted', 'raw.length > CTR_MAX_MESSAGE_BYTES)', 'raw.length > CTR_MAX_MESSAGE_BYTES + 1)'],
  ['empty message accepted', 'raw.length < 1 ||', 'raw.length < 0 ||'],
  ['byte above 255 accepted', 'byte > 255)', 'byte > 256)'],
  ['fractional byte accepted', '!Number.isInteger(byte) ||', 'false ||'],
  ['invalid answer turned into a guess', 'if (raw !== 0 && raw !== 1) return fail(', 'if (raw !== 0 && raw !== 1) return (raw ? 1 : 0); if (false) return fail('],
  ['closed game finished again', "if (closed) throw new Error('This game is already closed.');", "if (closed && false) throw new Error('This game is already closed.');"],
  ['random-world transcript shows the AES output', 'output: hex(response) });', 'output: hex(real) });'],
  ['separate nonces do not advance', 'nonce = (nonce + BigInt(index))', 'nonce = (nonce + BigInt(index - index))'],
];

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 60_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
  }
}

function entryBundle() {
  const assets = join(temporary, 'dist', 'assets');
  const names = readdirSync(assets).filter(name => /^index-[A-Za-z0-9_-]+\.js$/.test(name));
  if (names.length !== 1) throw new Error(`Expected exactly one index-<hash>.js entry after build; found ${names.join(', ') || 'none'}.`);
  const name = names[0];
  return { name, sha256: digest(readFileSync(join(assets, name))) };
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', 'src/crypto/ctr-challenge.test.ts', '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 60_000,
    maxBuffer: 8 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap(file => file.assertionResults.filter(test => test.status === 'failed').map(test => ({
    name: test.fullName,
    messages: test.failureMessages,
  })));
  return { code: result.status, report, failedAssertions };
}

try {
  cpSync(join(root, 'src'), join(temporary, 'src'), { recursive: true });
  cpSync(join(root, 'e2e'), join(temporary, 'e2e'), { recursive: true });
  cpSync(join(root, 'python'), join(temporary, 'python'), { recursive: true });
  // `npm run build` starts with reading:check, which runs from scripts/ and reads index.html and README.md.
  cpSync(join(root, 'scripts'), join(temporary, 'scripts'), { recursive: true });
  if (existsSync(join(root, 'public'))) cpSync(join(root, 'public'), join(temporary, 'public'), { recursive: true });
  for (const file of ['package.json', 'tsconfig.json', 'vitest.config.ts', 'vite.config.ts', 'index.html', 'README.md']) cpSync(join(root, file), join(temporary, file));
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  evidence.baselineBundle = entryBundle();
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, before, after] of mutations) {
    if (original.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
    writeFileSync(join(temporary, target), original.replace(before, after));
    requireBuild(`Mutation ${name}`);
    const mutatedBundle = entryBundle();
    if (mutatedBundle.sha256 === evidence.baselineBundle.sha256) throw new Error(`Mutation ${name} did not change the production entry bundle.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find(test => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some(message => /AssertionError|promise resolved .*rejects/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion; syntax, import, and unrelated runtime failures do not count.`);
    }
    const record = {
      name,
      owner: owner.name,
      failureMessages: owner.messages,
      typecheckPassed: true,
      buildPassed: true,
      mutatedSha256: digest(readFileSync(join(temporary, target), 'utf8')),
      mutatedBundle,
      restoredSha256: '',
      restoredBundle: null,
      restoredPassed: 0,
      restoredBuildPassed: false,
      killed: false,
    };
    evidence.mutations.push(record);
    writeFileSync(join(temporary, target), original);
    record.restoredSha256 = digest(readFileSync(join(temporary, target), 'utf8'));
    requireBuild(`Restoration after ${name}`);
    record.restoredBuildPassed = true;
    record.restoredBundle = entryBundle();
    const restored = runTests();
    record.restoredPassed = restored.report.numPassedTests;
    if (restored.code !== 0 || record.restoredPassed !== evidence.baselinePassed || record.restoredSha256 !== originalSha256 || record.restoredBundle.sha256 !== evidence.baselineBundle.sha256) {
      throw new Error(`Restoration after ${name} did not return to the passing original source.`);
    }
    record.killed = true;
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  evidence.restored = digest(readFileSync(join(temporary, target), 'utf8')) === originalSha256
    && digest(readFileSync(join(root, target), 'utf8')) === originalSha256
    && evidence.mutations.every(mutation => mutation.restoredBuildPassed && mutation.restoredPassed === evidence.baselinePassed);
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} student-game mutations were detected by executed tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  mkdirSync(join(root, 'evidence'), { recursive: true });
  const serialized = JSON.stringify(evidence, null, 2) + '\n';
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), serialized);
  writeFileSync(join(root, 'evidence/student-challenge-mutations.json'), serialized);
  rmSync(temporary, { recursive: true, force: true });
}
