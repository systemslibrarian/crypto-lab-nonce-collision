import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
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
const evidence = { baselinePassed: 0, source: target, originalSha256, mutations: [], restored: false, allKilled: false };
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
];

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
  for (const file of ['package.json', 'tsconfig.json', 'vitest.config.ts']) cpSync(join(root, file), join(temporary, file));
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, before, after] of mutations) {
    if (original.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
    writeFileSync(join(temporary, target), original.replace(before, after));
    const compiled = spawnSync(join(root, 'node_modules/.bin/tsc'), ['--noEmit', '--pretty', 'false'], { cwd: temporary, encoding: 'utf8', timeout: 60_000 });
    if (compiled.error || compiled.status !== 0) throw new Error(`Mutation ${name} did not typecheck: ${compiled.error ?? compiled.stdout + compiled.stderr}`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find(test => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some(message => /AssertionError|promise resolved .*rejects/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion; syntax, import, and unrelated runtime failures do not count.`);
    }
    evidence.mutations.push({ name, owner: owner.name, failureMessages: owner.messages, typecheckPassed: true, mutatedSha256: digest(readFileSync(join(temporary, target), 'utf8')), killed: true });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  writeFileSync(join(temporary, target), original);
  const restored = runTests();
  evidence.restored = restored.code === 0 && digest(readFileSync(join(root, target), 'utf8')) === originalSha256;
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} student-game mutations were detected by executed tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), JSON.stringify(evidence, null, 2) + '\n');
  rmSync(temporary, { recursive: true, force: true });
}
