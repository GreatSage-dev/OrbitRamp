import fs from 'node:fs';

const BANNED = [
  'seamless',
  'robust',
  'revolutionize',
  'empower',
  'leverage',
  'cutting-edge',
  'orchestrate',
  'paradigm',
  'synergy',
  'game-changing',
  'next-gen',
  'unlock',
];

const readme = fs.readFileSync('README.md', 'utf8');
const lower = readme.toLowerCase();
const hits = BANNED.filter((w) => new RegExp(`\\b${w}\\b`, 'i').test(lower));

if (hits.length > 0) {
  console.error(`[FAIL] Banned marketing buzzwords found in README.md: ${hits.join(', ')}`);
  process.exit(1);
}

const hero = readme.split('## How to Run')[0] || '';
const heroWords = hero.trim().split(/\s+/).filter(Boolean).length;
console.log(`[PASS] check:words — 0 banned buzzwords found in README.md (Hero pre-setup words: ${heroWords}/300)`);
if (heroWords > 300) {
  console.error(`[FAIL] Hero section exceeds 300 plain words (${heroWords})`);
  process.exit(1);
}
