import fs from 'node:fs';
import { execSync } from 'node:child_process';
import { rpc as SorobanRpc } from '@stellar/stellar-sdk';

const RPC_URL = 'https://soroban-testnet.stellar.org';
const HORIZON_URL = 'https://horizon-testnet.stellar.org';

async function checkTxOnHorizon(hash) {
  const res = await fetch(`${HORIZON_URL}/transactions/${hash}`);
  if (!res.ok) return { ok: false, status: res.status };
  const json = await res.json();
  return {
    ok: json.successful === true,
    ledger: json.ledger,
    createdAt: json.created_at,
  };
}

async function main() {
  console.log('=== OrbitRamp Master Verifier (`npm run verify`) ===\n');

  // 1. Run local cryptographic smoke tests
  console.log('[1/4] Running cryptographic smoke suite (RSA-2048 DKIM + BN254 + Auditor)...');
  execSync('node scripts/smoke.mjs', { stdio: 'inherit' });

  // 2. Verify live Protocol 30 Testnet RPC version
  console.log('\n[2/4] Checking Stellar Testnet Protocol version...');
  const server = new SorobanRpc.Server(RPC_URL);
  const ver = await server.getVersionInfo();
  console.log(`      Connected to ${RPC_URL} (protocolVersion=${ver.protocolVersion}, core=${ver.captiveCoreVersion})`);
  if (ver.protocolVersion < 30) {
    throw new Error(`Expected Protocol 30+, got ${ver.protocolVersion}`);
  }

  // 3. Verify every deployed Contract ID & live Testnet TX hash on Horizon
  console.log('\n[3/4] Independently verifying all recorded Testnet transactions on Horizon...');
  if (!fs.existsSync('deployments/testnet.json')) {
    throw new Error('deployments/testnet.json not found. Run `npm run deploy:testnet` first.');
  }
  const dep = JSON.parse(fs.readFileSync('deployments/testnet.json', 'utf8'));
  console.log(`      OrbitRampVault Contract ID: ${dep.contractId}`);

  let verifiedCount = 0;
  for (const [label, hash] of Object.entries(dep.transactions)) {
    const check = await checkTxOnHorizon(hash);
    if (!check.ok) {
      throw new Error(`TX ${label} (${hash}) failed verification on Horizon!`);
    }
    verifiedCount++;
    console.log(`      [VERIFIED] ${label.padEnd(22)} -> ${hash.slice(0, 16)}... (ledger ${check.ledger})`);
  }

  // 4. Secret leak audit across tracked git files
  console.log('\n[4/4] Auditing tracked repository files for leaked Stellar secrets...');
  const tracked = execSync('git ls-files', { encoding: 'utf8' })
    .split(/\r?\n/)
    .filter(Boolean);
  const secretRe = /\bS[A-Z2-7]{55}\b/;
  for (const file of tracked) {
    if (!fs.existsSync(file)) continue;
    const content = fs.readFileSync(file, 'utf8');
    if (secretRe.test(content)) {
      throw new Error(`SECURITY FAILURE: Potential Stellar secret key detected in tracked file ${file}`);
    }
  }
  console.log(`      [PASS] 0 secrets leaked across ${tracked.length} tracked files.`);

  console.log(`\n=== ALL CHECKS PASSED (${verifiedCount}/${verifiedCount} live Testnet TXs verified, exit 0) ===`);
}

main().catch((err) => {
  console.error('\n[VERIFY FAILED]:', err.message);
  process.exit(1);
});
