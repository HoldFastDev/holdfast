// Local image only. Each phase starts a disposable container, with separate persistent volumes.
import { execFileSync, spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import ts from 'typescript';
import { mkdtempSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
const local = process.argv.includes('--process');
const dir = local ? mkdtempSync(join(tmpdir(),'hf-recovery-')).replaceAll('\\','/') : null;
const tag = 'holdfast-local:risk';
const id = 'hf-synthetic-' + randomUUID();
const args = ['run','--rm','--network','none','-i','-v',id+'-db:/app/data','-v',id+'-proof:/proof'];
if (local) {
  mkdirSync(join(dir,'data'));
  mkdirSync(join(dir,'proof'));
} else console.log('Isolated volumes', id+'-db', id+'-proof');
function run(input, expected = 0, root = false) {
  if (local && root) return;
  if (local) input = input.replaceAll('/app/data/',dir+'/data/').replaceAll('/proof/',dir+'/proof/');
  const command = local ? [process.execPath,'--input-type=module','-'] :
    ['docker',...args, ...(root ? ['--user','0'] : []), tag,'node','--input-type=module','-'];
  const r = spawnSync(command[0],command.slice(1),
    { input, encoding: 'utf8', timeout: 90000 });
  if (r.error) throw r.error;
  if (r.status !== expected) throw Error(r.stderr || 'unexpected container exit ' + r.status);
  console.log(r.stdout.trim() || 'exit '+r.status);
}
const ref = 'ff631f73ef0eac09e1907db1d5ad49b3652cebdf';
const show = path => execFileSync('git',['show',ref+':'+path],{encoding:'utf8'});
if (JSON.parse(show('package.json')).version !== '0.17.4') throw Error('wrong baseline');
const legacy = ts.transpileModule(show('src/store/sqlite.ts'), {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText;
run("import fs from 'node:fs'; const {uid,gid}=fs.statSync('/app/data');fs.chownSync('/proof',uid,gid)",0,true);
run(legacy + `
import {copyFileSync} from 'node:fs';
const original = openDatabase('/app/data/legacy.db');
original.exec("INSERT INTO spend VALUES('agent','managed:old',123,1); INSERT INTO approvals VALUES('used','agent','transaction','broadcast','fixture',1,NULL,'[]','firewall',1,2,2,'owner',NULL,NULL,'[]')");
original.close();
copyFileSync('/app/data/legacy.db','/app/data/current.db');
console.log('0.17.4 synthetic copy ready');
`);
const common = `
import assert from 'node:assert/strict';
import {openAuthority} from './dist/store/continuity.js';
import {SqliteSpendStore} from './dist/store/stores.js';
import {copyFileSync} from 'node:fs';
const file='/app/data/current.db', witness='/proof/authority.witness';
const verify = a => {
  assert.equal(a.db.prepare('SELECT status FROM approvals WHERE approval_id=?').get('used').status,'broadcast');
  assert.equal(a.db.prepare('SELECT usd_micro FROM spend WHERE id=?').get('managed:old').usd_micro,123);
};
`;
// Kill a separate upgrade after the initial witness commit, while the ledger is uncommitted.
run(common+`
import { DatabaseSync } from 'node:sqlite';
const interrupted='/app/data/enrolling.db', proof='/proof/enrolling.witness';
copyFileSync('/app/data/legacy.db',interrupted);
const close = DatabaseSync.prototype.close;
DatabaseSync.prototype.close = function () {
  const initialized = this.prepare("SELECT 1 FROM sqlite_master WHERE name='witness'").get();
  close.call(this);
  if (initialized) process.exit(74);
};
openAuthority(interrupted,proof,true);
`,74);
run(common+`
const interrupted='/app/data/enrolling.db', proof='/proof/enrolling.witness';
assert.throws(()=>openAuthority(interrupted,proof),/quarantined/);
assert.throws(()=>openAuthority(interrupted,proof,true),/quarantined/);
console.log('interrupted enrollment quarantined');
`);
run(common+`
assert.throws(()=>openAuthority(file,witness),/quarantined/);
const a=openAuthority(file,witness,true);
verify(a);
const store=new SqliteSpendStore(a.db);
assert.equal(await store.getWindowTotal('agent',1e9,10),123n);
assert.ok(store.authorizeManaged('agent',{id:'managed:new',usd:7n,at:1},200n,
  {wallet:'fixture',chainId:1,nonce:0,now:()=>1,match:null}).executionId);
a.closeWitness();a.db.close();
copyFileSync(file,'/app/data/stale.db');
console.log('enrolled and preserved approval and exposure');
`);
// Linux allows renaming open files. Use fresh fixtures, never the real enrolled pair.
if (!local || process.platform !== 'win32') for (const ledger of [false, true]) for (const suffix of ['', '-wal']) {
  const name = JSON.stringify((ledger ? 'ledger' : 'proof') + suffix);
  run(common+`
    import {renameSync} from 'node:fs';
    const proof='/proof/replacement'+${name}+'.witness';
    const path='/app/data/replacement'+${name}+'.db';
    const a=openAuthority(path, proof);
    const store=new SqliteSpendStore(a.db);
    const id=store.authorizeManaged('agent',{id:'managed:test',usd:1n,at:1},2n,
      {wallet:'fixture',chainId:1,nonce:0,now:()=>1,match:null}).executionId;
    const f=(${ledger} ? path : proof)+${JSON.stringify(suffix)};
    renameSync(f,f+'.detached');
    copyFileSync(f+'.detached',f);
    assert.throws(()=>store.beforeSign('agent',id,'managed:test'),/quarantined/);
    assert.throws(()=>store.cancelBeforeSign(id),/quarantined/);
    assert.equal(a.db.prepare('SELECT signing_at FROM executions').get().signing_at,0);
    assert.equal(await store.getWindowTotal('agent',1e9,10),1n);
    a.closeWitness();a.db.close();
    console.log('replacement blocked',f);
  `);
}
run(common+`
const a=openAuthority(file,witness);
verify(a);
const store=new SqliteSpendStore(a.db);
store.beforeSign('agent',a.db.prepare('SELECT id FROM executions').get().id,'managed:new');
a.closeWitness();a.db.close();
console.log('replacement acquired signing permission');
`);
run(common+`
assert.throws(()=>openAuthority('/app/data/stale.db',witness),/quarantined/);
const a=openAuthority(file,witness);
verify(a);
assert.ok(a.db.prepare('SELECT signing_at FROM executions').get().signing_at>0);
a.db.exec('BEGIN IMMEDIATE');a.advance();process.exit(73);
`,73);
run(common+`
assert.throws(()=>openAuthority(file,witness),/quarantined/);
assert.throws(()=>openAuthority(file,witness,true),/quarantined/);
console.log('stale copy and interrupted witness commit quarantined across replacements');
`);
