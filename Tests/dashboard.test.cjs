const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const data = require('../Dashboard/sample-data.js');
const {filterFindings, countBy, findingsCSV} = require('../Dashboard/dashboard.js');
const all = {asset:'', severity:'', search:''};

test('sample dashboard preserves the expected fixture records and severity totals', () => {
  const findings = filterFindings(data.findings, all);
  assert.equal(data.assets.length, 3);
  assert.equal(findings.length, 15);
  assert.deepEqual(['High','Medium','Review'].map(value => countBy(findings,'Severity',value)), [2,3,10]);
  assert.deepEqual(['DEMO-WEB-01','DEMO-WEB-02','DEMO-WEB-03'].map(value => countBy(findings,'Asset',value)), [8,3,4]);
  const source = fs.readFileSync(path.join(__dirname,'../Sample-Results/Expected-Summary/Findings.csv'),'utf8').trim().split(/\r?\n/);
  const expected = [Object.keys(data.findings[0]).join(','), ...data.findings.map(f => Object.values(f).join(','))];
  assert.deepEqual(expected, source);
});

test('combined filters search descriptions and actions without changing source data', () => {
  const before = JSON.stringify(data);
  const result = filterFindings(data.findings,{asset:'DEMO-WEB-01',severity:'High',search:'  EFFECTIVE ACCESS  '});
  assert.equal(result.length,1);
  assert.equal(result[0].Category,'Access control');
  assert.equal(filterFindings(data.findings,{...all,search:'supersedence'}).length,3);
  assert.equal(JSON.stringify(data),before);
});

test('nonmatching filters produce an empty result', () => {
  assert.deepEqual(filterFindings(data.findings,{...all,asset:'DEMO-WEB-03',severity:'High'}),[]);
  assert.deepEqual(filterFindings(data.findings,{...all,search:'<script>missing</script>'}),[]);
});

test('severity ordering is preserved for filtered table and CSV export', () => {
  const result = filterFindings(data.findings,{...all,asset:'DEMO-WEB-01'});
  assert.deepEqual(result.map(f=>f.Severity),['High','High','Medium','Medium','Review','Review','Review','Review']);
  assert.equal(findingsCSV(result).trim().split('\r\n').length,9);
});

test('CSV export preserves commas quotes newlines and Unicode in finding text', () => {
  const finding={...data.findings[0],Observation:'Example, "quoted"\nUnicode é'};
  const csv=findingsCSV([finding]);
  assert.ok(csv.startsWith('"Asset","Category","Severity","Location","Observation","Action","Status"\r\n'));
  assert.ok(csv.includes('"Example, ""quoted""\nUnicode é"'));
  assert.equal(findingsCSV([]).split('\r\n').length,2);
});
