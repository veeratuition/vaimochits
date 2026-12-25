'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { toFirebaseLoginEmail, calculateMemberLedger, assertMoney } = require('../src/domain');

test('customer username maps to internal Firebase alias', () => {
  assert.equal(toFirebaseLoginEmail('Veera_01'), 'veera_01@users.vaimochits.com');
});

test('admin email is passed to Firebase unchanged except normalization', () => {
  assert.equal(toFirebaseLoginEmail(' Admin@VaimoChits.com '), 'admin@vaimochits.com');
});

test('invalid username is rejected', () => {
  assert.throws(() => toFirebaseLoginEmail('ab'), /Username must be/);
});

test('member ledger keeps partial payments and unpaid months independent', () => {
  const summary = calculateMemberLedger(
    [{month:1,amount:5000},{month:2,amount:5000},{month:3,amount:5000}],
    [{month:1,amount:5000,status:'paid'},{month:2,amount:2000,status:'partial'}], 3, 5000
  );
  assert.equal(summary.paidMonths, 1);
  assert.equal(summary.paidAmount, 7000);
  assert.equal(summary.pendingAmount, 8000);
  assert.equal(summary.nextMonth, 2);
  assert.equal(summary.nextAmount, 3000);
  assert.deepEqual(summary.installments.map(x=>x.status), ['paid','partial','pending']);
});

test('money validation rejects unsafe and non-whole values', () => {
  assert.equal(assertMoney(5000), 5000);
  assert.throws(() => assertMoney(1.5), /positive whole number/);
  assert.throws(() => assertMoney(-1), /positive whole number/);
});
