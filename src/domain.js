'use strict';

const USERNAME_RE = /^[a-zA-Z0-9._-]{4,32}$/;

function toFirebaseLoginEmail(identifier) {
  const value = String(identifier || '').trim().toLowerCase();
  if (value.includes('@')) {
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
      const error = new Error('Enter a valid email address'); error.status = 400; throw error;
    }
    return value;
  }
  if (!USERNAME_RE.test(value)) {
    const error = new Error('Username must be 4–32 characters and use letters, numbers, dot, underscore or hyphen'); error.status = 400; throw error;
  }
  return `${value}@users.vaimochits.com`;
}

function calculateMemberLedger(schedule, payments, durationMonths, defaultInstallment) {
  const paymentByMonth = new Map((payments || []).map(p => [Number(p.month), p]));
  const rows = (schedule || []).map(item => {
    const month = Number(item.month);
    const payment = paymentByMonth.get(month);
    const dueAmount = Number(item.amount || defaultInstallment || 0);
    const paidAmount = Number(payment?.amount || 0);
    const balance = Math.max(0, dueAmount - paidAmount);
    const status = balance === 0 ? 'paid' : paidAmount > 0 ? 'partial' : 'pending';
    return { month, amount: dueAmount, dueAmount, paidAmount, balance, status, dueDate: item.dueDate || null,
      paidAt: payment?.paidAt || null, mode: payment?.mode || null };
  }).sort((a,b) => a.month - b.month);
  const totalMonths = Number(durationMonths || rows.length);
  const paidMonths = rows.filter(r => r.status === 'paid').length;
  const next = rows.find(r => r.status !== 'paid');
  return {
    installments: rows,
    totalMonths,
    paidMonths,
    remainingMonths: Math.max(0, totalMonths - paidMonths),
    totalDue: rows.reduce((n,r) => n + r.dueAmount, 0),
    paidAmount: rows.reduce((n,r) => n + r.paidAmount, 0),
    pendingAmount: rows.reduce((n,r) => n + r.balance, 0),
    nextMonth: next?.month ?? null,
    nextAmount: next?.balance ?? 0
  };
}

function assertMoney(value, label = 'amount') {
  if (!Number.isSafeInteger(value) || value <= 0 || value > 1_000_000_000) {
    const error = new Error(`${label} must be a positive whole number of rupees`); error.status = 400; throw error;
  }
  return value;
}

module.exports = { toFirebaseLoginEmail, calculateMemberLedger, assertMoney };
