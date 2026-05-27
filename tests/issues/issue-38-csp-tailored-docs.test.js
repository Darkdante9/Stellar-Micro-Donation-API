'use strict';
/**
 * Tests: Issue #38 — Tailored CSP for /docs, strict CSP for API routes
 * Closes #920
 */

const request = require('supertest');
const express = require('express');
const { createPathBasedCspMiddleware, buildSwaggerCspValue } = require('../../src/middleware/csp');

function buildApp() {
  const app = express();
  app.use(createPathBasedCspMiddleware());
  app.get('*', (req, res) => res.json({ ok: true }));
  return app;
}

const app = buildApp();

describe('Issue #38 — CSP header for /docs (tailored)', () => {
  it('/docs has default-src self', async () => {
    const res = await request(app).get('/docs');
    expect(res.headers['content-security-policy']).toContain("default-src 'self'");
  });

  it('/docs has script-src with unsafe-inline and unsafe-eval', async () => {
    const res = await request(app).get('/docs');
    const csp = res.headers['content-security-policy'];
    expect(csp).toContain("'unsafe-inline'");
    expect(csp).toContain("'unsafe-eval'");
  });

  it('/docs has style-src with unsafe-inline', async () => {
    const res = await request(app).get('/docs');
    expect(res.headers['content-security-policy']).toContain("style-src 'self' 'unsafe-inline'");
  });

  it('/docs has img-src with data:', async () => {
    const res = await request(app).get('/docs');
    expect(res.headers['content-security-policy']).toContain("img-src 'self' data:");
  });

  it('/docs has connect-src self', async () => {
    const res = await request(app).get('/docs');
    expect(res.headers['content-security-policy']).toContain("connect-src 'self'");
  });

  it('/docs does NOT have default-src none', async () => {
    const res = await request(app).get('/docs');
    expect(res.headers['content-security-policy']).not.toContain("default-src 'none'");
  });
});

describe('Issue #38 — CSP header for /donations (strict)', () => {
  it('/donations has default-src none', async () => {
    const res = await request(app).get('/donations');
    expect(res.headers['content-security-policy']).toContain("default-src 'none'");
  });

  it('/donations does NOT have unsafe-inline', async () => {
    const res = await request(app).get('/donations');
    expect(res.headers['content-security-policy']).not.toContain("'unsafe-inline'");
  });

  it('/donations does NOT have unsafe-eval', async () => {
    const res = await request(app).get('/donations');
    expect(res.headers['content-security-policy']).not.toContain("'unsafe-eval'");
  });
});

describe('Issue #38 — CSP header for /health (strict)', () => {
  it('/health has default-src none', async () => {
    const res = await request(app).get('/health');
    expect(res.headers['content-security-policy']).toContain("default-src 'none'");
  });

  it('/health does NOT have unsafe-inline', async () => {
    const res = await request(app).get('/health');
    expect(res.headers['content-security-policy']).not.toContain("'unsafe-inline'");
  });
});

describe('Issue #38 — buildSwaggerCspValue includes unsafe-eval', () => {
  it('contains unsafe-eval', () => {
    expect(buildSwaggerCspValue('/csp-report')).toContain("'unsafe-eval'");
  });
});
