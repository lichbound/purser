// Feed the helper's rendered enrollment HTML on stdin. No browser or credentials.
const fs = require('fs');
const vm = require('vm');
const assert = require('assert/strict');
const html = fs.readFileSync(0, 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const nodes = new Map();
function node() { return {value: 'any', children: [], append(...items) { this.children.push(...items); },
  replaceChildren(...items) { this.children = items; }}; }
const context = vm.createContext({Uint8Array, atob, btoa, setInterval() {}, clearInterval() {},
  document: {getElementById(id) { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); },
             createElement() { return node(); }},
  crypto: {getRandomValues(a) { return a; }},
  fetch: async () => ({json: async () => ({person: 'synthetic', message: 'ok'})}),
  navigator: {credentials: {create: async options => {
    context.created = options.publicKey;
    return {rawId: new Uint8Array([1, 2, 3]).buffer,
            response: {getPublicKey: () => new Uint8Array([4, 5, 6]).buffer}};
  }}}});
new vm.Script(script).runInContext(context);
(async () => {
  await new Promise(resolve => setImmediate(resolve));
  for (const mode of ['any', 'phone', 'device']) {
    context.document.getElementById('passkey-location').value = mode;
    const creation = context.passkeyCreationOptions();
    assert.equal(creation.userVerification, 'required');
    assert.equal(creation.authenticatorAttachment,
      mode === 'any' ? undefined : mode === 'phone' ? 'cross-platform' : 'platform');
    const request = context.passkeyRequestOptions('QUJD', 'REVG');
    assert.equal(request.rpId, 'localhost');
    assert.equal(request.userVerification, 'required');
    assert.deepEqual([...request.challenge], [65, 66, 67]);
    assert.deepEqual([...request.allowCredentials[0].id], [68, 69, 70]);
    assert.equal(request.allowCredentials.length, 1);
    assert.equal(JSON.stringify(request.hints), mode === 'phone' ? '["hybrid"]' : undefined);
    assert.equal(JSON.stringify(request.allowCredentials[0].transports), mode === 'phone' ? '["hybrid"]' : undefined);
    const button = nodes.get('view').children[0];
    await button.onclick();
    assert.equal(context.created.authenticatorSelection.userVerification, 'required');
    assert.equal(context.created.authenticatorSelection.authenticatorAttachment, creation.authenticatorAttachment);
    assert.equal(context.created.attestation, 'none');
    assert.equal(context.created.rp.id, 'localhost');
    assert.equal(context.created.pubKeyCredParams[0].alg, -7);
  }
  assert.equal((script.match(/navigator.credentials.get\(\{publicKey: passkeyRequestOptions/g) || []).length, 2);
  await context.show('unavailable-request');
  assert.equal(nodes.get('view').children.some(n => n.textContent?.includes('Approve with passkey')), false);
  console.log('Passkey page probe: all three chooser modes, enrollment and assertion bindings passed');
})().catch(error => { console.error(error); process.exitCode = 1; });
